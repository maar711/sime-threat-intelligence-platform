"""API coverage for manual incidents, CTI lifecycle and replay export."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.router import api_router
from app.core.config import get_settings
from app.core.security import hash_password, validate_password_strength
from app.db import Base, get_session
from app.models import User

pytestmark = pytest.mark.api
SECRET = "b" * 48


def _sign(timestamp: str, cursor: str, body: bytes) -> str:
    digest = hmac.new(
        SECRET.encode(), timestamp.encode() + b"." + cursor.encode() + b"." + body, hashlib.sha256
    ).hexdigest()
    return f"sha256={digest}"


NORMAL_FLOW = {
    "td": "0.100",
    "sp": "3389",
    "dp": "43593",
    "pr": "TCP",
    "_flag1": ".",
    "_flag2": "A",
    "_flag3": "P",
    "_flag4": ".",
    "_flag5": ".",
    "_flag6": ".",
    "stos": "0",
    "ipkt": "10",
    "ibyt": "1785",
    "_in": "922",
    "out": "556",
    "sas": "2847",
    "das": "49877",
}

ATTACK_FLOW = {
    "td": "0.000",
    "sp": "53896",
    "dp": "587",
    "pr": "TCP",
    "_flag1": ".",
    "_flag2": ".",
    "_flag3": ".",
    "_flag4": ".",
    "_flag5": "S",
    "_flag6": ".",
    "stos": "128",
    "ipkt": "5",
    "ibyt": "200",
    "_in": "556",
    "out": "0",
    "sas": "14987",
    "das": "2847",
}


def _event(event_id: str = "ext-evt-1") -> dict:
    now = datetime.now(UTC)
    return {
        "event_id": event_id,
        "event_version": "1.0",
        "@timestamp": (now - timedelta(seconds=5)).isoformat().replace("+00:00", "Z"),
        "event": {
            "kind": "event",
            "category": ["authentication"],
            "action": "authentication_failure",
            "outcome": "failure",
            "severity": 10,
            "severity_label": "high",
        },
        "message": "Failed password for admin from 203.0.113.66",
        "source": {"ip": "203.0.113.66"},
        "host": {"name": "web-01"},
        "user": {"name": "admin"},
        "rule": {"id": "5710", "name": "sshd failed", "groups": ["authentication_failed"]},
        "collector": {"id": "ext", "source_type": "linux"},
        "pipeline": {
            "parse_ok": True,
            "normalization_ok": True,
            "validation_status": "valid",
            "quality_score": 95,
            "stages": ["parse"],
        },
        "tags": [],
    }


@pytest.fixture()
async def client():
    settings = get_settings()
    previous_secret = settings.handoff_secret
    settings.handoff_secret = SECRET

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    session = factory()
    session.add(
        User(
            username="admin",
            email="admin@test.local",
            password_hash=hash_password("test-password-123"),
            role="admin",
            is_active=True,
        )
    )
    await session.commit()

    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")

    async def override_session():
        yield session

    app.dependency_overrides[get_session] = override_session
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as http:
        yield http, session
    await session.close()
    await engine.dispose()
    settings.handoff_secret = previous_secret


async def _login(http: AsyncClient) -> dict[str, str]:
    response = await http.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "test-password-123"},
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


async def _ingest(http: AsyncClient, records: list[dict], cursor: str = "ext-cursor") -> None:
    body = ("".join(json.dumps(item, ensure_ascii=False) + "\n" for item in records)).encode()
    timestamp = str(int(time.time()))
    response = await http.post(
        "/api/v1/ingest/webhook",
        content=body,
        headers={
            "Content-Type": "application/x-ndjson",
            "X-SOC-Timestamp": timestamp,
            "X-SOC-Next-Cursor": cursor,
            "X-SOC-Signature": _sign(timestamp, cursor, body),
            "X-SOC-Subscription-ID": "ext-test",
        },
    )
    assert response.status_code == 202, response.text


def test_password_policy_rejects_weak_values() -> None:
    for weak in ("admin", "password123", "alllowercase1", "ALLUPPERCASE1", "short1A"):
        with pytest.raises(ValueError):
            validate_password_strength(weak, username="admin")
    validate_password_strength("StrongPass123", username="admin")


async def test_manual_incident_link_and_unlink(client) -> None:
    http, _session = client
    await _ingest(http, [_event()])
    headers = await _login(http)

    created = await http.post(
        "/api/v1/incidents",
        json={
            "title": "تحقيق يدوي في محاولة دخول",
            "description": "أنشأه المحلل من الواجهة",
            "severity": "high",
            "event_ids": ["ext-evt-1"],
        },
        headers=headers,
    )
    assert created.status_code == 201, created.text
    incident = created.json()
    assert incident["source"] == "manual"
    assert incident["event_count"] == 1
    assert incident["entity_type"] == "host"
    assert incident["entity_value"] == "web-01"

    detail = await http.get(f"/api/v1/incidents/{incident['id']}", headers=headers)
    assert detail.status_code == 200
    assert len(detail.json()["events"]) == 1

    unlinked = await http.delete(
        f"/api/v1/incidents/{incident['id']}/events/ext-evt-1", headers=headers
    )
    assert unlinked.status_code == 200
    assert unlinked.json()["removed"] == 1

    relinked = await http.post(
        f"/api/v1/incidents/{incident['id']}/events",
        json={"ids": ["ext-evt-1", "missing-event"]},
        headers=headers,
    )
    assert relinked.status_code == 200
    assert relinked.json()["linked"] == 1
    assert relinked.json()["missing"] == 1


async def test_cti_json_import_update_and_reactivate(client) -> None:
    http, _session = client
    headers = await _login(http)

    imported = await http.post(
        "/api/v1/cti/import/json",
        json=[
            {
                "ioc_type": "domain",
                "value": "Bad.Example.COM",
                "source": "feed",
                "confidence": 80,
                "severity": "high",
                "tags": ["c2"],
            }
        ],
        headers=headers,
    )
    assert imported.status_code == 200, imported.text
    assert imported.json()["inserted"] == 1

    listing = await http.get("/api/v1/cti/iocs?q=bad.example", headers=headers)
    assert listing.status_code == 200
    item = listing.json()["items"][0]
    assert item["value"] == "bad.example.com"

    updated = await http.patch(
        f"/api/v1/cti/iocs/{item['id']}",
        json={"confidence": 55, "description": "reviewed"},
        headers=headers,
    )
    assert updated.status_code == 200
    assert updated.json()["confidence"] == 55

    removed = await http.delete(f"/api/v1/cti/iocs/{item['id']}", headers=headers)
    assert removed.status_code == 200
    active = await http.get(f"/api/v1/cti/iocs/{item['id']}", headers=headers)
    assert active.json()["is_active"] is False

    reactivated = await http.post(
        f"/api/v1/cti/iocs/{item['id']}/reactivate", headers=headers
    )
    assert reactivated.status_code == 200
    assert reactivated.json()["is_active"] is True


async def test_replay_export_contains_events_and_alerts(client) -> None:
    http, _session = client
    await _ingest(http, [_event("replay-evt-1")], cursor="replay-cursor")
    headers = await _login(http)
    response = await http.post(
        "/api/v1/replay/export?hours=24&limit=100", headers=headers
    )
    assert response.status_code == 200, response.text
    body = response.text
    assert "replay-evt-1" in body
    assert '"resource": "event"' in body
    assert int(response.headers["X-Replay-Records"]) >= 1


async def test_password_policy_enforced_on_user_creation(client) -> None:
    http, _session = client
    headers = await _login(http)

    weak = await http.post(
        "/api/v1/users",
        json={
            "username": "analyst1",
            "email": "analyst1@test.local",
            "password": "weakpass",
            "role": "analyst",
        },
        headers=headers,
    )
    assert weak.status_code in {400, 422}

    strong = await http.post(
        "/api/v1/users",
        json={
            "username": "analyst1",
            "email": "analyst1@test.local",
            "password": "StrongPass123",
            "role": "analyst",
        },
        headers=headers,
    )
    assert strong.status_code == 201, strong.text
    user = strong.json()
    assert user["username"] == "analyst1"

    reset = await http.post(
        f"/api/v1/users/{user['id']}/reset-password",
        json={"new_password": "AnotherPass456"},
        headers=headers,
    )
    assert reset.status_code == 200, reset.text


async def test_ml_status_and_scoring(client) -> None:
    http, _session = client
    headers = await _login(http)

    status = await http.get("/api/v1/ml/status", headers=headers)
    assert status.status_code == 200, status.text
    payload = status.json()
    assert payload["loaded"] is True
    assert payload["model_name"] == "LightGBM"
    assert payload["feature_count"] >= 10

    normal = await http.post(
        "/api/v1/ml/score",
        json={"features": NORMAL_FLOW},
        headers=headers,
    )
    assert normal.status_code == 200, normal.text
    assert normal.json()["status"] == "ok"
    assert normal.json()["is_anomaly"] is False

    attack = await http.post(
        "/api/v1/ml/score",
        json={"features": ATTACK_FLOW},
        headers=headers,
    )
    assert attack.status_code == 200, attack.text
    assert attack.json()["is_anomaly"] is True

    insufficient = await http.post(
        "/api/v1/ml/score",
        json={"payload": {"source": {"ip": "203.0.113.66"}}},
        headers=headers,
    )
    assert insufficient.status_code == 200
    assert insufficient.json()["status"] == "insufficient_features"


async def test_ml_ingestion_creates_ml_incident(client) -> None:
    http, _session = client
    record = _event("ml-evt-1")
    record.update(ATTACK_FLOW)
    await _ingest(http, [record], cursor="ml-cursor")
    headers = await _login(http)
    incidents = await http.get("/api/v1/incidents?q=ML&hours=24", headers=headers)
    assert incidents.status_code == 200, incidents.text
    items = incidents.json()["items"]
    assert any(item["source"] == "ml" for item in items)
