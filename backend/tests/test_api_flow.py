"""API-level flow: signed webhook -> login -> events, incidents, dashboard."""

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
from app.core.security import hash_password
from app.db import Base, get_session
from app.models import User

pytestmark = pytest.mark.api
SECRET = "a" * 48


def _sign(timestamp: str, cursor: str, body: bytes) -> str:
    digest = hmac.new(
        SECRET.encode(), timestamp.encode() + b"." + cursor.encode() + b"." + body, hashlib.sha256
    ).hexdigest()
    return f"sha256={digest}"


def _records() -> list[dict]:
    now = datetime.now(UTC)
    records = []
    for index in range(6):
        records.append(
            {
                "event_id": f"api-test-{index}",
                "event_version": "1.0",
                "@timestamp": (now - timedelta(seconds=10 - index)).isoformat().replace("+00:00", "Z"),
                "event": {
                    "kind": "event",
                    "category": ["authentication"],
                    "action": "authentication_failure",
                    "outcome": "failure",
                    "severity": 10,
                    "severity_label": "high",
                },
                "message": "Failed password for invalid user admin from 203.0.113.66",
                "source": {"ip": "203.0.113.66"},
                "destination": {"ip": "10.0.0.5", "port": 22},
                "host": {"name": "web-01", "ip": ["10.0.0.5"]},
                "user": {"name": "admin"},
                "rule": {"id": "5710", "name": "sshd failed", "groups": ["authentication_failed"]},
                "collector": {"id": "api-test", "source_type": "linux"},
                "pipeline": {
                    "parse_ok": True,
                    "normalization_ok": True,
                    "validation_status": "valid",
                    "quality_score": 95,
                    "stages": ["parse"],
                },
                "tags": [],
            }
        )
    return records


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


async def test_signed_webhook_flow(client) -> None:
    http, _session = client
    records = _records()
    body = ("".join(json.dumps(item) + "\n" for item in records)).encode()
    timestamp = str(int(time.time()))
    cursor = "api-test-cursor"
    response = await http.post(
        "/api/v1/ingest/webhook",
        content=body,
        headers={
            "Content-Type": "application/x-ndjson",
            "X-SOC-Timestamp": timestamp,
            "X-SOC-Next-Cursor": cursor,
            "X-SOC-Signature": _sign(timestamp, cursor, body),
            "X-SOC-Subscription-ID": "api-test",
        },
    )
    assert response.status_code == 202, response.text
    payload = response.json()
    assert payload["events"] == 6

    login = await http.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "test-password-123"},
    )
    assert login.status_code == 200, login.text
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    events = await http.get("/api/v1/events?q=api-test&hours=24", headers=headers)
    assert events.status_code == 200
    assert events.json()["total"] == 6

    incidents = await http.get("/api/v1/incidents?hours=24", headers=headers)
    assert incidents.status_code == 200
    assert incidents.json()["total"] >= 1

    overview = await http.get("/api/v1/dashboard/overview", headers=headers)
    assert overview.status_code == 200
    assert overview.json()["kpis"]["events_24h"] >= 6


async def test_invalid_signature_is_rejected(client) -> None:
    http, _session = client
    body = b'{"event_id":"bad"}\n'
    response = await http.post(
        "/api/v1/ingest/webhook",
        content=body,
        headers={
            "Content-Type": "application/x-ndjson",
            "X-SOC-Timestamp": str(int(time.time())),
            "X-SOC-Next-Cursor": "bad",
            "X-SOC-Signature": "sha256=deadbeef",
            "X-SOC-Subscription-ID": "api-test",
        },
    )
    assert response.status_code == 401


async def test_unauthenticated_read_is_rejected(client) -> None:
    http, _session = client
    response = await http.get("/api/v1/events")
    assert response.status_code == 401
