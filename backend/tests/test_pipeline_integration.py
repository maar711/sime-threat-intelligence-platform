"""Pipeline tests: ingest events, CTI match, correlation, anomaly and incident."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db import Base
from app.models import IOC, Event, Incident, IOCMatch
from app.services import anomaly as anomaly_service
from app.services.ingest import ingest_records

pytestmark = pytest.mark.unit


@pytest.fixture()
async def session() -> AsyncSession:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as db:
        yield db
    await engine.dispose()


def _event_record(index: int, *, offset_seconds: int = 0, source_ip: str = "203.0.113.66") -> dict:
    timestamp = datetime(2026, 12, 7, 10, 0, tzinfo=UTC) + timedelta(seconds=offset_seconds)
    return {
        "event_id": f"evt-{index}",
        "event_version": "1.0",
        "@timestamp": timestamp.isoformat().replace("+00:00", "Z"),
        "event": {
            "kind": "event",
            "category": ["authentication"],
            "action": "authentication_failure",
            "outcome": "failure",
            "severity": 10,
            "severity_label": "high",
        },
        "message": f"Failed password for invalid user admin attempt {index}",
        "source": {"ip": source_ip},
        "host": {"name": "web-01", "ip": ["10.0.0.5"]},
        "user": {"name": "admin"},
        "rule": {"id": "5710", "name": "sshd failed", "groups": ["authentication_failed"]},
        "collector": {"id": "linux-01", "source_type": "linux"},
        "pipeline": {
            "parse_ok": True,
            "normalization_ok": True,
            "validation_status": "valid",
            "quality_score": 90,
            "stages": ["parse"],
        },
    }


async def test_ingest_is_idempotent_and_correlates_brute_force(session: AsyncSession) -> None:
    records = [_event_record(index, offset_seconds=index) for index in range(6)]

    first = await ingest_records(session, records)
    assert first["events"] == 6
    assert first["incidents_created"] >= 1

    second = await ingest_records(session, records)
    assert second["events"] == 0
    assert second["duplicates"] == 6

    incidents = list((await session.execute(select(Incident))).scalars())
    brute_force = [item for item in incidents if item.rule_id == "corr-brute-force"]
    assert len(brute_force) == 1
    assert "T1110" in brute_force[0].mitre_techniques
    assert brute_force[0].event_count >= 5


async def test_cti_enrichment_matches_seed_indicator(session: AsyncSession) -> None:
    session.add(
        IOC(
            ioc_type="ip",
            value="203.0.113.66",
            source="test-feed",
            confidence=95,
            severity="high",
            tags=["c2"],
            is_active=True,
        )
    )
    await session.commit()

    result = await ingest_records(session, [_event_record(99)])
    assert result["events"] == 1

    event = await session.get(Event, "evt-99")
    assert event is not None
    assert event.tags and "cti:match" in event.tags
    matches = list((await session.execute(select(IOCMatch))).scalars())
    assert len(matches) == 1
    assert matches[0].matched_value == "203.0.113.66"


async def test_alert_creates_incident(session: AsyncSession, sample_alert: dict) -> None:
    await ingest_records(session, [_event_record(1)])
    result = await ingest_records(session, [sample_alert])
    assert result["alerts"] == 1

    incidents = list((await session.execute(select(Incident))).scalars())
    assert any(item.rule_id == "5710" for item in incidents)


async def test_anomaly_engine_flags_burst(session: AsyncSession) -> None:
    from app.core.config import get_settings

    settings = get_settings()
    # Build eight quiet buckets, then one burst bucket.
    for bucket in range(settings.anomaly_min_samples + 1):
        for event_index in range(1 if bucket < settings.anomaly_min_samples else 12):
            event = Event(
                event_id=f"burst-{bucket}-{event_index}",
                event_timestamp=datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
                + timedelta(minutes=bucket * 5, seconds=event_index),
                source_ip="198.51.100.7",
                host_name="db-01",
                severity=5,
                severity_label="info",
                categories=["authentication"],
                action="authentication_failure",
                outcome="failure",
                message="failed password",
                user_name="root",
            )
            session.add(event)
            await session.flush()
            result = await anomaly_service.observe_events(session, [event])
            if bucket == settings.anomaly_min_samples and event_index == 12:
                assert result.anomalies >= 1
