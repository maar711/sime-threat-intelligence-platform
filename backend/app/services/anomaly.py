"""Statistical anomaly detection with per-entity Welford baselines."""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.models import Anomaly, Baseline, Event, Incident, utcnow
from app.services.timeutil import bucket_start

log = logging.getLogger(__name__)

_SIGNAL_EVENTS = "events_per_bucket"
_SIGNAL_AUTH = "auth_failures_per_bucket"


@dataclass
class AnomalyResult:
    anomalies: int = 0
    incidents: int = 0
    max_score: float = 0.0


async def _baseline(
    session: AsyncSession,
    entity_type: str,
    entity_value: str,
    signal: str,
) -> Baseline:
    row = (
        await session.execute(
            select(Baseline).where(
                Baseline.entity_type == entity_type,
                Baseline.entity_value == entity_value,
                Baseline.signal == signal,
            )
        )
    ).scalars().first()
    if row is None:
        row = Baseline(
            entity_type=entity_type,
            entity_value=entity_value,
            signal=signal,
            sample_count=0,
            mean=0.0,
            m2=0.0,
            last_bucket=None,
            bucket_count=0,
        )
        session.add(row)
        await session.flush()
    return row


def _is_auth_failure(event: Event) -> bool:
    action = (event.action or "").lower()
    if any(item in action for item in ("authentication_failure", "failed_login", "auth_failure")):
        return True
    if (event.outcome or "").lower() == "failure" and "auth" in " ".join(
        event.categories or []
    ).lower():
        return True
    text = (event.message or "").lower()
    return "failed password" in text or "authentication failure" in text


async def _observe(
    session: AsyncSession,
    event: Event,
    *,
    entity_type: str,
    entity_value: str,
    signal: str,
) -> tuple[Anomaly | None, bool, bool]:
    settings = get_settings()
    bucket_seconds = settings.anomaly_bucket_seconds
    epoch, started_at = bucket_start(event.event_timestamp, bucket_seconds)
    row = await _baseline(session, entity_type, entity_value, signal)

    if row.last_bucket is None:
        row.last_bucket = epoch
        row.bucket_count = 0
    elif row.last_bucket != epoch:
        previous = row.bucket_count
        if previous > 0:
            sample_count = row.sample_count + 1
            delta = previous - row.mean
            row.mean += delta / sample_count
            row.m2 += delta * (previous - row.mean)
            row.sample_count = sample_count
        row.last_bucket = epoch
        row.bucket_count = 0
    row.bucket_count += 1
    row.updated_at = utcnow()

    if row.sample_count < settings.anomaly_min_samples:
        return None, False, False
    if row.bucket_count < max(5, int(row.mean) + 1):
        return None, False, False

    variance = row.m2 / (row.sample_count - 1) if row.sample_count > 1 else 0.0
    std = math.sqrt(max(variance, 0.0))
    if std <= 0:
        z_score = 99.0 if row.bucket_count > row.mean else 0.0
    else:
        z_score = (row.bucket_count - row.mean) / std
    if z_score < settings.anomaly_z_threshold:
        return None, False, False

    anomaly_key = f"{signal}:{entity_type}:{entity_value}:{epoch}"
    existing = (
        await session.execute(select(Anomaly).where(Anomaly.anomaly_key == anomaly_key))
    ).scalars().first()
    if existing is not None:
        return existing, False, False

    anomaly = Anomaly(
        anomaly_key=anomaly_key,
        entity_type=entity_type,
        entity_value=entity_value,
        signal=signal,
        score=z_score,
        observed=float(row.bucket_count),
        baseline_mean=row.mean,
        baseline_std=std,
        bucket_start=started_at,
    )
    session.add(anomaly)
    await session.flush()

    event.anomaly_score = max(event.anomaly_score, z_score)

    incident_key = f"anomaly:{signal}:{entity_type}:{entity_value}:{epoch}"
    incident = (
        await session.execute(
            select(Incident).where(Incident.incident_key == incident_key)
        )
    ).scalars().first()
    created_incident = False
    if incident is None:
        severity = "high" if z_score >= 5 else "medium"
        risk = min(100, 55 + int(z_score * 8))
        incident = Incident(
            incident_key=incident_key,
            title=f"شذوذ إحصائي: {signal} — {entity_value}",
            description=(
                f"لوحظ {row.bucket_count} مقابل متوسط {row.mean:.1f} "
                f"(انحراف {std:.1f}، درجة z={z_score:.1f}) للكيان "
                f"{entity_type}={entity_value}."
            ),
            source="anomaly",
            severity=severity,
            risk_score=risk,
            confidence=min(95, 55 + int(z_score * 5)),
            status="new",
            rule_id="anomaly-baseline",
            mitre_tactics=[],
            mitre_techniques=[],
            entity_type=entity_type,
            entity_value=entity_value,
            event_count=row.bucket_count,
            first_seen=started_at,
            last_seen=event.event_timestamp,
            created_at=utcnow(),
            updated_at=utcnow(),
        )
        session.add(incident)
        await session.flush()
        created_incident = True
    else:
        incident.last_seen = event.event_timestamp
        incident.event_count = max(incident.event_count, row.bucket_count)
        incident.risk_score = max(incident.risk_score, min(100, 55 + int(z_score * 8)))
        incident.updated_at = utcnow()

    anomaly.incident_id = incident.id
    return anomaly, created_incident, True


async def observe_events(session: AsyncSession, events: list[Event]) -> AnomalyResult:
    settings = get_settings()
    result = AnomalyResult()
    if not settings.anomaly_enabled or not events:
        return result

    for event in events:
        signals: list[tuple[str, str, str]] = []
        if event.source_ip:
            signals.append(("source_ip", event.source_ip, _SIGNAL_EVENTS))
        if event.host_name:
            signals.append(("host", event.host_name, _SIGNAL_EVENTS))
        if event.user_name and _is_auth_failure(event):
            signals.append(("user", event.user_name, _SIGNAL_AUTH))

        for entity_type, entity_value, signal in signals:
            try:
                anomaly, created_incident, created_anomaly = await _observe(
                    session,
                    event,
                    entity_type=entity_type,
                    entity_value=entity_value,
                    signal=signal,
                )
            except Exception:  # never let anomaly detection break ingestion
                log.exception("anomaly_observe_failed", extra={"event_id": event.event_id})
                continue
            if created_anomaly:
                result.anomalies += 1
            if created_incident:
                result.incidents += 1
            if anomaly is not None:
                result.max_score = max(result.max_score, anomaly.score)

    return result
