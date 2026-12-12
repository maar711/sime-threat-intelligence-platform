"""Temporal correlation engine — turns event sequences and alerts into incidents."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import DATA_DIR, get_settings
from app.core.constants import SEVERITY_RANK, severity_from_score
from app.models import Alert, Event, Incident, IncidentEvent, IncidentNote, utcnow
from app.services import mitre

log = logging.getLogger(__name__)


@dataclass
class CorrelationResult:
    incidents: int = 0
    updated: int = 0
    links: int = 0


@lru_cache(maxsize=1)
def rules() -> list[dict[str, Any]]:
    payload = json.loads((DATA_DIR / "correlation_rules.json").read_text(encoding="utf-8"))
    return list(payload.get("rules", []))


def _lower_list(value: Any) -> list[str]:
    return [str(item).lower() for item in (value or [])]


def _event_matches(event: Event, conditions: dict[str, Any]) -> bool:
    if not conditions:
        return True

    actions = _lower_list(conditions.get("actions"))
    if actions:
        action = (event.action or "").lower()
        if not any(item == action or item in action for item in actions):
            return False

    categories = _lower_list(conditions.get("categories"))
    if categories:
        event_categories = _lower_list(event.categories)
        if not any(item in event_categories for item in categories):
            return False

    source_types = _lower_list(conditions.get("source_types"))
    if source_types and (event.source_type or "").lower() not in source_types:
        return False

    groups = _lower_list(conditions.get("rule_groups"))
    if groups:
        event_groups = _lower_list(event.rule_groups)
        if not any(item in event_groups for item in groups):
            return False

    outcomes = _lower_list(conditions.get("outcomes"))
    if outcomes and (event.outcome or "").lower() not in outcomes:
        return False

    min_severity = conditions.get("min_severity")
    if min_severity is not None and int(event.severity or 0) < int(min_severity):
        return False

    text_any = _lower_list(conditions.get("text_any"))
    if text_any:
        haystack = f"{event.message or ''} {event.rule_name or ''}".lower()
        if not any(item in haystack for item in text_any):
            return False

    severities = _lower_list(conditions.get("severities"))
    return not severities or (event.severity_label or "").lower() in severities


def _entity(event: Event, group_by: str | None) -> tuple[str, str] | None:
    if group_by == "source_ip" and event.source_ip:
        return ("source_ip", event.source_ip)
    if group_by == "destination_ip" and event.destination_ip:
        return ("destination_ip", event.destination_ip)
    if group_by == "host" and event.host_name:
        return ("host", event.host_name)
    if group_by == "user" and event.user_name:
        return ("user", event.user_name)
    return None


def _distinct_value(event: Event, field: str) -> Any:
    if field == "destination_port":
        return event.destination_port
    if field == "host":
        return event.host_name
    if field == "user":
        return event.user_name
    if field == "destination_ip":
        return event.destination_ip
    if field == "source_ip":
        return event.source_ip
    return getattr(event, field, None)


async def _window_events(
    session: AsyncSession,
    event: Event,
    *,
    group_by: str,
    entity_value: str,
    window_seconds: int,
) -> list[Event]:
    since = event.event_timestamp - timedelta(seconds=window_seconds)
    column = {
        "source_ip": Event.source_ip,
        "destination_ip": Event.destination_ip,
        "host": Event.host_name,
        "user": Event.user_name,
    }[group_by]
    statement = (
        select(Event)
        .where(
            column == entity_value,
            Event.event_timestamp >= since,
            Event.event_timestamp <= event.event_timestamp,
        )
        .order_by(Event.event_timestamp.desc())
        .limit(3000)
    )
    return list((await session.execute(statement)).scalars().all())


async def _prior_matches(
    session: AsyncSession,
    event: Event,
    *,
    group_by: str,
    entity_value: str,
    actions: list[str],
    window_seconds: int,
) -> int:
    since = event.event_timestamp - timedelta(seconds=window_seconds)
    column = {
        "source_ip": Event.source_ip,
        "destination_ip": Event.destination_ip,
        "host": Event.host_name,
        "user": Event.user_name,
    }[group_by]
    rows = list(
        (
            await session.execute(
                select(Event)
                .where(
                    column == entity_value,
                    Event.event_timestamp >= since,
                    Event.event_timestamp <= event.event_timestamp,
                )
                .order_by(Event.event_timestamp.desc())
                .limit(1500)
            )
        ).scalars()
    )
    count = 0
    for row in rows:
        action = (row.action or "").lower()
        if any(item == action or item in action for item in actions):
            count += 1
    return count


async def _link_events(session: AsyncSession, incident: Incident, event_ids: list[str]) -> int:
    unique_ids = list(dict.fromkeys(event_ids))
    if not unique_ids:
        return 0
    existing = set(
        (
            await session.execute(
                select(IncidentEvent.event_id).where(
                    IncidentEvent.incident_id == incident.id,
                    IncidentEvent.event_id.in_(unique_ids),
                )
            )
        )
        .scalars()
        .all()
    )
    added = 0
    for event_id in unique_ids:
        if event_id in existing:
            continue
        session.add(
            IncidentEvent(
                incident_id=incident.id,
                event_id=event_id,
                added_at=utcnow(),
            )
        )
        added += 1
    return added


async def _upsert_incident(
    session: AsyncSession,
    *,
    incident_key: str,
    title: str,
    description: str | None,
    source: str,
    severity: str,
    risk_score: int,
    confidence: int,
    rule_id: str | None,
    technique_ids: list[str],
    entity_type: str | None,
    entity_value: str | None,
    event_count: int,
    first_seen: datetime,
    last_seen: datetime,
    event_ids: list[str],
) -> tuple[Incident, bool, bool]:
    incident = (
        await session.execute(
            select(Incident).where(Incident.incident_key == incident_key)
        )
    ).scalars().first()

    created = False
    if incident is None:
        incident = Incident(
            incident_key=incident_key,
            title=title,
            description=description,
            source=source,
            severity=severity,
            risk_score=risk_score,
            confidence=confidence,
            status="new",
            rule_id=rule_id,
            mitre_tactics=mitre.tactics_for(technique_ids),
            mitre_techniques=technique_ids,
            entity_type=entity_type,
            entity_value=entity_value,
            event_count=event_count,
            first_seen=first_seen,
            last_seen=last_seen,
            created_at=utcnow(),
            updated_at=utcnow(),
        )
        session.add(incident)
        await session.flush()
        created = True
    else:
        incident.event_count = max(incident.event_count, event_count)
        incident.last_seen = max(incident.last_seen, last_seen)
        incident.risk_score = max(incident.risk_score, risk_score)
        incident.confidence = max(incident.confidence, confidence)
        incident.mitre_techniques = list(
            dict.fromkeys([*(incident.mitre_techniques or []), *technique_ids])
        )
        incident.mitre_tactics = mitre.tactics_for(incident.mitre_techniques)
        incident.updated_at = utcnow()
        if incident.status in {"closed", "false_positive"}:
            incident.status = "new"
            incident.closed_at = None

    links = await _link_events(session, incident, event_ids)
    return incident, created or links > 0, created


async def process_events(session: AsyncSession, events: list[Event]) -> CorrelationResult:
    settings = get_settings()
    result = CorrelationResult()
    if not settings.correlation_enabled or not events:
        return result

    candidates: dict[tuple[str, str, str], tuple[dict[str, Any], Event]] = {}
    for rule in rules():
        conditions = rule.get("conditions") or {}
        group_by = rule.get("group_by")
        for event in events:
            if not _event_matches(event, conditions):
                continue
            entity = _entity(event, group_by)
            if entity is None:
                continue
            entity_type, entity_value = entity
            marker = (rule["id"], entity_type, entity_value)
            current = candidates.get(marker)
            if current is None or event.event_timestamp > current[1].event_timestamp:
                candidates[marker] = (rule, event)

    for (rule_id, entity_type, entity_value), (rule, event) in candidates.items():
        conditions = rule.get("conditions") or {}
        group_by = rule.get("group_by")
        threshold = int(rule.get("threshold") or 1)
        distinct_by = rule.get("distinct_by")
        if group_by is None:
            continue

        window = int(rule.get("window_seconds") or 300)
        rows = await _window_events(
            session,
            event,
            group_by=group_by,
            entity_value=entity_value,
            window_seconds=window,
        )
        matched = [row for row in rows if _event_matches(row, conditions)]
        if distinct_by:
            values = {
                _distinct_value(row, distinct_by)
                for row in matched
                if _distinct_value(row, distinct_by) not in (None, "")
            }
            observed = len(values)
        else:
            observed = len(matched)

        if observed < threshold:
            continue

        requires_prior = rule.get("requires_prior") or {}
        if requires_prior:
            prior = await _prior_matches(
                session,
                event,
                group_by=group_by,
                entity_value=entity_value,
                actions=_lower_list(requires_prior.get("actions")),
                window_seconds=int(requires_prior.get("window_seconds") or window),
            )
            if prior < int(requires_prior.get("min_count") or 1):
                continue

        bucket = int(event.event_timestamp.timestamp() // max(window, 1))
        incident_key = f"{rule_id}:{entity_type}:{entity_value}:{bucket}"
        timestamps = [row.event_timestamp for row in matched] or [event.event_timestamp]
        confidence = min(98, 60 + observed * 4)
        _incident, changed, created = await _upsert_incident(
            session,
            incident_key=incident_key,
            title=str(rule.get("incident_title") or rule.get("name") or "حادث ارتباط").format(
                entity=entity_value
            ),
            description=rule.get("description"),
            source="correlation",
            severity=str(rule.get("severity") or "medium"),
            risk_score=int(rule.get("risk") or 60),
            confidence=confidence,
            rule_id=rule_id,
            technique_ids=[str(item) for item in (rule.get("mitre") or [])],
            entity_type=entity_type,
            entity_value=entity_value,
            event_count=observed,
            first_seen=min(timestamps),
            last_seen=max(timestamps),
            event_ids=[row.event_id for row in matched],
        )
        if created:
            result.incidents += 1
        elif changed:
            result.updated += 1
        result.links += 1

    return result


async def process_alerts(session: AsyncSession, alerts: list[Alert]) -> CorrelationResult:
    settings = get_settings()
    result = CorrelationResult()
    if not settings.correlation_enabled or not alerts:
        return result

    for alert in alerts:
        rank = SEVERITY_RANK.get((alert.severity or "").lower(), 1)
        tags = _lower_list(alert.tags)
        high_signal = rank >= SEVERITY_RANK["high"] or any(
            tag in tags for tag in ("attack", "malware", "ransomware", "c2", "exfiltration")
        )
        if not high_signal:
            continue

        event = await session.get(Event, alert.event_id) if alert.event_id else None
        entity_type = "host" if event and event.host_name else None
        entity_value = event.host_name if event and event.host_name else None
        if entity_value is None and event and event.source_ip:
            entity_type, entity_value = "source_ip", event.source_ip
        entity_type = entity_type or "alert"
        entity_value = entity_value or alert.rule_id

        day = alert.first_seen.strftime("%Y%m%d") if alert.first_seen else "unknown"
        incident_key = f"alert:{alert.rule_id}:{entity_type}:{entity_value}:{day}"
        technique_ids = alert.mitre_ids or []
        _incident, changed, created = await _upsert_incident(
            session,
            incident_key=incident_key,
            title=alert.title or f"تنبيه {alert.rule_id}",
            description=alert.description,
            source="alert",
            severity=alert.severity,
            risk_score=alert.risk_score,
            confidence=alert.confidence or 75,
            rule_id=alert.rule_id,
            technique_ids=technique_ids,
            entity_type=entity_type,
            entity_value=entity_value,
            event_count=alert.occurrence_count or 1,
            first_seen=alert.first_seen or utcnow(),
            last_seen=alert.last_seen or utcnow(),
            event_ids=[alert.event_id] if alert.event_id else [],
        )
        if created:
            result.incidents += 1
        elif changed:
            result.updated += 1

    return result


async def process_batch(
    session: AsyncSession, events: list[Event], alerts: list[Alert]
) -> dict[str, int]:
    event_result = await process_events(session, events)
    alert_result = await process_alerts(session, alerts)
    return {
        "incidents_created": event_result.incidents + alert_result.incidents,
        "incidents_updated": event_result.updated + alert_result.updated,
        "links": event_result.links + alert_result.links,
    }


def incident_risk(severity: str, event_count: int, confidence: int) -> int:
    base = {"critical": 92, "high": 78, "medium": 56, "low": 32, "info": 15}.get(
        severity, 50
    )
    return min(100, base + min(event_count, 10) * 2 + confidence // 10)


def add_system_note(session: AsyncSession, incident: Incident, body: str) -> None:
    session.add(
        IncidentNote(
            incident_id=incident.id,
            author="system",
            body=body,
            created_at=datetime.now(UTC),
        )
    )


def summarize_incident(incident: Incident) -> dict[str, Any]:
    return {
        "id": incident.id,
        "title": incident.title,
        "severity": severity_from_score(incident.risk_score),
    }
