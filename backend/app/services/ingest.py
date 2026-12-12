"""Webhook/pull ingestion: signature verification, parsing, persistence, enrichment."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.constants import (
    BatchStatus,
    normalize_severity,
    risk_from_severity,
)
from app.models import (
    Alert,
    Event,
    HandoffBatch,
    IOCMatch,
    new_id,
    utcnow,
)
from app.services import anomaly as anomaly_service
from app.services import correlation, enrichment, mitre
from app.services import ml as ml_service
from app.services.timeutil import parse_timestamp

log = logging.getLogger(__name__)

_CONFIDENCE_SCORES = {"low": 30, "medium": 50, "high": 75, "critical": 90}


def confidence_score(value: Any) -> int | None:
    """Coerce a label or numeric confidence into the integer column."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        score = int(value)
        return score if 0 <= score <= 100 else None
    text = str(value).strip().lower()
    if not text:
        return None
    if text.isdigit():
        score = int(text)
        return score if 0 <= score <= 100 else None
    return _CONFIDENCE_SCORES.get(text)


def resolve_secret(subscription_id: str | None) -> str:
    settings = get_settings()
    if subscription_id:
        mapped = settings.webhook_secret_map.get(subscription_id)
        if mapped:
            return mapped
    return settings.handoff_secret


def verify_signature(
    *,
    secret: str,
    timestamp: str | None,
    cursor: str | None,
    signature: str | None,
    body: bytes,
) -> tuple[bool, str | None]:
    settings = get_settings()
    if not secret:
        return False, "secret_not_configured"
    if not timestamp or not cursor or not signature:
        return False, "missing_signature_headers"
    if not signature.startswith("sha256="):
        return False, "invalid_signature_format"
    try:
        sent_at = int(timestamp)
    except ValueError:
        return False, "invalid_timestamp"
    if abs(int(time.time()) - sent_at) > settings.handoff_max_skew_seconds:
        return False, "timestamp_out_of_window"
    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"),
        timestamp.encode("ascii") + b"." + cursor.encode("utf-8") + b"." + body,
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return False, "signature_mismatch"
    return True, None


def parse_ndjson(body: bytes) -> tuple[list[dict[str, Any]], int, list[str]]:
    text = body.decode("utf-8", errors="replace")
    records: list[dict[str, Any]] = []
    errors: list[str] = []
    invalid = 0
    for line_number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            invalid += 1
            if len(errors) < 20:
                errors.append(f"line {line_number}: invalid JSON")
            continue
        if not isinstance(payload, dict):
            invalid += 1
            if len(errors) < 20:
                errors.append(f"line {line_number}: record is not an object")
            continue
        records.append(payload)
    return records, invalid, errors


def is_alert(record: dict[str, Any]) -> bool:
    return bool(record.get("alert_id") and record.get("rule_id") and "event" not in record)


def _severity_int_from_label(label: str) -> int:
    return {"critical": 15, "high": 12, "medium": 8, "low": 4, "info": 2}.get(label, 5)


def _event_from_record(
    record: dict[str, Any],
    *,
    batch_id: str,
    ioc_index: dict[tuple[str, str], Any],
) -> Event:
    event_data = record.get("event") or {}
    collector = record.get("collector") or {}
    source = record.get("source") or {}
    destination = record.get("destination") or {}
    host = record.get("host") or {}
    user = record.get("user") or {}
    rule = record.get("rule") or {}
    network = record.get("network") or {}
    dns = record.get("dns") or {}
    question = dns.get("question") or {}

    severity_label = normalize_severity(event_data.get("severity_label"))
    observables = enrichment.extract_observables(record)
    matches = enrichment.match_observables(ioc_index, observables)
    tags = enrichment.tags_with_cti(record, matches)
    risk_score = enrichment.risk_with_cti(record, matches)

    timestamp = parse_timestamp(record.get("@timestamp")) or utcnow()
    categories = event_data.get("category")
    categories = [str(item) for item in categories] if isinstance(categories, list) else []
    rule_groups = rule.get("groups")
    rule_groups = [str(item) for item in rule_groups] if isinstance(rule_groups, list) else []
    host_ips = host.get("ip") or []

    try:
        destination_port = int(destination.get("port")) if destination.get("port") is not None else None
    except (TypeError, ValueError):
        destination_port = None
    try:
        severity = int(event_data.get("severity")) if event_data.get("severity") is not None else _severity_int_from_label(severity_label)
    except (TypeError, ValueError):
        severity = _severity_int_from_label(severity_label)

    return Event(
        event_id=str(record["event_id"]),
        event_timestamp=timestamp,
        ingest_timestamp=utcnow(),
        source_type=str(collector.get("source_type") or "unknown"),
        severity=severity,
        severity_label=severity_label,
        risk_score=risk_score,
        host_name=(host.get("name") or host.get("hostname") or (host_ips[0] if host_ips else None)),
        user_name=user.get("name"),
        source_ip=source.get("ip"),
        destination_ip=destination.get("ip"),
        destination_port=destination_port,
        protocol=(network.get("protocol") or network.get("transport")),
        dns_question=question.get("name"),
        rule_id=str(rule.get("id")) if rule.get("id") is not None else None,
        rule_name=rule.get("name"),
        rule_groups=rule_groups,
        mitre_ids=mitre.mitre_ids_for_event(record),
        action=event_data.get("action"),
        categories=categories,
        outcome=event_data.get("outcome"),
        message=record.get("message"),
        tags=tags,
        ioc_matches=matches,
        payload=record,
        batch_id=batch_id,
        created_at=utcnow(),
    )


def _alert_values(record: dict[str, Any], *, batch_id: str) -> dict[str, Any]:
    first_seen = parse_timestamp(record.get("first_seen")) or utcnow()
    last_seen = parse_timestamp(record.get("last_seen")) or first_seen
    updated_at = parse_timestamp(record.get("updated_at")) or last_seen
    tags = [str(item) for item in (record.get("tags") or [])]
    severity = normalize_severity(record.get("severity"))
    try:
        risk_score = int(record.get("risk_score")) if record.get("risk_score") is not None else risk_from_severity(severity)
    except (TypeError, ValueError):
        risk_score = risk_from_severity(severity)
    return {
        "alert_id": str(record["alert_id"]),
        "event_id": str(record["event_id"]) if record.get("event_id") else None,
        "rule_id": str(record["rule_id"]),
        "rule_level": record.get("rule_level"),
        "title": str(record.get("title") or record.get("rule_id")),
        "description": record.get("description"),
        "severity": severity,
        "severity_score": record.get("severity_score"),
        "risk_score": risk_score,
        "confidence": confidence_score(record.get("confidence")),
        "status": str(record.get("status") or "new"),
        "occurrence_count": int(record.get("occurrence_count") or 1),
        "first_seen": first_seen,
        "last_seen": last_seen,
        "updated_at": updated_at,
        "tags": tags,
        "mitre_ids": mitre.mitre_ids_for_alert(record),
        "payload": record,
        "batch_id": batch_id,
        "created_at": utcnow(),
    }


async def ingest_records(
    session: AsyncSession,
    records: list[dict[str, Any]],
    *,
    channel: str = "webhook",
    subscription_id: str | None = None,
    cursor: str | None = None,
    remote_addr: str | None = None,
    authenticated: bool = True,
    invalid_lines: int = 0,
    parse_errors: list[str] | None = None,
) -> dict[str, Any]:
    """Persist a batch and run enrichment, correlation and anomaly detection."""
    settings = get_settings()
    batch = HandoffBatch(
        id=new_id(),
        subscription_id=subscription_id,
        resource="mixed",
        channel=channel,
        status=BatchStatus.PROCESSED,
        signature_ok=authenticated,
        record_count=len(records),
        invalid_count=invalid_lines,
        cursor=cursor,
        remote_addr=remote_addr,
    )
    session.add(batch)
    await session.flush()

    ioc_index = (
        await enrichment.load_ioc_index(session) if settings.cti_enabled else {}
    )
    new_events: list[Event] = []
    new_alerts: list[Alert] = []
    duplicate_count = 0
    invalid_count = invalid_lines
    errors: list[str] = list(parse_errors or [])
    event_seen: set[str] = set()
    alert_seen: set[str] = set()

    for record in records:
        try:
            if is_alert(record):
                alert_id = str(record.get("alert_id") or "")
                if not alert_id:
                    invalid_count += 1
                    continue
                if alert_id in alert_seen:
                    duplicate_count += 1
                    continue
                alert_seen.add(alert_id)
                existing = await session.get(Alert, alert_id)
                if existing is None:
                    values = _alert_values(record, batch_id=batch.id)
                    if values["status"] not in {"new", "acknowledged", "in_progress", "closed"}:
                        values["status"] = "new"
                    alert = Alert(**values)
                    session.add(alert)
                    new_alerts.append(alert)
                else:
                    existing.occurrence_count = max(
                        existing.occurrence_count, int(record.get("occurrence_count") or 1)
                    )
                    existing.last_seen = max(
                        existing.last_seen,
                        parse_timestamp(record.get("last_seen")) or existing.last_seen,
                    )
                    existing.updated_at = utcnow()
                    incoming_status = str(record.get("status") or existing.status)
                    if incoming_status in {"new", "acknowledged", "in_progress", "closed"}:
                        existing.status = incoming_status
                    existing.risk_score = max(existing.risk_score, _alert_values(record, batch_id=batch.id)["risk_score"])
                    existing.payload = record
                    new_alerts.append(existing)
                continue

            event_id = str(record.get("event_id") or "")
            if not event_id or not isinstance(record.get("event"), dict):
                invalid_count += 1
                continue
            if event_id in event_seen:
                duplicate_count += 1
                continue
            event_seen.add(event_id)
            existing_event = await session.get(Event, event_id)
            if existing_event is not None:
                duplicate_count += 1
                continue

            event = _event_from_record(record, batch_id=batch.id, ioc_index=ioc_index)
            session.add(event)
            new_events.append(event)
            for match in event.ioc_matches:
                session.add(
                    IOCMatch(
                        ioc_id=match["ioc_id"],
                        event_id=event.event_id,
                        matched_field=match["matched_field"],
                        matched_value=match["matched_value"],
                        created_at=utcnow(),
                    )
                )
        except Exception as exc:  # one malformed record must not lose the batch
            invalid_count += 1
            if len(errors) < 20:
                errors.append(f"{type(exc).__name__}: {exc}")
            log.exception("ingest_record_failed")

    await session.flush()
    batch.event_count = len(new_events)
    batch.alert_count = len(new_alerts)
    batch.duplicate_count = duplicate_count
    batch.invalid_count = invalid_count
    if new_events and new_alerts:
        batch.resource = "mixed"
    elif new_alerts:
        batch.resource = "alerts"
    else:
        batch.resource = "events"

    correlation_stats = {"incidents_created": 0, "incidents_updated": 0, "links": 0}
    anomaly_stats = {"anomalies": 0, "incidents": 0, "max_score": 0.0}
    ml_stats = {
        "available": False,
        "scored": 0,
        "insufficient": 0,
        "anomalies": 0,
        "incidents": 0,
        "max_score": 0.0,
    }
    try:
        async with session.begin_nested():
            correlation_stats = await correlation.process_batch(session, new_events, new_alerts)
    except Exception as exc:
        batch.status = BatchStatus.PROCESSED_WITH_ERRORS
        errors.append(f"correlation: {type(exc).__name__}: {exc}")
        log.exception("correlation_failed")

    try:
        async with session.begin_nested():
            result = await anomaly_service.observe_events(session, new_events)
            anomaly_stats = {
                "anomalies": result.anomalies,
                "incidents": result.incidents,
                "max_score": result.max_score,
            }
    except Exception as exc:
        batch.status = BatchStatus.PROCESSED_WITH_ERRORS
        errors.append(f"anomaly: {type(exc).__name__}: {exc}")
        log.exception("anomaly_failed")

    try:
        async with session.begin_nested():
            ml_stats = await ml_service.apply_ml_scores(session, new_events)
    except Exception as exc:
        batch.status = BatchStatus.PROCESSED_WITH_ERRORS
        errors.append(f"ml: {type(exc).__name__}: {exc}")
        log.exception("ml_scoring_failed")

    if errors:
        batch.error = "; ".join(errors)[:4000]
        if batch.status == BatchStatus.PROCESSED:
            batch.status = BatchStatus.PROCESSED_WITH_ERRORS
    await session.commit()

    return {
        "batch_id": batch.id,
        "status": batch.status,
        "records": len(records),
        "events": len(new_events),
        "alerts": len(new_alerts),
        "duplicates": duplicate_count,
        "invalid": invalid_count,
        "incidents_created": correlation_stats.get("incidents_created", 0),
        "incidents_updated": correlation_stats.get("incidents_updated", 0),
        "links": correlation_stats.get("links", 0),
        "anomalies": anomaly_stats.get("anomalies", 0),
        "anomaly_incidents": anomaly_stats.get("incidents", 0),
        "max_anomaly_score": anomaly_stats.get("max_score", 0.0),
        "ml_available": ml_stats.get("available", False),
        "ml_scored": ml_stats.get("scored", 0),
        "ml_insufficient": ml_stats.get("insufficient", 0),
        "ml_anomalies": ml_stats.get("anomalies", 0),
        "ml_incidents": ml_stats.get("incidents", 0),
        "max_ml_score": ml_stats.get("max_score", 0.0),
        "cursor": cursor,
    }
