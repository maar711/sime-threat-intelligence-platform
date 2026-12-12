"""Explicit model → API dict serializers (stable response shapes)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.models import (
    IOC,
    Alert,
    Anomaly,
    AuditLog,
    ConnectorState,
    Event,
    HandoffBatch,
    Incident,
    IncidentNote,
    IOCMatch,
    SavedHunt,
    User,
)


def iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def user_to_dict(user: User) -> dict[str, Any]:
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": iso(user.created_at),
        "last_login_at": iso(user.last_login_at),
    }


def event_to_dict(event: Event, *, include_payload: bool = True) -> dict[str, Any]:
    data: dict[str, Any] = {
        "event_id": event.event_id,
        "timestamp": iso(event.event_timestamp),
        "ingest_timestamp": iso(event.ingest_timestamp),
        "source_type": event.source_type,
        "severity": event.severity,
        "severity_label": event.severity_label,
        "risk_score": event.risk_score,
        "host_name": event.host_name,
        "user_name": event.user_name,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "destination_port": event.destination_port,
        "protocol": event.protocol,
        "dns_question": event.dns_question,
        "rule_id": event.rule_id,
        "rule_name": event.rule_name,
        "rule_groups": event.rule_groups or [],
        "mitre_ids": event.mitre_ids or [],
        "action": event.action,
        "categories": event.categories or [],
        "outcome": event.outcome,
        "message": event.message,
        "tags": event.tags or [],
        "ioc_matches": event.ioc_matches or [],
        "anomaly_score": event.anomaly_score,
        "batch_id": event.batch_id,
        "created_at": iso(event.created_at),
    }
    if include_payload:
        data["payload"] = event.payload or {}
    return data


def alert_to_dict(alert: Alert) -> dict[str, Any]:
    return {
        "alert_id": alert.alert_id,
        "event_id": alert.event_id,
        "rule_id": alert.rule_id,
        "rule_level": alert.rule_level,
        "title": alert.title,
        "description": alert.description,
        "severity": alert.severity,
        "severity_score": alert.severity_score,
        "risk_score": alert.risk_score,
        "confidence": alert.confidence,
        "status": alert.status,
        "occurrence_count": alert.occurrence_count,
        "first_seen": iso(alert.first_seen),
        "last_seen": iso(alert.last_seen),
        "updated_at": iso(alert.updated_at),
        "tags": alert.tags or [],
        "mitre_ids": alert.mitre_ids or [],
        "payload": alert.payload or {},
        "batch_id": alert.batch_id,
        "created_at": iso(alert.created_at),
    }


def incident_to_dict(
    incident: Incident,
    *,
    notes_count: int | None = None,
) -> dict[str, Any]:
    return {
        "id": incident.id,
        "incident_key": incident.incident_key,
        "title": incident.title,
        "description": incident.description,
        "source": incident.source,
        "severity": incident.severity,
        "risk_score": incident.risk_score,
        "confidence": incident.confidence,
        "status": incident.status,
        "assignee": incident.assignee,
        "rule_id": incident.rule_id,
        "mitre_tactics": incident.mitre_tactics or [],
        "mitre_techniques": incident.mitre_techniques or [],
        "entity_type": incident.entity_type,
        "entity_value": incident.entity_value,
        "event_count": incident.event_count,
        "first_seen": iso(incident.first_seen),
        "last_seen": iso(incident.last_seen),
        "created_at": iso(incident.created_at),
        "updated_at": iso(incident.updated_at),
        "closed_at": iso(incident.closed_at),
        "notes_count": notes_count,
    }


def note_to_dict(note: IncidentNote) -> dict[str, Any]:
    return {
        "id": note.id,
        "incident_id": note.incident_id,
        "author": note.author,
        "body": note.body,
        "created_at": iso(note.created_at),
    }


def batch_to_dict(batch: HandoffBatch) -> dict[str, Any]:
    return {
        "id": batch.id,
        "subscription_id": batch.subscription_id,
        "resource": batch.resource,
        "channel": batch.channel,
        "status": batch.status,
        "signature_ok": batch.signature_ok,
        "record_count": batch.record_count,
        "event_count": batch.event_count,
        "alert_count": batch.alert_count,
        "duplicate_count": batch.duplicate_count,
        "invalid_count": batch.invalid_count,
        "cursor": batch.cursor,
        "remote_addr": batch.remote_addr,
        "error": batch.error,
        "received_at": iso(batch.received_at),
    }


def ioc_to_dict(ioc: IOC) -> dict[str, Any]:
    return {
        "id": ioc.id,
        "ioc_type": ioc.ioc_type,
        "value": ioc.value,
        "source": ioc.source,
        "confidence": ioc.confidence,
        "severity": ioc.severity,
        "tags": ioc.tags or [],
        "description": ioc.description,
        "is_active": ioc.is_active,
        "first_seen": iso(ioc.first_seen),
        "last_seen": iso(ioc.last_seen),
        "created_at": iso(ioc.created_at),
    }


def ioc_match_to_dict(match: IOCMatch, *, ioc: IOC | None = None) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": match.id,
        "ioc_id": match.ioc_id,
        "event_id": match.event_id,
        "matched_field": match.matched_field,
        "matched_value": match.matched_value,
        "created_at": iso(match.created_at),
    }
    if ioc is not None:
        data["ioc"] = ioc_to_dict(ioc)
    return data


def anomaly_to_dict(anomaly: Anomaly) -> dict[str, Any]:
    return {
        "id": anomaly.id,
        "anomaly_key": anomaly.anomaly_key,
        "entity_type": anomaly.entity_type,
        "entity_value": anomaly.entity_value,
        "signal": anomaly.signal,
        "score": round(anomaly.score, 2),
        "observed": anomaly.observed,
        "baseline_mean": round(anomaly.baseline_mean, 2),
        "baseline_std": round(anomaly.baseline_std, 2),
        "bucket_start": iso(anomaly.bucket_start),
        "incident_id": anomaly.incident_id,
        "created_at": iso(anomaly.created_at),
    }


def hunt_to_dict(hunt: SavedHunt) -> dict[str, Any]:
    return {
        "id": hunt.id,
        "name": hunt.name,
        "description": hunt.description,
        "query": hunt.query or {},
        "owner": hunt.owner,
        "created_at": iso(hunt.created_at),
    }


def audit_to_dict(entry: AuditLog) -> dict[str, Any]:
    return {
        "id": entry.id,
        "actor": entry.actor,
        "action": entry.action,
        "resource_type": entry.resource_type,
        "resource_id": entry.resource_id,
        "detail": entry.detail or {},
        "ip_address": entry.ip_address,
        "created_at": iso(entry.created_at),
    }


def connector_to_dict(state: ConnectorState) -> dict[str, Any]:
    return {
        "enabled": state.enabled,
        "base_url": state.base_url,
        "username": state.username,
        "has_password": bool(state.password),
        "has_token": bool(state.bearer_token),
        "events_subscription_id": state.events_subscription_id,
        "alerts_subscription_id": state.alerts_subscription_id,
        "events_cursor": state.events_cursor,
        "alerts_cursor": state.alerts_cursor,
        "last_pull_at": iso(state.last_pull_at),
        "last_success_at": iso(state.last_success_at),
        "last_error": state.last_error,
        "records_pulled": state.records_pulled,
        "updated_at": iso(state.updated_at),
    }
