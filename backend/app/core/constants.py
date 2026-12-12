"""Domain constants shared by services and API."""

from __future__ import annotations

from enum import StrEnum

SEVERITIES = ("critical", "high", "medium", "low", "info")

SEVERITY_RANK = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "informational": 1,
    "info": 1,
    "unknown": 1,
}

SEVERITY_BASE_RISK = {
    "critical": 92,
    "high": 78,
    "medium": 56,
    "low": 32,
    "informational": 15,
    "info": 15,
    "unknown": 20,
}

INCIDENT_STATUSES = (
    "new",
    "triaged",
    "investigating",
    "contained",
    "closed",
    "false_positive",
)

ALERT_STATUSES = ("new", "acknowledged", "in_progress", "closed")

IOC_TYPES = ("ip", "domain", "url", "sha256", "md5", "email")

ROLE_ADMIN = "admin"
ROLE_ANALYST = "analyst"
ROLE_HUNTER = "hunter"
ROLE_VIEWER = "viewer"
ROLES = (ROLE_ADMIN, ROLE_ANALYST, ROLE_HUNTER, ROLE_VIEWER)

WRITE_ROLES = (ROLE_ADMIN, ROLE_ANALYST)
ADMIN_ROLES = (ROLE_ADMIN,)


class IncidentSource(StrEnum):
    CORRELATION = "correlation"
    ALERT = "alert"
    CTI = "cti"
    ANOMALY = "anomaly"
    MANUAL = "manual"


class BatchStatus(StrEnum):
    PROCESSED = "processed"
    PROCESSED_WITH_ERRORS = "processed_with_errors"
    REJECTED = "rejected"


class HandoffResource(StrEnum):
    EVENTS = "events"
    ALERTS = "alerts"


def normalize_severity(value: str | None) -> str:
    text = (value or "").strip().lower()
    if text in {"informational", "info"}:
        return "info"
    if text in {"critical", "high", "medium", "low"}:
        return text
    return "medium"


def severity_from_score(score: int | float | None) -> str:
    value = float(score or 0)
    if value >= 90:
        return "critical"
    if value >= 70:
        return "high"
    if value >= 45:
        return "medium"
    if value >= 20:
        return "low"
    return "info"


def risk_from_severity(label: str | None, extra: int = 0) -> int:
    base = SEVERITY_BASE_RISK.get(normalize_severity(label), 30)
    return max(0, min(100, base + extra))
