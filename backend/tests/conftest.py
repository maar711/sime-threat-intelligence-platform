"""Test configuration. Pure unit tests use temporary SQLite databases."""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def sample_event() -> dict:
    return {
        "event_id": "evt-0001",
        "event_version": "1.0",
        "@timestamp": "2026-12-07T10:00:00Z",
        "event": {
            "kind": "event",
            "category": ["authentication"],
            "type": ["start"],
            "action": "authentication_failure",
            "outcome": "failure",
            "severity": 10,
            "severity_label": "high",
            "risk_score": 60,
        },
        "message": "Failed password for invalid user admin from 203.0.113.66",
        "source": {"ip": "203.0.113.66"},
        "destination": {"ip": "10.0.0.5", "port": 22},
        "host": {"name": "web-01", "ip": ["10.0.0.5"]},
        "user": {"name": "admin"},
        "network": {"protocol": "ssh"},
        "rule": {
            "id": "5710",
            "name": "sshd: authentication failed",
            "level": 10,
            "groups": ["authentication_failed", "sshd"],
        },
        "collector": {"id": "linux-01", "source_type": "linux"},
        "pipeline": {
            "parse_ok": True,
            "normalization_ok": True,
            "validation_status": "valid",
            "quality_score": 95,
            "stages": ["parse", "normalize", "validate"],
        },
        "tags": [],
    }


@pytest.fixture()
def sample_alert() -> dict:
    return {
        "alert_id": "alert-0001",
        "event_id": "evt-0001",
        "rule_id": "5710",
        "rule_level": 10,
        "title": "هجوم تخمين كلمات المرور",
        "description": "إخفاقات مصادقة متكررة",
        "severity": "high",
        "risk_score": 80,
        "confidence": 85,
        "status": "new",
        "occurrence_count": 6,
        "first_seen": "2026-12-07T10:00:00Z",
        "last_seen": "2026-12-07T10:02:00Z",
        "updated_at": "2026-12-07T10:02:00Z",
        "tags": ["authentication", "brute-force"],
    }
