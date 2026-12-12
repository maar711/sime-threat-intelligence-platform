"""Unit tests for correlation conditions and MITRE mapping."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from app.models import Event
from app.services import mitre
from app.services.correlation import _entity, _event_matches, rules

pytestmark = pytest.mark.unit


def _event(**overrides) -> Event:
    values = {
        "event_id": "e1",
        "event_timestamp": datetime(2026, 12, 7, 10, 0, tzinfo=UTC),
        "source_type": "linux",
        "severity": 10,
        "severity_label": "high",
        "action": "authentication_failure",
        "categories": ["authentication"],
        "outcome": "failure",
        "message": "Failed password for invalid user admin",
        "source_ip": "203.0.113.66",
        "host_name": "web-01",
        "user_name": "admin",
        "rule_groups": ["authentication_failed"],
    }
    values.update(overrides)
    return Event(**values)


def test_brute_force_rule_matches_failed_login() -> None:
    rule = next(item for item in rules() if item["id"] == "corr-brute-force")
    assert _event_matches(_event(), rule["conditions"]) is True


def test_brute_force_rule_rejects_success() -> None:
    rule = next(item for item in rules() if item["id"] == "corr-brute-force")
    assert (
        _event_matches(
            _event(action="authentication_success", outcome="success"),
            rule["conditions"],
        )
        is False
    )


def test_entity_extraction() -> None:
    event = _event()
    assert _entity(event, "source_ip") == ("source_ip", "203.0.113.66")
    assert _entity(event, "host") == ("host", "web-01")
    assert _entity(event, "user") == ("user", "admin")


def test_mitre_keyword_mapping() -> None:
    record = {
        "message": "SQL injection attempt detected: union select",
        "event": {"category": ["web"], "action": "web_attack"},
        "rule": {"name": "web attack"},
    }
    ids = mitre.mitre_ids_for_event(record)
    assert "T1190" in ids


def test_mitre_explicit_ids_are_preserved() -> None:
    record = {"rule": {"mitre": {"id": ["T1110", "T1078"]}}}
    assert mitre.mitre_ids_for_event(record) == ["T1110", "T1078"]


def test_tactics_for_technique() -> None:
    assert "TA0006" in mitre.tactics_for(["T1110"])
