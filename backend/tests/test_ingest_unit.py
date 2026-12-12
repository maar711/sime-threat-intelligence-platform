"""Unit tests for signed webhook parsing and observable extraction."""

from __future__ import annotations

import hashlib
import hmac
import json
import time

import pytest

from app.services.enrichment import extract_observables
from app.services.ingest import parse_ndjson, verify_signature

pytestmark = pytest.mark.unit


def _sign(secret: str, timestamp: str, cursor: str, body: bytes) -> str:
    digest = hmac.new(
        secret.encode(),
        timestamp.encode() + b"." + cursor.encode() + b"." + body,
        hashlib.sha256,
    ).hexdigest()
    return f"sha256={digest}"


def test_verify_signature_accepts_valid_hmac() -> None:
    secret = "x" * 48
    body = b'{"event_id":"1"}\n'
    timestamp = str(int(time.time()))
    cursor = "2026-12-07T10:00:00Z|evt-1"
    signature = _sign(secret, timestamp, cursor, body)
    ok, reason = verify_signature(
        secret=secret, timestamp=timestamp, cursor=cursor, signature=signature, body=body
    )
    assert ok is True
    assert reason is None


def test_verify_signature_rejects_tampered_body() -> None:
    secret = "x" * 48
    body = b'{"event_id":"1"}\n'
    timestamp = str(int(time.time()))
    cursor = "cursor"
    signature = _sign(secret, timestamp, cursor, body)
    ok, reason = verify_signature(
        secret=secret,
        timestamp=timestamp,
        cursor=cursor,
        signature=signature,
        body=body + b" ",
    )
    assert ok is False
    assert reason == "signature_mismatch"


def test_verify_signature_rejects_replay_outside_window() -> None:
    secret = "x" * 48
    body = b"{}"
    timestamp = str(int(time.time()) - 3600)
    cursor = "c"
    signature = _sign(secret, timestamp, cursor, body)
    ok, reason = verify_signature(
        secret=secret, timestamp=timestamp, cursor=cursor, signature=signature, body=body
    )
    assert ok is False
    assert reason == "timestamp_out_of_window"


def test_parse_ndjson_isolates_invalid_lines(sample_event: dict) -> None:
    body = (json.dumps(sample_event) + "\nnot-json\n").encode()
    records, invalid, errors = parse_ndjson(body)
    assert len(records) == 1
    assert invalid == 1
    assert errors


def test_extract_observables_covers_network_and_file_fields(sample_event: dict) -> None:
    sample_event["file"] = {"hash": {"sha256": "ABC123"}}
    sample_event["dns"] = {"question": {"name": "C2.Example.NET."}}
    observables = extract_observables(sample_event)
    values = {(item[0], item[1]) for item in observables}
    assert ("ip", "203.0.113.66") in values
    assert ("ip", "10.0.0.5") in values
    assert ("sha256", "abc123") in values
    assert ("domain", "c2.example.net") in values
