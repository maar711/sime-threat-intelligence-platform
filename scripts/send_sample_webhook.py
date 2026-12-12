"""Cross-platform signed webhook sender for testing Project 2.

Usage:
    python scripts/send_sample_webhook.py --url http://127.0.0.1:8100 --secret <secret>
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import time
import uuid
from datetime import UTC, datetime
from urllib.request import Request, urlopen


def build_events(run_id: str) -> list[dict]:
    now = datetime.now(UTC)
    events = []
    for index in range(6):
        events.append(
            {
                "event_id": f"sample-{run_id}-{index}",
                "event_version": "1.0",
                "@timestamp": now.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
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
                "collector": {"id": "sample", "source_type": "linux"},
                "pipeline": {
                    "parse_ok": True,
                    "normalization_ok": True,
                    "validation_status": "valid",
                    "quality_score": 95,
                    "stages": ["parse", "normalize", "validate"],
                },
                "tags": ["sample"],
            }
        )
    return events


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8100")
    parser.add_argument("--secret", required=True)
    parser.add_argument("--subscription", default="local-test")
    args = parser.parse_args()

    run_id = uuid.uuid4().hex[:10]
    records = build_events(run_id)
    body = ("".join(json.dumps(item, ensure_ascii=False) + "\n" for item in records)).encode(
        "utf-8"
    )
    timestamp = str(int(time.time()))
    cursor = f"sample-{run_id}"
    signature = hmac.new(
        args.secret.encode("utf-8"),
        timestamp.encode("ascii") + b"." + cursor.encode("utf-8") + b"." + body,
        hashlib.sha256,
    ).hexdigest()

    request = Request(
        f"{args.url.rstrip('/')}/api/v1/ingest/webhook",
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/x-ndjson",
            "X-SOC-Timestamp": timestamp,
            "X-SOC-Next-Cursor": cursor,
            "X-SOC-Signature": f"sha256={signature}",
            "X-SOC-Subscription-ID": args.subscription,
            "X-SOC-Event-Count": str(len(records)),
            "X-SOC-Contract-Version": "1.0",
        },
    )
    with urlopen(request, timeout=20) as response:  # noqa: S310
        print(response.status)
        print(response.read().decode("utf-8"))
    print(f"run_id={run_id}")


if __name__ == "__main__":
    main()
