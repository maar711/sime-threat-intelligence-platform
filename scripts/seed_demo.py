"""Seed a realistic demo dataset into Project 2.

Run from the repository root:

    cd backend
    python ../scripts/seed_demo.py

The script is idempotent for event IDs: re-running it does not duplicate events,
but may update the same incidents.
"""

from __future__ import annotations

import asyncio
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND))

from sqlalchemy import func, select  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.db import init_db, session_scope  # noqa: E402
from app.models import Anomaly, Incident  # noqa: E402
from app.services.bootstrap import bootstrap_admin, seed_iocs  # noqa: E402
from app.services.connector import ensure_state  # noqa: E402
from app.services.ingest import ingest_records  # noqa: E402


def event(
    *,
    event_id: str,
    timestamp: datetime,
    source_ip: str,
    host: str,
    user: str,
    action: str,
    outcome: str,
    severity_label: str,
    message: str,
    groups: list[str],
    categories: list[str],
    source_type: str = "linux",
    destination_ip: str | None = None,
    destination_port: int | None = None,
) -> dict:
    return {
        "event_id": event_id,
        "event_version": "1.0",
        "@timestamp": timestamp.isoformat().replace("+00:00", "Z"),
        "event": {
            "kind": "event",
            "category": categories,
            "type": ["start"],
            "action": action,
            "outcome": outcome,
            "severity": {"critical": 15, "high": 12, "medium": 8, "low": 4, "info": 2}.get(
                severity_label, 5
            ),
            "severity_label": severity_label,
        },
        "message": message,
        "source": {"ip": source_ip},
        "destination": {"ip": destination_ip, "port": destination_port},
        "host": {"name": host, "ip": [destination_ip] if destination_ip else []},
        "user": {"name": user},
        "rule": {
            "id": "demo-rule",
            "name": "Demo detection rule",
            "level": 10,
            "groups": groups,
        },
        "collector": {"id": "demo-collector", "source_type": source_type},
        "pipeline": {
            "parse_ok": True,
            "normalization_ok": True,
            "validation_status": "valid",
            "quality_score": 96,
            "stages": ["parse", "normalize", "validate"],
        },
        "tags": [],
    }


def build_scenarios() -> list[tuple[str, list[dict]]]:
    now = datetime.now(UTC).replace(second=0, microsecond=0)
    scenarios: list[tuple[str, list[dict]]] = []

    brute = []
    for index in range(6):
        brute.append(
            event(
                event_id=f"demo-brute-{index}",
                timestamp=now - timedelta(minutes=10) + timedelta(seconds=index * 20),
                source_ip="203.0.113.66",
                destination_ip="10.0.0.5",
                destination_port=22,
                host="web-01",
                user="admin",
                action="authentication_failure",
                outcome="failure",
                severity_label="high",
                message="Failed password for invalid user admin from 203.0.113.66 port 51515",
                groups=["authentication_failed", "sshd"],
                categories=["authentication"],
            )
        )
    brute.append(
        event(
            event_id="demo-brute-success",
            timestamp=now - timedelta(minutes=9),
            source_ip="203.0.113.66",
            destination_ip="10.0.0.5",
            destination_port=22,
            host="web-01",
            user="admin",
            action="authentication_success",
            outcome="success",
            severity_label="high",
            message="Accepted password for admin from 203.0.113.66",
            groups=["authentication_success", "sshd"],
            categories=["authentication"],
        )
    )
    scenarios.append(("brute-force", brute))

    scan = []
    for port in range(1, 17):
        scan.append(
            event(
                event_id=f"demo-scan-{port}",
                timestamp=now - timedelta(minutes=8) + timedelta(seconds=port),
                source_ip="198.51.100.23",
                destination_ip="10.0.0.20",
                destination_port=port,
                host="fw-edge",
                user="",
                action="connection_attempt",
                outcome="failure",
                severity_label="medium",
                message=f"Connection attempt to 10.0.0.20:{port} denied",
                groups=["firewall"],
                categories=["network"],
                source_type="firewall",
            )
        )
    scenarios.append(("port-scan", scan))

    scenarios.append(
        (
            "web-attack",
            [
                event(
                    event_id="demo-web-sqli",
                    timestamp=now - timedelta(minutes=7),
                    source_ip="198.51.100.23",
                    destination_ip="10.0.0.30",
                    destination_port=443,
                    host="web-02",
                    user="",
                    action="web_attack",
                    outcome="failure",
                    severity_label="high",
                    message="SQL injection attempt blocked: union select from information_schema",
                    groups=["web_attack", "waf"],
                    categories=["web"],
                    source_type="web_server",
                )
            ],
        )
    )

    scenarios.append(
        (
            "malware",
            [
                event(
                    event_id="demo-malware",
                    timestamp=now - timedelta(minutes=6),
                    source_ip="10.0.0.44",
                    host="ws-07",
                    user="mohammed",
                    action="malware_detected",
                    outcome="success",
                    severity_label="critical",
                    message="Ransomware behavior detected: mass file encryption",
                    groups=["malware", "ransomware"],
                    categories=["malware"],
                    source_type="windows",
                )
            ],
        )
    )

    # Quiet baseline for db-01 followed by a burst in the most recent bucket.
    baseline = []
    bucket_seconds = get_settings().anomaly_bucket_seconds
    buckets = get_settings().anomaly_min_samples + 1
    for bucket in range(buckets):
        count = 1 if bucket < buckets - 1 else 14
        for index in range(count):
            baseline.append(
                event(
                    event_id=f"demo-baseline-{bucket}-{index}",
                    timestamp=now
                    - timedelta(seconds=bucket_seconds * (buckets - bucket))
                    + timedelta(seconds=index * 5),
                    source_ip="10.0.0.50",
                    destination_ip="10.0.0.5",
                    destination_port=22,
                    host="db-01",
                    user="backup",
                    action="authentication_failure" if bucket == buckets - 1 else "session_open",
                    outcome="failure" if bucket == buckets - 1 else "success",
                    severity_label="info",
                    message="failed password for backup" if bucket == buckets - 1 else "session opened",
                    groups=["sshd"],
                    categories=["authentication"],
                )
            )
    scenarios.append(("anomaly-baseline", baseline))

    noise = []
    for index in range(30):
        noise.append(
            event(
                event_id=f"demo-noise-{index}",
                timestamp=now - timedelta(minutes=30) + timedelta(seconds=index * 40),
                source_ip=f"10.0.0.{100 + index % 10}",
                destination_ip="10.0.0.5",
                destination_port=443,
                host=f"app-{index % 4 + 1:02d}",
                user="svc-app",
                action="network_connection",
                outcome="success",
                severity_label="info",
                message="TLS connection established",
                groups=["network"],
                categories=["network"],
                source_type="application",
            )
        )
    scenarios.append(("normal-noise", noise))
    return scenarios


async def main() -> None:
    await init_db()
    async with session_scope() as session:
        await bootstrap_admin(session)
        seeded = await seed_iocs(session)
        await ensure_state(session)

        total_events = 0
        for name, records in build_scenarios():
            result = await ingest_records(
                session,
                records,
                channel="webhook",
                subscription_id="demo",
                authenticated=True,
            )
            total_events += result["events"]
            print(
                f"[{name}] events={result['events']} duplicates={result['duplicates']} "
                f"incidents={result['incidents_created']} anomalies={result['anomalies']}"
            )

        incidents = int(
            (await session.execute(select(func.count()).select_from(Incident))).scalar_one()
        )
        anomalies = int(
            (await session.execute(select(func.count()).select_from(Anomaly))).scalar_one()
        )
        print(
            f"\nDone. new_iocs={seeded} events_inserted={total_events} "
            f"incidents_total={incidents} anomalies_total={anomalies}"
        )
        print("Open the dashboard at http://localhost:5273")


if __name__ == "__main__":
    asyncio.run(main())
