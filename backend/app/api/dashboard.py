"""Dashboard overview: KPIs, distributions, timeline and recent activity."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser
from app.db import get_session
from app.models import Alert, Anomaly, Event, HandoffBatch, Incident, IOCMatch
from app.serializers import (
    batch_to_dict,
    connector_to_dict,
    incident_to_dict,
)
from app.services import mitre
from app.services.connector import get_state

router = APIRouter(tags=["dashboard"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]


async def _count(session: AsyncSession, model: Any, *conditions: Any) -> int:
    return int(
        (
            await session.execute(
                select(func.count()).select_from(model).where(*conditions)
            )
        ).scalar_one()
        or 0
    )


@router.get("/dashboard/overview")
async def overview(_user: CurrentUser, session: SessionDep) -> dict[str, Any]:
    now = datetime.now(UTC)
    last_24h = now - timedelta(hours=24)
    last_hour = now - timedelta(hours=1)

    open_statuses = ("new", "triaged", "investigating", "contained")
    events_total = await _count(session, Event)
    events_24h = await _count(session, Event, Event.event_timestamp >= last_24h)
    events_1h = await _count(session, Event, Event.event_timestamp >= last_hour)
    alerts_total = await _count(session, Alert)
    alerts_24h = await _count(session, Alert, Alert.first_seen >= last_24h)
    incidents_total = await _count(session, Incident)
    incidents_open = await _count(session, Incident, Incident.status.in_(open_statuses))
    critical_open = await _count(
        session,
        Incident,
        Incident.status.in_(open_statuses),
        Incident.severity == "critical",
    )
    anomalies_24h = await _count(session, Anomaly, Anomaly.created_at >= last_24h)
    ml_anomalies_24h = await _count(
        session,
        Anomaly,
        Anomaly.created_at >= last_24h,
        Anomaly.signal == "ml_network_flow",
    )
    ioc_matches = await _count(session, IOCMatch)
    batches_24h = await _count(session, HandoffBatch, HandoffBatch.received_at >= last_24h)

    severity_distribution = dict(
        (
            await session.execute(
                select(Incident.severity, func.count())
                .where(Incident.status.in_(open_statuses))
                .group_by(Incident.severity)
            )
        ).all()
    )
    source_distribution = dict(
        (
            await session.execute(
                select(Incident.source, func.count())
                .where(Incident.status.in_(open_statuses))
                .group_by(Incident.source)
            )
        ).all()
    )
    status_distribution = dict(
        (
            await session.execute(
                select(Incident.status, func.count()).group_by(Incident.status)
            )
        ).all()
    )

    timeline_rows = (
        await session.execute(
            select(Event.event_timestamp)
            .where(Event.event_timestamp >= last_24h)
            .order_by(Event.event_timestamp.desc())
            .limit(10000)
        )
    ).scalars().all()
    buckets: dict[str, dict[str, int]] = {}
    for index in range(24):
        moment = (now - timedelta(hours=23 - index)).replace(minute=0, second=0, microsecond=0)
        buckets[moment.strftime("%Y-%m-%dT%H:00Z")] = {"events": 0, "incidents": 0}
    for timestamp in timeline_rows:
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=UTC)
        key = timestamp.astimezone(UTC).strftime("%Y-%m-%dT%H:00Z")
        if key in buckets:
            buckets[key]["events"] += 1
    incident_rows = (
        await session.execute(
            select(Incident.created_at)
            .where(Incident.created_at >= last_24h)
            .limit(5000)
        )
    ).scalars().all()
    for timestamp in incident_rows:
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=UTC)
        key = timestamp.astimezone(UTC).strftime("%Y-%m-%dT%H:00Z")
        if key in buckets:
            buckets[key]["incidents"] += 1

    recent_incidents = (
        await session.execute(
            select(Incident).order_by(Incident.last_seen.desc()).limit(6)
        )
    ).scalars().all()
    recent_batches = (
        await session.execute(
            select(HandoffBatch).order_by(HandoffBatch.received_at.desc()).limit(5)
        )
    ).scalars().all()

    incident_techniques: dict[str, int] = {}
    rows = (
        await session.execute(
            select(Incident.mitre_techniques).order_by(Incident.last_seen.desc()).limit(2000)
        )
    ).scalars().all()
    for technique_ids in rows:
        for technique_id in technique_ids or []:
            incident_techniques[technique_id] = incident_techniques.get(technique_id, 0) + 1
    technique_names = {
        technique_id: mitre.technique_map().get(technique_id, {}).get("name_ar", technique_id)
        for technique_id in incident_techniques
    }
    top_techniques = sorted(
        [
            {
                "id": technique_id,
                "name": technique_names[technique_id],
                "count": count,
            }
            for technique_id, count in incident_techniques.items()
        ],
        key=lambda item: item["count"],
        reverse=True,
    )[:8]

    host_rows = (
        await session.execute(
            select(Event.host_name, func.count())
            .where(Event.event_timestamp >= last_24h, Event.host_name.is_not(None))
            .group_by(Event.host_name)
            .order_by(func.count().desc())
            .limit(8)
        )
    ).all()
    source_ip_rows = (
        await session.execute(
            select(Event.source_ip, func.count())
            .where(Event.event_timestamp >= last_24h, Event.source_ip.is_not(None))
            .group_by(Event.source_ip)
            .order_by(func.count().desc())
            .limit(8)
        )
    ).all()

    connector_state = await get_state(session)
    coverage = await mitre.matrix(session)
    return {
        "generated_at": now.isoformat(),
        "kpis": {
            "events_total": events_total,
            "events_24h": events_24h,
            "events_per_hour": events_1h,
            "eps": round(events_1h / 3600, 4),
            "alerts_total": alerts_total,
            "alerts_24h": alerts_24h,
            "incidents_total": incidents_total,
            "incidents_open": incidents_open,
            "critical_open": critical_open,
            "anomalies_24h": anomalies_24h,
            "ml_anomalies_24h": ml_anomalies_24h,
            "ioc_matches": ioc_matches,
            "batches_24h": batches_24h,
            "mitre_coverage_percent": coverage["summary"]["coverage_percent"],
        },
        "severity_distribution": severity_distribution,
        "source_distribution": source_distribution,
        "status_distribution": status_distribution,
        "timeline": [
            {"bucket": key, **values} for key, values in buckets.items()
        ],
        "top_techniques": top_techniques,
        "top_hosts": [{"value": value, "count": count} for value, count in host_rows],
        "top_source_ips": [
            {"value": value, "count": count} for value, count in source_ip_rows
        ],
        "recent_incidents": [incident_to_dict(row) for row in recent_incidents],
        "recent_batches": [batch_to_dict(row) for row in recent_batches],
        "connector": connector_to_dict(connector_state),
        "mitre_summary": coverage["summary"],
    }
