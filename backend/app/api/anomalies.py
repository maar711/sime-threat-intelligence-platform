"""Anomaly results and promotion to incidents."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, WriteUser
from app.db import get_session
from app.models import Anomaly, Incident, utcnow
from app.serializers import anomaly_to_dict, incident_to_dict
from app.services.audit import record_audit

router = APIRouter(tags=["anomalies"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.get("/anomalies")
async def list_anomalies(
    _user: CurrentUser,
    session: SessionDep,
    entity_type: str | None = None,
    signal: str | None = None,
    hours: int = Query(24 * 7, ge=1, le=24 * 90),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    conditions: list[Any] = [
        Anomaly.created_at >= datetime.now(UTC) - timedelta(hours=hours)
    ]
    if entity_type:
        conditions.append(Anomaly.entity_type == entity_type)
    if signal:
        conditions.append(Anomaly.signal == signal)
    total = int(
        (
            await session.execute(
                select(func.count()).select_from(Anomaly).where(*conditions)
            )
        ).scalar_one()
    )
    rows = (
        await session.execute(
            select(Anomaly)
            .where(*conditions)
            .order_by(Anomaly.score.desc(), Anomaly.created_at.desc())
            .offset(offset)
            .limit(limit)
        )
    ).scalars()
    return {
        "items": [anomaly_to_dict(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/anomalies/stats")
async def anomaly_stats(
    _user: CurrentUser,
    session: SessionDep,
    hours: int = Query(24 * 7, ge=1, le=24 * 90),
) -> dict[str, Any]:
    since = datetime.now(UTC) - timedelta(hours=hours)
    total = int(
        (
            await session.execute(
                select(func.count()).select_from(Anomaly).where(Anomaly.created_at >= since)
            )
        ).scalar_one()
    )
    avg_score = float(
        (
            await session.execute(
                select(func.avg(Anomaly.score)).where(Anomaly.created_at >= since)
            )
        ).scalar_one()
        or 0.0
    )
    top_entities = [
        {"value": value, "count": count}
        for value, count in (
            await session.execute(
                select(Anomaly.entity_value, func.count())
                .where(Anomaly.created_at >= since)
                .group_by(Anomaly.entity_value)
                .order_by(func.count().desc())
                .limit(10)
            )
        ).all()
    ]
    by_signal = dict(
        (
            await session.execute(
                select(Anomaly.signal, func.count())
                .where(Anomaly.created_at >= since)
                .group_by(Anomaly.signal)
            )
        ).all()
    )
    return {
        "total": total,
        "average_score": round(avg_score, 2),
        "top_entities": top_entities,
        "by_signal": by_signal,
        "hours": hours,
    }


@router.post("/anomalies/{anomaly_id}/promote", status_code=201)
async def promote_anomaly(
    anomaly_id: str,
    request: Request,
    user: WriteUser,
    session: SessionDep,
) -> dict[str, Any]:
    anomaly = await session.get(Anomaly, anomaly_id)
    if anomaly is None:
        raise HTTPException(status_code=404, detail="الشذوذ غير موجود")

    incident = await session.get(Incident, anomaly.incident_id) if anomaly.incident_id else None
    if incident is None:
        key = f"anomaly-manual:{anomaly.anomaly_key}"
        incident = (
            await session.execute(
                select(Incident).where(Incident.incident_key == key)
            )
        ).scalars().first()
        if incident is None:
            severity = "high" if anomaly.score >= 5 else "medium"
            incident = Incident(
                incident_key=key,
                title=f"شذوذ: {anomaly.signal} — {anomaly.entity_value}",
                description=(
                    f"درجة z={anomaly.score:.2f}، المشاهد={anomaly.observed:.0f}، "
                    f"المتوسط={anomaly.baseline_mean:.2f}."
                ),
                source="anomaly",
                severity=severity,
                risk_score=min(100, 55 + int(anomaly.score * 8)),
                confidence=min(95, 55 + int(anomaly.score * 5)),
                status="new",
                rule_id="anomaly-baseline",
                entity_type=anomaly.entity_type,
                entity_value=anomaly.entity_value,
                event_count=int(anomaly.observed),
                first_seen=anomaly.bucket_start,
                last_seen=anomaly.bucket_start,
                created_at=utcnow(),
                updated_at=utcnow(),
            )
            session.add(incident)
            await session.flush()
        anomaly.incident_id = incident.id

    await record_audit(
        session,
        actor=user.username,
        action="anomaly_promote",
        resource_type="incident",
        resource_id=incident.id,
        detail={"anomaly_id": anomaly_id},
        ip_address=_client_ip(request),
    )
    await session.commit()
    return incident_to_dict(incident)
