"""Project 1 initial alerts inbox and lifecycle."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.responses import Response

from app.core.security import CurrentUser, WriteUser
from app.db import get_session
from app.models import Alert, Event, Incident, IncidentEvent, utcnow
from app.schemas import AlertUpdateRequest
from app.serializers import alert_to_dict, incident_to_dict
from app.services.audit import record_audit

router = APIRouter(tags=["alerts"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.get("/alerts")
async def list_alerts(
    _user: CurrentUser,
    session: SessionDep,
    q: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    hours: int = Query(24 * 7, ge=1, le=24 * 90),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    conditions: list[Any] = [Alert.first_seen >= datetime.now(UTC) - timedelta(hours=hours)]
    if severity:
        conditions.append(Alert.severity.in_([item.strip() for item in severity.split(",") if item.strip()]))
    if status:
        conditions.append(Alert.status.in_([item.strip() for item in status.split(",") if item.strip()]))
    if q:
        pattern = f"%{q.lower()}%"
        conditions.append(
            or_(
                func.lower(func.coalesce(Alert.title, "")).like(pattern),
                func.lower(func.coalesce(Alert.description, "")).like(pattern),
                func.lower(Alert.rule_id).like(pattern),
                func.lower(Alert.alert_id).like(pattern),
            )
        )
    total = int(
        (
            await session.execute(
                select(func.count()).select_from(Alert).where(*conditions)
            )
        ).scalar_one()
    )
    rows = (
        await session.execute(
            select(Alert)
            .where(*conditions)
            .order_by(Alert.last_seen.desc())
            .offset(offset)
            .limit(limit)
        )
    ).scalars()
    return {
        "items": [alert_to_dict(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/alerts/export.ndjson")
async def export_alerts(
    _user: CurrentUser,
    session: SessionDep,
    q: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    hours: int = Query(24 * 7, ge=1, le=24 * 90),
    limit: int = Query(2000, ge=1, le=5000),
) -> Response:
    conditions: list[Any] = [Alert.first_seen >= datetime.now(UTC) - timedelta(hours=hours)]
    if severity:
        conditions.append(Alert.severity.in_([item.strip() for item in severity.split(",") if item.strip()]))
    if status:
        conditions.append(Alert.status.in_([item.strip() for item in status.split(",") if item.strip()]))
    if q:
        pattern = f"%{q.lower()}%"
        conditions.append(
            or_(
                func.lower(func.coalesce(Alert.title, "")).like(pattern),
                func.lower(func.coalesce(Alert.description, "")).like(pattern),
                func.lower(Alert.rule_id).like(pattern),
                func.lower(Alert.alert_id).like(pattern),
            )
        )
    rows = (
        await session.execute(
            select(Alert)
            .where(*conditions)
            .order_by(Alert.last_seen.desc())
            .limit(limit)
        )
    ).scalars()
    body = "".join(
        json.dumps(alert_to_dict(row), ensure_ascii=False, default=str) + "\n"
        for row in rows
    )
    return Response(
        content=body,
        media_type="application/x-ndjson",
        headers={
            "Content-Disposition": 'attachment; filename="alerts.ndjson"',
            "X-Alert-Count": str(body.count("\n")),
        },
    )


@router.get("/alerts/{alert_id}")
async def alert_detail(
    alert_id: str,
    _user: CurrentUser,
    session: SessionDep,
) -> dict[str, Any]:
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="التنبيه غير موجود")
    data = alert_to_dict(alert)
    if alert.event_id:
        event = await session.get(Event, alert.event_id)
        if event is not None:
            data["event"] = {
                "event_id": event.event_id,
                "timestamp": event.event_timestamp,
                "host_name": event.host_name,
                "user_name": event.user_name,
                "source_ip": event.source_ip,
                "message": event.message,
            }
    return data


@router.patch("/alerts/{alert_id}")
async def update_alert(
    alert_id: str,
    payload: AlertUpdateRequest,
    request: Request,
    user: WriteUser,
    session: SessionDep,
) -> dict[str, Any]:
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="التنبيه غير موجود")
    alert.status = payload.status
    alert.updated_at = utcnow()
    await record_audit(
        session,
        actor=user.username,
        action="alert_update",
        resource_type="alert",
        resource_id=alert_id,
        detail={"status": payload.status},
        ip_address=_client_ip(request),
    )
    await session.commit()
    return alert_to_dict(alert)


@router.post("/alerts/{alert_id}/promote", status_code=201)
async def promote_alert(
    alert_id: str,
    request: Request,
    user: WriteUser,
    session: SessionDep,
) -> dict[str, Any]:
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="التنبيه غير موجود")

    key = f"alert-manual:{alert_id}"
    existing = (
        await session.execute(
            select(Incident).where(Incident.incident_key == key)
        )
    ).scalars().first()
    if existing is not None:
        return incident_to_dict(existing)

    event = await session.get(Event, alert.event_id) if alert.event_id else None
    incident = Incident(
        incident_key=key,
        title=alert.title,
        description=alert.description or "أُنشئ يدوياً من تنبيه المشروع الأول.",
        source="manual",
        severity=alert.severity,
        risk_score=alert.risk_score,
        confidence=alert.confidence or 75,
        status="new",
        rule_id=alert.rule_id,
        mitre_techniques=alert.mitre_ids or [],
        entity_type="host" if event and event.host_name else "alert",
        entity_value=(event.host_name if event and event.host_name else alert.rule_id),
        event_count=alert.occurrence_count,
        first_seen=alert.first_seen,
        last_seen=alert.last_seen,
        created_at=utcnow(),
        updated_at=utcnow(),
    )
    session.add(incident)
    await session.flush()
    if alert.event_id:
        session.add(
            IncidentEvent(
                incident_id=incident.id,
                event_id=alert.event_id,
                added_at=utcnow(),
            )
        )
    await record_audit(
        session,
        actor=user.username,
        action="incident_create",
        resource_type="incident",
        resource_id=incident.id,
        detail={"from_alert": alert_id},
        ip_address=_client_ip(request),
    )
    await session.commit()
    return incident_to_dict(incident)
