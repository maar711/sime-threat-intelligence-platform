"""Normalized event explorer, export and aggregates."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.responses import Response

from app.core.security import CurrentUser
from app.db import get_session
from app.models import Event, Incident, IncidentEvent
from app.serializers import event_to_dict, incident_to_dict
from app.services.query import event_aggregates, fetch_events, split_csv

router = APIRouter(tags=["events"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]


def _filters(
    q: str | None,
    severity: str | None,
    source_type: str | None,
    host: str | None,
    user: str | None,
    source_ip: str | None,
    technique: str | None,
    tag: str | None,
    outcome: str | None,
    hours: int,
    time_from: datetime | None,
    time_to: datetime | None,
) -> dict[str, Any]:
    return {
        "q": q,
        "severities": split_csv(severity),
        "source_types": split_csv(source_type),
        "host": host,
        "user": user,
        "source_ip": source_ip,
        "technique": technique,
        "tag": tag,
        "outcome": outcome,
        "hours": hours,
        "time_from": time_from,
        "time_to": time_to,
    }


@router.get("/events")
async def list_events(
    _user: CurrentUser,
    session: SessionDep,
    q: str | None = None,
    severity: str | None = None,
    source_type: str | None = None,
    host: str | None = None,
    user: str | None = None,
    source_ip: str | None = None,
    technique: str | None = None,
    tag: str | None = None,
    outcome: str | None = None,
    hours: int = Query(24, ge=1, le=24 * 90),
    time_from: datetime | None = None,
    time_to: datetime | None = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    sort: str = Query("desc", pattern="^(asc|desc)$"),
) -> dict[str, Any]:
    filters = _filters(
        q, severity, source_type, host, user, source_ip, technique, tag, outcome,
        hours, time_from, time_to,
    )
    rows, total = await fetch_events(
        session, limit=limit, offset=offset, sort=sort, **filters
    )
    return {
        "items": [event_to_dict(row, include_payload=False) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/events/aggregates")
async def aggregates(
    _user: CurrentUser,
    session: SessionDep,
    q: str | None = None,
    severity: str | None = None,
    source_type: str | None = None,
    host: str | None = None,
    user: str | None = None,
    source_ip: str | None = None,
    technique: str | None = None,
    tag: str | None = None,
    outcome: str | None = None,
    hours: int = Query(24, ge=1, le=24 * 90),
) -> dict[str, Any]:
    filters = _filters(
        q, severity, source_type, host, user, source_ip, technique, tag, outcome,
        hours, None, None,
    )
    return await event_aggregates(session, **filters)


@router.get("/events/export.ndjson")
async def export_events(
    _user: CurrentUser,
    session: SessionDep,
    q: str | None = None,
    severity: str | None = None,
    source_type: str | None = None,
    host: str | None = None,
    user: str | None = None,
    source_ip: str | None = None,
    technique: str | None = None,
    tag: str | None = None,
    outcome: str | None = None,
    hours: int = Query(24, ge=1, le=24 * 90),
    limit: int = Query(2000, ge=1, le=5000),
) -> Response:
    filters = _filters(
        q, severity, source_type, host, user, source_ip, technique, tag, outcome,
        hours, None, None,
    )
    rows, total = await fetch_events(session, limit=limit, offset=0, sort="asc", **filters)
    body = "".join(
        json.dumps(event_to_dict(row), ensure_ascii=False, default=str) + "\n"
        for row in rows
    )
    return Response(
        content=body,
        media_type="application/x-ndjson",
        headers={
            "Content-Disposition": 'attachment; filename="events.ndjson"',
            "X-Event-Count": str(len(rows)),
            "X-Total-Matched": str(total),
        },
    )


@router.get("/events/{event_id}")
async def event_detail(
    event_id: str,
    _user: CurrentUser,
    session: SessionDep,
) -> dict[str, Any]:
    event = await session.get(Event, event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="الحدث غير موجود")

    links = (
        await session.execute(
            select(IncidentEvent.incident_id).where(IncidentEvent.event_id == event_id)
        )
    ).scalars().all()
    incidents: list[dict[str, Any]] = []
    if links:
        rows = (
            await session.execute(select(Incident).where(Incident.id.in_(links)))
        ).scalars().all()
        incidents = [incident_to_dict(row) for row in rows]

    payload = event_to_dict(event)
    payload["related_incidents"] = incidents
    return payload
