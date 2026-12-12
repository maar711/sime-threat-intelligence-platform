"""Incident management: list, detail, timeline, notes, lifecycle and export."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import risk_from_severity
from app.core.security import CurrentUser, WriteUser
from app.db import get_session
from app.models import Event, Incident, IncidentEvent, IncidentNote, new_id, utcnow
from app.schemas import (
    IncidentCreateRequest,
    IncidentEventLinkRequest,
    IncidentUpdateRequest,
    NoteCreateRequest,
)
from app.serializers import event_to_dict, incident_to_dict, iso, note_to_dict
from app.services.audit import record_audit

router = APIRouter(tags=["incidents"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.get("/incidents")
async def list_incidents(
    _user: CurrentUser,
    session: SessionDep,
    q: str | None = None,
    status: str | None = None,
    severity: str | None = None,
    source: str | None = None,
    assignee: str | None = None,
    hours: int = Query(24 * 30, ge=1, le=24 * 180),
    sort: str = Query("updated", pattern="^(updated|risk|first_seen|last_seen)$"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    conditions: list[Any] = [
        Incident.last_seen >= datetime.now(UTC) - timedelta(hours=hours)
    ]
    if status:
        conditions.append(Incident.status.in_([item.strip() for item in status.split(",") if item.strip()]))
    if severity:
        conditions.append(Incident.severity.in_([item.strip() for item in severity.split(",") if item.strip()]))
    if source:
        conditions.append(Incident.source.in_([item.strip() for item in source.split(",") if item.strip()]))
    if assignee:
        conditions.append(Incident.assignee == assignee)
    if q:
        pattern = f"%{q.lower()}%"
        conditions.append(
            or_(
                func.lower(Incident.title).like(pattern),
                func.lower(func.coalesce(Incident.description, "")).like(pattern),
                func.lower(func.coalesce(Incident.entity_value, "")).like(pattern),
                func.lower(func.coalesce(Incident.rule_id, "")).like(pattern),
            )
        )

    total = int(
        (
            await session.execute(
                select(func.count()).select_from(Incident).where(*conditions)
            )
        ).scalar_one()
    )
    order = {
        "updated": Incident.updated_at.desc(),
        "risk": Incident.risk_score.desc(),
        "first_seen": Incident.first_seen.desc(),
        "last_seen": Incident.last_seen.desc(),
    }[sort]
    rows = (
        await session.execute(
            select(Incident).where(*conditions).order_by(order).offset(offset).limit(limit)
        )
    ).scalars()
    return {
        "items": [incident_to_dict(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.post("/incidents", status_code=201)
async def create_manual_incident(
    payload: IncidentCreateRequest,
    request: Request,
    user: WriteUser,
    session: SessionDep,
) -> dict[str, Any]:
    incident_id = new_id()
    events: list[Event] = []
    if payload.event_ids:
        events = list(
            (
                await session.execute(
                    select(Event).where(Event.event_id.in_(payload.event_ids))
                )
            ).scalars()
        )
    first_seen = min((event.event_timestamp for event in events), default=utcnow())
    last_seen = max((event.event_timestamp for event in events), default=first_seen)
    entity_type = payload.entity_type
    entity_value = payload.entity_value
    if not entity_value and events:
        primary = events[0]
        if primary.host_name:
            entity_type, entity_value = "host", primary.host_name
        elif primary.source_ip:
            entity_type, entity_value = "source_ip", primary.source_ip
        elif primary.user_name:
            entity_type, entity_value = "user", primary.user_name
    incident = Incident(
        id=incident_id,
        incident_key=f"manual:{incident_id}",
        title=payload.title,
        description=payload.description,
        source="manual",
        severity=payload.severity,
        risk_score=payload.risk_score
        if payload.risk_score is not None
        else risk_from_severity(payload.severity),
        confidence=payload.confidence,
        status="new",
        assignee=payload.assignee,
        mitre_tactics=payload.mitre_tactics,
        mitre_techniques=payload.mitre_techniques,
        entity_type=entity_type,
        entity_value=entity_value,
        event_count=len(events),
        first_seen=first_seen,
        last_seen=last_seen,
        created_at=utcnow(),
        updated_at=utcnow(),
    )
    session.add(incident)
    for event in events:
        session.add(
            IncidentEvent(
                incident_id=incident_id,
                event_id=event.event_id,
                added_at=utcnow(),
            )
        )
    await record_audit(
        session,
        actor=user.username,
        action="incident_create",
        resource_type="incident",
        resource_id=incident_id,
        detail={"manual": True, "events": len(events)},
        ip_address=_client_ip(request),
    )
    await session.commit()
    return incident_to_dict(incident, notes_count=0)


@router.get("/incidents/{incident_id}")
async def incident_detail(
    incident_id: str,
    _user: CurrentUser,
    session: SessionDep,
) -> dict[str, Any]:
    incident = await session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="الحادث غير موجود")

    links = (
        await session.execute(
            select(IncidentEvent.event_id)
            .where(IncidentEvent.incident_id == incident_id)
            .order_by(IncidentEvent.added_at.desc())
            .limit(200)
        )
    ).scalars().all()
    events = []
    if links:
        rows = (
            await session.execute(
                select(Event).where(Event.event_id.in_(links)).order_by(Event.event_timestamp.desc())
            )
        ).scalars().all()
        events = [event_to_dict(row, include_payload=False) for row in rows]

    notes = (
        await session.execute(
            select(IncidentNote)
            .where(IncidentNote.incident_id == incident_id)
            .order_by(IncidentNote.created_at.desc())
        )
    ).scalars().all()

    data = incident_to_dict(incident, notes_count=len(notes))
    data["events"] = events
    data["notes"] = [note_to_dict(row) for row in notes]
    data["timeline"] = _timeline(events, [note_to_dict(row) for row in notes])
    return data


@router.get("/incidents/{incident_id}/timeline")
async def incident_timeline(
    incident_id: str,
    _user: CurrentUser,
    session: SessionDep,
) -> dict[str, Any]:
    incident = await session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="الحادث غير موجود")
    links = (
        await session.execute(
            select(IncidentEvent.event_id).where(IncidentEvent.incident_id == incident_id)
        )
    ).scalars().all()
    events = []
    if links:
        rows = (
            await session.execute(select(Event).where(Event.event_id.in_(links)))
        ).scalars().all()
        events = [event_to_dict(row, include_payload=False) for row in rows]
    notes = (
        await session.execute(
            select(IncidentNote).where(IncidentNote.incident_id == incident_id)
        )
    ).scalars().all()
    return {"timeline": _timeline(events, [note_to_dict(row) for row in notes])}


def _timeline(events: list[dict[str, Any]], notes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for event in events:
        items.append(
            {
                "type": "event",
                "timestamp": event.get("timestamp"),
                "event_id": event.get("event_id"),
                "title": event.get("message") or event.get("rule_name") or "حدث",
                "severity": event.get("severity_label"),
                "actor": event.get("user_name") or event.get("host_name"),
            }
        )
    for note in notes:
        items.append(
            {
                "type": "note",
                "timestamp": note.get("created_at"),
                "title": note.get("body"),
                "actor": note.get("author"),
            }
        )
    items.sort(key=lambda item: item.get("timestamp") or "", reverse=True)
    return items[:300]


@router.patch("/incidents/{incident_id}")
async def update_incident(
    incident_id: str,
    payload: IncidentUpdateRequest,
    request: Request,
    user: WriteUser,
    session: SessionDep,
) -> dict[str, Any]:
    incident = await session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="الحادث غير موجود")
    before = {"status": incident.status, "severity": incident.severity, "assignee": incident.assignee}
    if payload.status is not None:
        incident.status = payload.status
        if payload.status in {"closed", "false_positive"}:
            incident.closed_at = utcnow()
        else:
            incident.closed_at = None
    if payload.severity is not None:
        incident.severity = payload.severity
    if payload.assignee is not None:
        incident.assignee = payload.assignee or None
    incident.updated_at = utcnow()
    await record_audit(
        session,
        actor=user.username,
        action="incident_update",
        resource_type="incident",
        resource_id=incident.id,
        detail={
            "before": before,
            "after": {
                "status": incident.status,
                "severity": incident.severity,
                "assignee": incident.assignee,
            },
        },
        ip_address=_client_ip(request),
    )
    await session.commit()
    return incident_to_dict(incident)


@router.post("/incidents/{incident_id}/events")
async def link_incident_events(
    incident_id: str,
    payload: IncidentEventLinkRequest,
    request: Request,
    user: WriteUser,
    session: SessionDep,
) -> dict[str, Any]:
    incident = await session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="الحادث غير موجود")
    existing = set(
        (
            await session.execute(
                select(IncidentEvent.event_id).where(
                    IncidentEvent.incident_id == incident_id,
                    IncidentEvent.event_id.in_(payload.ids),
                )
            )
        ).scalars()
    )
    events = list(
        (
            await session.execute(
                select(Event).where(Event.event_id.in_(payload.ids))
            )
        ).scalars()
    )
    found = {event.event_id for event in events}
    linked = 0
    for event in events:
        if event.event_id in existing:
            continue
        session.add(
            IncidentEvent(
                incident_id=incident_id,
                event_id=event.event_id,
                added_at=utcnow(),
            )
        )
        linked += 1
    if events:
        incident.first_seen = min(incident.first_seen, *(event.event_timestamp for event in events))
        incident.last_seen = max(incident.last_seen, *(event.event_timestamp for event in events))
    await session.flush()
    incident.event_count = int(
        (
            await session.execute(
                select(func.count()).select_from(IncidentEvent).where(
                    IncidentEvent.incident_id == incident_id
                )
            )
        ).scalar_one()
    )
    incident.updated_at = utcnow()
    await record_audit(
        session,
        actor=user.username,
        action="incident_link_events",
        resource_type="incident",
        resource_id=incident_id,
        detail={"linked": linked, "requested": len(payload.ids)},
        ip_address=_client_ip(request),
    )
    await session.commit()
    return {
        "linked": linked,
        "already_linked": len(existing),
        "missing": len(set(payload.ids) - found),
        "incident": incident_to_dict(incident, notes_count=0),
    }


@router.delete("/incidents/{incident_id}/events/{event_id}")
async def unlink_incident_event(
    incident_id: str,
    event_id: str,
    request: Request,
    user: WriteUser,
    session: SessionDep,
) -> dict[str, Any]:
    incident = await session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="الحادث غير موجود")
    result = await session.execute(
        delete(IncidentEvent).where(
            IncidentEvent.incident_id == incident_id,
            IncidentEvent.event_id == event_id,
        )
    )
    removed = int(result.rowcount or 0)
    if removed:
        incident.event_count = max(0, incident.event_count - removed)
        incident.updated_at = utcnow()
    await record_audit(
        session,
        actor=user.username,
        action="incident_unlink_event",
        resource_type="incident",
        resource_id=incident_id,
        detail={"event_id": event_id, "removed": removed},
        ip_address=_client_ip(request),
    )
    await session.commit()
    return {"removed": removed, "incident_id": incident_id, "event_id": event_id}


@router.post("/incidents/{incident_id}/notes", status_code=201)
async def add_note(
    incident_id: str,
    payload: NoteCreateRequest,
    request: Request,
    user: WriteUser,
    session: SessionDep,
) -> dict[str, Any]:
    incident = await session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="الحادث غير موجود")
    note = IncidentNote(
        incident_id=incident_id,
        author=user.username,
        body=payload.body,
        created_at=utcnow(),
    )
    session.add(note)
    incident.updated_at = utcnow()
    await record_audit(
        session,
        actor=user.username,
        action="incident_note",
        resource_type="incident",
        resource_id=incident.id,
        ip_address=_client_ip(request),
    )
    await session.commit()
    await session.refresh(note)
    return note_to_dict(note)


@router.get("/incidents/{incident_id}/export")
async def export_incident(
    incident_id: str,
    _user: CurrentUser,
    session: SessionDep,
) -> dict[str, Any]:
    """حزمة جاهزة للمشروع الثالث: الحادث + أحداثه + تصنيفه."""
    incident = await session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="الحادث غير موجود")
    links = (
        await session.execute(
            select(IncidentEvent.event_id).where(IncidentEvent.incident_id == incident_id)
        )
    ).scalars().all()
    events = []
    if links:
        rows = (
            await session.execute(select(Event).where(Event.event_id.in_(links)))
        ).scalars().all()
        events = [event_to_dict(row) for row in rows]
    notes = (
        await session.execute(
            select(IncidentNote).where(IncidentNote.incident_id == incident_id)
        )
    ).scalars().all()
    return {
        "contract": "threat-incident.v1",
        "exported_at": iso(utcnow()),
        "incident": incident_to_dict(incident, notes_count=len(notes)),
        "events": events,
        "notes": [note_to_dict(row) for row in notes],
    }
