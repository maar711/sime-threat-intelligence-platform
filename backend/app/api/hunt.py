"""Threat hunting queries and saved hunts."""

from __future__ import annotations

import time
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser
from app.db import get_session
from app.models import SavedHunt
from app.schemas import HuntQuery, SavedHuntCreateRequest
from app.serializers import event_to_dict, hunt_to_dict
from app.services.audit import record_audit
from app.services.query import event_aggregates, fetch_events

router = APIRouter(tags=["hunt"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _filters(payload: HuntQuery) -> dict[str, Any]:
    return {
        "q": payload.q,
        "severities": payload.severities,
        "source_types": payload.source_types,
        "host": payload.host,
        "user": payload.user,
        "source_ip": payload.source_ip,
        "technique": payload.technique,
        "tag": payload.tag,
        "outcome": payload.outcome,
        "time_from": payload.time_from,
        "time_to": payload.time_to,
        "hours": payload.hours,
    }


@router.post("/hunt")
async def run_hunt(
    payload: HuntQuery,
    _user: CurrentUser,
    session: SessionDep,
) -> dict[str, Any]:
    started = time.perf_counter()
    filters = _filters(payload)
    rows, total = await fetch_events(
        session, limit=payload.limit, offset=payload.offset, sort="desc", **filters
    )
    aggregates = await event_aggregates(session, **filters)
    elapsed = round((time.perf_counter() - started) * 1000, 1)
    return {
        "items": [event_to_dict(row) for row in rows],
        "total": total,
        "limit": payload.limit,
        "offset": payload.offset,
        "aggregates": aggregates,
        "elapsed_ms": elapsed,
        "query": payload.model_dump(mode="json"),
    }


@router.get("/hunts")
async def list_hunts(_user: CurrentUser, session: SessionDep) -> list[dict[str, Any]]:
    rows = (
        await session.execute(select(SavedHunt).order_by(SavedHunt.created_at.desc()))
    ).scalars()
    return [hunt_to_dict(row) for row in rows]


@router.post("/hunts", status_code=201)
async def create_hunt(
    payload: SavedHuntCreateRequest,
    request: Request,
    user: CurrentUser,
    session: SessionDep,
) -> dict[str, Any]:
    hunt = SavedHunt(
        name=payload.name,
        description=payload.description,
        query=payload.query,
        owner=user.username,
    )
    session.add(hunt)
    await record_audit(
        session,
        actor=user.username,
        action="hunt_save",
        resource_type="saved_hunt",
        resource_id=hunt.id,
        detail={"name": hunt.name},
        ip_address=_client_ip(request),
    )
    await session.commit()
    await session.refresh(hunt)
    return hunt_to_dict(hunt)


@router.delete("/hunts/{hunt_id}")
async def delete_hunt(
    hunt_id: str,
    user: CurrentUser,
    session: SessionDep,
) -> dict[str, str]:
    hunt = await session.get(SavedHunt, hunt_id)
    if hunt is None:
        raise HTTPException(status_code=404, detail="البحث المحفوظ غير موجود")
    if hunt.owner != user.username and user.role != "admin":
        raise HTTPException(status_code=403, detail="لا تملك حذف هذا البحث")
    await session.delete(hunt)
    await session.commit()
    return {"status": "deleted"}
