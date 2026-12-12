"""Historical replay export for downstream consumers (Project 3)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.responses import Response

from app.core.security import CurrentUser
from app.db import get_session
from app.models import Alert, Event
from app.serializers import alert_to_dict, event_to_dict

router = APIRouter(tags=["replay"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]


def _line(resource: str, contract: str, data: dict[str, Any]) -> str:
    return json.dumps(
        {"resource": resource, "contract": contract, "data": data},
        ensure_ascii=False,
        default=str,
    )


@router.post("/replay/export")
async def replay_export(
    _user: CurrentUser,
    session: SessionDep,
    time_from: datetime | None = None,
    time_to: datetime | None = None,
    hours: int = Query(24 * 7, ge=1, le=24 * 90),
    include_events: bool = True,
    include_alerts: bool = True,
    limit: int = Query(2000, ge=1, le=5000),
) -> Response:
    """Stream a deterministic NDJSON replay of events and alerts."""
    end = time_to or datetime.now(UTC)
    start = time_from or (end - timedelta(hours=hours))
    if end <= start:
        return Response(
            content="",
            media_type="application/x-ndjson",
            headers={"X-Replay-Error": "time_to must be after time_from"},
        )

    lines: list[str] = []
    if include_events:
        events = (
            await session.execute(
                select(Event)
                .where(Event.event_timestamp >= start, Event.event_timestamp <= end)
                .order_by(Event.event_timestamp.asc())
                .limit(limit)
            )
        ).scalars()
        lines.extend(_line("event", "handoff-event.v1", event_to_dict(row)) for row in events)
    if include_alerts:
        alerts = (
            await session.execute(
                select(Alert)
                .where(Alert.first_seen >= start, Alert.first_seen <= end)
                .order_by(Alert.first_seen.asc())
                .limit(limit)
            )
        ).scalars()
        lines.extend(_line("alert", "alert.v1", alert_to_dict(row)) for row in alerts)

    body = "\n".join(lines)
    if body:
        body += "\n"
    filename = f"replay-{start.strftime('%Y%m%dT%H%M%S')}-{end.strftime('%Y%m%dT%H%M%S')}.ndjson"
    return Response(
        content=body,
        media_type="application/x-ndjson",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Replay-From": start.isoformat(),
            "X-Replay-To": end.isoformat(),
            "X-Replay-Records": str(len(lines)),
        },
    )
