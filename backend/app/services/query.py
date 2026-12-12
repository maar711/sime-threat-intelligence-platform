"""Shared, portable event query and aggregation helpers."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Event


def split_csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def event_conditions(
    *,
    q: str | None = None,
    severities: list[str] | None = None,
    source_types: list[str] | None = None,
    host: str | None = None,
    user: str | None = None,
    source_ip: str | None = None,
    technique: str | None = None,
    tag: str | None = None,
    outcome: str | None = None,
    time_from: datetime | None = None,
    time_to: datetime | None = None,
    hours: int | None = 24,
) -> list[Any]:
    conditions: list[Any] = []
    now = datetime.now(UTC)
    if time_from is None and hours:
        time_from = now - timedelta(hours=hours)
    if time_to is None:
        time_to = now
    if time_from:
        conditions.append(Event.event_timestamp >= time_from)
    if time_to:
        conditions.append(Event.event_timestamp <= time_to)

    if q:
        pattern = f"%{q.lower()}%"
        conditions.append(
            or_(
                func.lower(func.coalesce(Event.message, "")).like(pattern),
                func.lower(func.coalesce(Event.rule_name, "")).like(pattern),
                func.lower(func.coalesce(Event.host_name, "")).like(pattern),
                func.lower(func.coalesce(Event.user_name, "")).like(pattern),
                func.lower(func.coalesce(Event.source_ip, "")).like(pattern),
                func.lower(func.coalesce(Event.event_id, "")).like(pattern),
            )
        )
    if severities:
        conditions.append(Event.severity_label.in_([item.lower() for item in severities]))
    if source_types:
        conditions.append(Event.source_type.in_(source_types))
    if host:
        conditions.append(func.lower(Event.host_name).like(f"%{host.lower()}%"))
    if user:
        conditions.append(func.lower(Event.user_name).like(f"%{user.lower()}%"))
    if source_ip:
        conditions.append(func.lower(Event.source_ip).like(f"%{source_ip.lower()}%"))
    if outcome:
        conditions.append(Event.outcome == outcome)
    if technique:
        conditions.append(cast(Event.mitre_ids, String).like(f'%"{technique}"%'))
    if tag:
        conditions.append(cast(Event.tags, String).like(f'%"{tag}"%'))
    return conditions


async def fetch_events(
    session: AsyncSession,
    *,
    limit: int,
    offset: int,
    sort: str = "desc",
    **filters: Any,
) -> tuple[list[Event], int]:
    conditions = event_conditions(**filters)
    total = int(
        (
            await session.execute(
                select(func.count()).select_from(Event).where(*conditions)
            )
        ).scalar_one()
        or 0
    )
    order = Event.event_timestamp.asc() if sort == "asc" else Event.event_timestamp.desc()
    rows = list(
        (
            await session.execute(
                select(Event).where(*conditions).order_by(order).offset(offset).limit(limit)
            )
        ).scalars()
    )
    return rows, total


async def _group_count(
    session: AsyncSession,
    column: Any,
    conditions: list[Any],
    *,
    limit: int = 10,
) -> list[dict[str, Any]]:
    rows = (
        await session.execute(
            select(column, func.count())
            .where(*conditions, column.is_not(None), column != "")
            .group_by(column)
            .order_by(func.count().desc())
            .limit(limit)
        )
    ).all()
    return [{"value": value, "count": count} for value, count in rows]


async def event_aggregates(session: AsyncSession, **filters: Any) -> dict[str, Any]:
    conditions = event_conditions(**filters)
    severity_map = {
        (label or "unknown"): count
        for label, count in (
            await session.execute(
                select(Event.severity_label, func.count())
                .where(*conditions)
                .group_by(Event.severity_label)
            )
        ).all()
    }
    outcome_map = {
        (label or "unknown"): count
        for label, count in (
            await session.execute(
                select(Event.outcome, func.count())
                .where(*conditions)
                .group_by(Event.outcome)
            )
        ).all()
    }

    timeline_rows = (
        await session.execute(
            select(Event.event_timestamp).where(*conditions).order_by(
                Event.event_timestamp.desc()
            ).limit(5000)
        )
    ).scalars().all()
    buckets: dict[str, int] = {}
    for timestamp in timeline_rows:
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=UTC)
        key = timestamp.astimezone(UTC).strftime("%Y-%m-%dT%H:00Z")
        buckets[key] = buckets.get(key, 0) + 1

    return {
        "severity": severity_map,
        "outcome": outcome_map,
        "top_hosts": await _group_count(session, Event.host_name, conditions),
        "top_users": await _group_count(session, Event.user_name, conditions),
        "top_source_ips": await _group_count(session, Event.source_ip, conditions),
        "top_rules": await _group_count(session, Event.rule_id, conditions),
        "top_source_types": await _group_count(session, Event.source_type, conditions),
        "timeline": [
            {"bucket": key, "count": buckets[key]} for key in sorted(buckets)
        ],
    }
