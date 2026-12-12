"""Public health, system info and operational counters."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.security import CurrentUser
from app.db import get_session
from app.models import IOC, Alert, Anomaly, Event, HandoffBatch, Incident
from app.serializers import batch_to_dict, iso

router = APIRouter(tags=["system"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]


@router.get("/health")
@router.get("/system/health")
async def health(session: SessionDep) -> dict[str, Any]:
    settings = get_settings()
    database_ok = True
    database_error: str | None = None
    try:
        await session.execute(text("SELECT 1"))
    except Exception as exc:
        database_ok = False
        database_error = type(exc).__name__

    last_batch = (
        await session.execute(
            select(HandoffBatch).order_by(HandoffBatch.received_at.desc()).limit(1)
        )
    ).scalars().first()

    return {
        "status": "healthy" if database_ok else "degraded",
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.environment,
        "database": {"ok": database_ok, "error": database_error},
        "contract": {
            "handoff": "handoff-event.v1",
            "consumer": "project_2",
            "hmac": "HMAC-SHA256",
        },
        "engines": {
            "correlation": settings.correlation_enabled,
            "cti": settings.cti_enabled,
            "anomaly": settings.anomaly_enabled,
            "ml": settings.ml_enabled,
        },
        "last_batch": batch_to_dict(last_batch) if last_batch else None,
        "timestamp": iso(datetime.now(UTC)),
    }


@router.get("/system/info")
async def info() -> dict[str, Any]:
    settings = get_settings()
    return {
        "name": settings.app_name,
        "version": settings.app_version,
        "role": "project_2_threat_intelligence",
        "consumes": ["normalized-event.v1", "alert.v1"],
        "endpoints": {
            "webhook": "/api/v1/ingest/webhook",
            "pull": "/api/v1/connector/pull",
            "docs": "/docs",
        },
        "features": [
            "correlation",
            "mitre_attack",
            "cti",
            "anomaly_detection",
            "ml_anomaly_detection",
            "hunting",
        ],
        "out_of_scope": ["soar", "automated_response", "containment"],
    }


@router.get("/system/stats")
async def stats(_user: CurrentUser, session: SessionDep) -> dict[str, Any]:
    async def count(model: Any) -> int:
        return int(
            (await session.execute(select(func.count()).select_from(model))).scalar_one()
        )

    return {
        "events": await count(Event),
        "alerts": await count(Alert),
        "incidents": await count(Incident),
        "anomalies": await count(Anomaly),
        "iocs": await count(IOC),
        "batches": await count(HandoffBatch),
        "generated_at": iso(datetime.now(UTC)),
    }
