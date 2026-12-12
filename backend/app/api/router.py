"""API v1 aggregator."""

from __future__ import annotations

from fastapi import APIRouter

from app.api import (
    alerts,
    anomalies,
    auth,
    connector_api,
    cti,
    dashboard,
    events,
    hunt,
    incidents,
    ingest_api,
    mitre_api,
    ml_api,
    replay,
    system,
)

api_router = APIRouter()
api_router.include_router(system.router)
api_router.include_router(auth.router)
api_router.include_router(ingest_api.router)
api_router.include_router(connector_api.router)
api_router.include_router(events.router)
api_router.include_router(alerts.router)
api_router.include_router(replay.router)
api_router.include_router(incidents.router)
api_router.include_router(mitre_api.router)
api_router.include_router(cti.router)
api_router.include_router(anomalies.router)
api_router.include_router(ml_api.router)
api_router.include_router(hunt.router)
api_router.include_router(dashboard.router)
