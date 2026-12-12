"""AI network-flow model status and scoring endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.responses import Response

from app.core.security import AdminUser, CurrentUser
from app.db import get_session
from app.schemas import MLBatchScoreRequest, MLScoreRequest
from app.services import ml
from app.services.audit import record_audit

router = APIRouter(tags=["ml"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]


@router.get("/ml/status")
async def ml_status(_user: CurrentUser) -> dict:
    return ml.model_status()


@router.get("/ml/report")
async def ml_report(_user: CurrentUser) -> Response:
    return Response(content=ml.report_json(), media_type="application/json")


@router.post("/ml/score")
async def score_event(payload: MLScoreRequest, _user: CurrentUser) -> dict:
    return ml.score_payload(payload.payload, features=payload.features, threshold=payload.threshold)


@router.post("/ml/score/batch")
async def score_batch(payload: MLBatchScoreRequest, _user: CurrentUser) -> dict:
    results = ml.score_batch(payload.items, threshold=payload.threshold)
    return {
        "items": results,
        "total": len(results),
        "scored": sum(1 for item in results if item.get("status") == "ok"),
        "anomalies": sum(1 for item in results if item.get("is_anomaly")),
    }


@router.post("/ml/reload")
async def reload_model(request: Request, admin: AdminUser, session: SessionDep) -> dict:
    artifact = ml.reload_model()
    await record_audit(
        session,
        actor=admin.username,
        action="ml_reload",
        resource_type="ml_model",
        detail={"loaded": artifact is not None},
        ip_address=request.client.host if request.client else "unknown",
    )
    await session.commit()
    return ml.model_status()
