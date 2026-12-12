"""Signed webhook intake and batch ledger."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.constants import BatchStatus
from app.core.security import CurrentUser
from app.db import get_session
from app.models import HandoffBatch, new_id, utcnow
from app.serializers import batch_to_dict
from app.services.ingest import (
    ingest_records,
    parse_ndjson,
    resolve_secret,
    verify_signature,
)

router = APIRouter(tags=["ingest"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.post("/ingest/webhook", status_code=202)
async def webhook(request: Request, session: SessionDep) -> dict[str, Any]:
    settings = get_settings()
    declared_length = request.headers.get("Content-Length")
    if declared_length:
        try:
            if int(declared_length) > settings.max_webhook_bytes:
                raise HTTPException(status_code=413, detail="حجم الدفعة يتجاوز الحد")
        except ValueError:
            raise HTTPException(status_code=400, detail="ترويسة الطول غير صالحة") from None
    body = await request.body()
    if len(body) > settings.max_webhook_bytes:
        raise HTTPException(status_code=413, detail="حجم الدفعة يتجاوز الحد")

    subscription_id = request.headers.get("X-SOC-Subscription-ID")
    timestamp = request.headers.get("X-SOC-Timestamp")
    cursor = request.headers.get("X-SOC-Next-Cursor")
    signature = request.headers.get("X-SOC-Signature")
    secret = resolve_secret(subscription_id)
    ok, reason = verify_signature(
        secret=secret,
        timestamp=timestamp,
        cursor=cursor,
        signature=signature,
        body=body,
    )
    if not ok:
        session.add(
            HandoffBatch(
                id=new_id(),
                subscription_id=subscription_id,
                resource="unknown",
                channel="webhook",
                status=BatchStatus.REJECTED,
                signature_ok=False,
                record_count=0,
                cursor=cursor,
                remote_addr=_client_ip(request),
                error=reason,
                received_at=utcnow(),
            )
        )
        await session.commit()
        raise HTTPException(status_code=401, detail=f"رفض التوقيع: {reason}")

    try:
        records, invalid, errors = parse_ndjson(body)
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="ترميز الدفعة غير صالح") from None

    result = await ingest_records(
        session,
        records,
        channel="webhook",
        subscription_id=subscription_id,
        cursor=cursor,
        remote_addr=_client_ip(request),
        authenticated=True,
        invalid_lines=invalid,
        parse_errors=errors,
    )
    return {
        "accepted": result["events"] + result["alerts"],
        "batch_id": result["batch_id"],
        "status": result["status"],
        "events": result["events"],
        "alerts": result["alerts"],
        "duplicates": result["duplicates"],
        "invalid": result["invalid"],
        "incidents_created": result["incidents_created"],
        "anomalies": result["anomalies"],
        "ml_scored": result["ml_scored"],
        "ml_anomalies": result["ml_anomalies"],
        "ml_incidents": result["ml_incidents"],
        "next_cursor": cursor,
    }


@router.get("/ingest/batches/{batch_id}")
async def batch_detail(
    batch_id: str,
    _user: CurrentUser,
    session: SessionDep,
) -> dict[str, Any]:
    batch = await session.get(HandoffBatch, batch_id)
    if batch is None:
        raise HTTPException(status_code=404, detail="الدفعة غير موجودة")
    return batch_to_dict(batch)


@router.get("/ingest/batches")
async def list_batches(
    _user: CurrentUser,
    session: SessionDep,
    channel: str | None = None,
    status: str | None = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    conditions: list[Any] = []
    if channel:
        conditions.append(HandoffBatch.channel == channel)
    if status:
        conditions.append(HandoffBatch.status == status)
    total = int(
        (
            await session.execute(
                select(func.count()).select_from(HandoffBatch).where(*conditions)
            )
        ).scalar_one()
    )
    rows = (
        await session.execute(
            select(HandoffBatch)
            .where(*conditions)
            .order_by(HandoffBatch.received_at.desc())
            .offset(offset)
            .limit(limit)
        )
    ).scalars()
    return {
        "items": [batch_to_dict(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }
