"""CTI indicator store, bulk import, matching results and statistics."""

from __future__ import annotations

import csv
import io
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import IOC_TYPES, normalize_severity
from app.core.security import CurrentUser, WriteUser
from app.db import get_session
from app.models import IOC, IOCMatch, utcnow
from app.schemas import IOCBulkRequest, IOCCreateRequest, IOCUpdateRequest
from app.serializers import ioc_match_to_dict, ioc_to_dict
from app.services.audit import record_audit

router = APIRouter(tags=["cti"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def normalize_ioc_value(ioc_type: str, value: str) -> str:
    text = value.strip()
    if ioc_type in {"domain", "email", "sha256", "md5"}:
        text = text.lower()
    if ioc_type == "url":
        text = text.rstrip("/")
    return text


async def _upsert_ioc(session: AsyncSession, payload: IOCCreateRequest) -> tuple[IOC, bool]:
    value = normalize_ioc_value(payload.ioc_type, payload.value)
    existing = (
        await session.execute(
            select(IOC).where(IOC.ioc_type == payload.ioc_type, IOC.value == value)
        )
    ).scalars().first()
    if existing is not None:
        existing.source = payload.source or existing.source
        existing.confidence = payload.confidence
        existing.severity = normalize_severity(payload.severity)
        existing.tags = list(dict.fromkeys([*(existing.tags or []), *payload.tags]))
        existing.description = payload.description or existing.description
        existing.is_active = True
        existing.last_seen = utcnow()
        return existing, False

    ioc = IOC(
        ioc_type=payload.ioc_type,
        value=value,
        source=payload.source or "manual",
        confidence=payload.confidence,
        severity=normalize_severity(payload.severity),
        tags=payload.tags,
        description=payload.description,
        is_active=True,
        first_seen=utcnow(),
        last_seen=utcnow(),
    )
    session.add(ioc)
    await session.flush()
    return ioc, True


@router.get("/cti/iocs")
async def list_iocs(
    _user: CurrentUser,
    session: SessionDep,
    ioc_type: str | None = None,
    q: str | None = None,
    active: bool | None = None,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    conditions: list[Any] = []
    if ioc_type:
        conditions.append(IOC.ioc_type == ioc_type)
    if q:
        conditions.append(func.lower(IOC.value).like(f"%{q.lower()}%"))
    if active is not None:
        conditions.append(IOC.is_active.is_(active))
    total = int(
        (
            await session.execute(
                select(func.count()).select_from(IOC).where(*conditions)
            )
        ).scalar_one()
    )
    rows = (
        await session.execute(
            select(IOC)
            .where(*conditions)
            .order_by(IOC.last_seen.desc())
            .offset(offset)
            .limit(limit)
        )
    ).scalars()
    return {
        "items": [ioc_to_dict(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
        "types": list(IOC_TYPES),
    }


@router.post("/cti/iocs")
async def create_ioc(
    payload: IOCCreateRequest,
    request: Request,
    user: WriteUser,
    session: SessionDep,
) -> dict[str, Any]:
    ioc, created = await _upsert_ioc(session, payload)
    await record_audit(
        session,
        actor=user.username,
        action="ioc_create" if created else "ioc_update",
        resource_type="ioc",
        resource_id=ioc.id,
        detail={"type": ioc.ioc_type, "value": ioc.value},
        ip_address=_client_ip(request),
    )
    await session.commit()
    return {"created": created, "item": ioc_to_dict(ioc)}


@router.get("/cti/iocs/{ioc_id}")
async def ioc_detail(
    ioc_id: str,
    _user: CurrentUser,
    session: SessionDep,
) -> dict[str, Any]:
    ioc = await session.get(IOC, ioc_id)
    if ioc is None:
        raise HTTPException(status_code=404, detail="المؤشر غير موجود")
    return ioc_to_dict(ioc)


@router.patch("/cti/iocs/{ioc_id}")
async def update_ioc(
    ioc_id: str,
    payload: IOCUpdateRequest,
    request: Request,
    user: WriteUser,
    session: SessionDep,
) -> dict[str, Any]:
    ioc = await session.get(IOC, ioc_id)
    if ioc is None:
        raise HTTPException(status_code=404, detail="المؤشر غير موجود")
    changes = payload.model_dump(exclude_none=True)
    for field in ("source", "confidence", "description", "is_active"):
        if field in changes:
            setattr(ioc, field, changes[field])
    if "severity" in changes:
        ioc.severity = normalize_severity(changes["severity"])
    if "tags" in changes:
        ioc.tags = list(dict.fromkeys(changes["tags"]))
    ioc.last_seen = utcnow()
    await record_audit(
        session,
        actor=user.username,
        action="ioc_update",
        resource_type="ioc",
        resource_id=ioc.id,
        detail={"fields": sorted(changes)},
        ip_address=_client_ip(request),
    )
    await session.commit()
    return ioc_to_dict(ioc)


@router.post("/cti/iocs/{ioc_id}/reactivate")
async def reactivate_ioc(
    ioc_id: str,
    request: Request,
    user: WriteUser,
    session: SessionDep,
) -> dict[str, Any]:
    ioc = await session.get(IOC, ioc_id)
    if ioc is None:
        raise HTTPException(status_code=404, detail="المؤشر غير موجود")
    ioc.is_active = True
    ioc.last_seen = utcnow()
    await record_audit(
        session,
        actor=user.username,
        action="ioc_reactivate",
        resource_type="ioc",
        resource_id=ioc.id,
        ip_address=_client_ip(request),
    )
    await session.commit()
    return ioc_to_dict(ioc)


@router.post("/cti/iocs/bulk")
async def bulk_iocs(
    payload: IOCBulkRequest,
    request: Request,
    user: WriteUser,
    session: SessionDep,
) -> dict[str, Any]:
    inserted = 0
    updated = 0
    for item in payload.items:
        _ioc, created = await _upsert_ioc(session, item)
        if created:
            inserted += 1
        else:
            updated += 1
    await record_audit(
        session,
        actor=user.username,
        action="ioc_bulk_import",
        resource_type="ioc",
        detail={"inserted": inserted, "updated": updated},
        ip_address=_client_ip(request),
    )
    await session.commit()
    return {"inserted": inserted, "updated": updated, "rejected": 0}


@router.post("/cti/import/json")
async def import_json(
    request: Request,
    user: WriteUser,
    session: SessionDep,
) -> dict[str, Any]:
    try:
        payload = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="جسم الطلب يجب أن يكون JSON") from None
    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict):
        items = payload.get("items") or payload.get("iocs") or []
    else:
        items = []
    if not isinstance(items, list) or not items:
        raise HTTPException(status_code=400, detail="أرسل قائمة مؤشرات أو حقل items")
    if len(items) > 5000:
        raise HTTPException(status_code=400, detail="الحد الأقصى 5000 مؤشر في الطلب")
    try:
        batch = IOCBulkRequest(items=items)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"بنية المؤشرات غير صالحة: {exc}") from None
    inserted = 0
    updated = 0
    for item in batch.items:
        _ioc, created = await _upsert_ioc(session, item)
        if created:
            inserted += 1
        else:
            updated += 1
    await record_audit(
        session,
        actor=user.username,
        action="ioc_json_import",
        resource_type="ioc",
        detail={"inserted": inserted, "updated": updated},
        ip_address=_client_ip(request),
    )
    await session.commit()
    return {"inserted": inserted, "updated": updated, "rejected": 0}


@router.post("/cti/import/csv")
async def import_csv(
    request: Request,
    user: WriteUser,
    session: SessionDep,
    file: Annotated[UploadFile, File()],
) -> dict[str, Any]:
    raw = await file.read()
    if len(raw) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="الملف كبير جداً")
    text = raw.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    inserted = 0
    updated = 0
    rejected = 0
    for row in reader:
        try:
            tags = [
                item.strip()
                for item in (row.get("tags") or "").replace("|", ";").split(";")
                if item.strip()
            ]
            payload = IOCCreateRequest(
                ioc_type=(row.get("ioc_type") or "").strip(),
                value=(row.get("value") or "").strip(),
                source=(row.get("source") or "csv-import").strip(),
                confidence=int(row.get("confidence") or 70),
                severity=(row.get("severity") or "high").strip(),
                tags=tags,
                description=(row.get("description") or "").strip() or None,
            )
            _ioc, created = await _upsert_ioc(session, payload)
            if created:
                inserted += 1
            else:
                updated += 1
        except Exception:
            rejected += 1
    await record_audit(
        session,
        actor=user.username,
        action="ioc_csv_import",
        resource_type="ioc",
        detail={"inserted": inserted, "updated": updated, "rejected": rejected},
        ip_address=_client_ip(request),
    )
    await session.commit()
    return {"inserted": inserted, "updated": updated, "rejected": rejected}


@router.delete("/cti/iocs/{ioc_id}")
async def deactivate_ioc(
    ioc_id: str,
    request: Request,
    user: WriteUser,
    session: SessionDep,
) -> dict[str, Any]:
    ioc = await session.get(IOC, ioc_id)
    if ioc is None:
        raise HTTPException(status_code=404, detail="المؤشر غير موجود")
    ioc.is_active = False
    ioc.last_seen = utcnow()
    await record_audit(
        session,
        actor=user.username,
        action="ioc_deactivate",
        resource_type="ioc",
        resource_id=ioc.id,
        ip_address=_client_ip(request),
    )
    await session.commit()
    return {"status": "deactivated", "id": ioc.id}


@router.get("/cti/matches")
async def list_matches(
    _user: CurrentUser,
    session: SessionDep,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    total = int(
        (
            await session.execute(select(func.count()).select_from(IOCMatch))
        ).scalar_one()
    )
    rows = (
        await session.execute(
            select(IOCMatch, IOC)
            .join(IOC, IOC.id == IOCMatch.ioc_id)
            .order_by(IOCMatch.created_at.desc())
            .offset(offset)
            .limit(limit)
        )
    ).all()
    return {
        "items": [
            ioc_match_to_dict(match, ioc=ioc) for match, ioc in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/cti/stats")
async def cti_stats(
    _user: CurrentUser,
    session: SessionDep,
) -> dict[str, Any]:
    by_type = dict(
        (
            await session.execute(
                select(IOC.ioc_type, func.count()).group_by(IOC.ioc_type)
            )
        ).all()
    )
    total = int(
        (await session.execute(select(func.count()).select_from(IOC))).scalar_one()
    )
    active = int(
        (
            await session.execute(
                select(func.count()).select_from(IOC).where(IOC.is_active.is_(True))
            )
        ).scalar_one()
    )
    matches = int(
        (
            await session.execute(select(func.count()).select_from(IOCMatch))
        ).scalar_one()
    )
    sources = [
        {"value": source, "count": count}
        for source, count in (
            await session.execute(
                select(IOC.source, func.count())
                .group_by(IOC.source)
                .order_by(func.count().desc())
                .limit(10)
            )
        ).all()
    ]
    return {
        "total": total,
        "active": active,
        "matches": matches,
        "by_type": by_type,
        "sources": sources,
        "generated_at": datetime.now(UTC).isoformat(),
    }
