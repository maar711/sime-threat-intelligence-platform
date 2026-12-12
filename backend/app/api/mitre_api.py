"""MITRE ATT&CK matrix and technique details."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser
from app.db import get_session
from app.services import mitre

router = APIRouter(tags=["mitre"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]


@router.get("/mitre/matrix")
async def matrix(_user: CurrentUser, session: SessionDep) -> dict[str, Any]:
    return await mitre.matrix(session)


@router.get("/mitre/techniques/{technique_id}")
async def technique(
    technique_id: str,
    _user: CurrentUser,
    session: SessionDep,
) -> dict[str, Any]:
    detail = await mitre.technique_detail(session, technique_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="التقنية غير موجودة")
    return detail
