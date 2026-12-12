"""Authentication, users and audit endpoints."""

from __future__ import annotations

import time
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import (
    AdminUser,
    CurrentUser,
    create_access_token,
    hash_password,
    validate_password_strength,
    verify_password,
)
from app.db import get_session
from app.models import AuditLog, User, utcnow
from app.schemas import (
    AdminPasswordResetRequest,
    ChangePasswordRequest,
    LoginRequest,
    UserCreateRequest,
    UserUpdateRequest,
)
from app.serializers import audit_to_dict, user_to_dict
from app.services.audit import record_audit

router = APIRouter(tags=["auth"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]

_WINDOW_SECONDS = 300
_MAX_FAILURES = 10
_failures: dict[str, list[float]] = defaultdict(list)


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _too_many(key: str) -> bool:
    now = time.time()
    recent = [stamp for stamp in _failures[key] if now - stamp < _WINDOW_SECONDS]
    if recent:
        _failures[key] = recent
    else:
        _failures.pop(key, None)
    return len(recent) >= _MAX_FAILURES


def _record_failure(key: str) -> None:
    now = time.time()
    if len(_failures) > 5000:
        for stale_key, stamps in list(_failures.items()):
            if not stamps or now - stamps[-1] >= _WINDOW_SECONDS:
                _failures.pop(stale_key, None)
    _failures[key].append(now)


@router.post("/auth/login")
async def login(
    payload: LoginRequest,
    request: Request,
    session: SessionDep,
) -> dict[str, Any]:
    key = f"{payload.username.lower()}:{_client_ip(request)}"
    if _too_many(key):
        raise HTTPException(status_code=429, detail="محاولات كثيرة — حاول بعد خمس دقائق")

    user = (
        await session.execute(select(User).where(User.username == payload.username))
    ).scalars().first()
    if user is None or not verify_password(payload.password, user.password_hash):
        _record_failure(key)
        await record_audit(
            session,
            actor=payload.username,
            action="login_failed",
            resource_type="user",
            detail={"reason": "invalid_credentials"},
            ip_address=_client_ip(request),
        )
        await session.commit()
        raise HTTPException(status_code=401, detail="اسم المستخدم أو كلمة السر غير صحيحة")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="الحساب معطّل")

    _failures.pop(key, None)
    user.last_login_at = utcnow()
    token, expires_at = create_access_token(user)
    await record_audit(
        session,
        actor=user.username,
        action="login",
        resource_type="user",
        resource_id=user.id,
        ip_address=_client_ip(request),
    )
    await session.commit()
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": expires_at.isoformat(),
        "user": user_to_dict(user),
    }


@router.get("/auth/me")
async def me(user: CurrentUser) -> dict[str, Any]:
    return user_to_dict(user)


@router.post("/auth/change-password")
async def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    user: CurrentUser,
    session: SessionDep,
) -> dict[str, str]:
    stored = await session.get(User, user.id)
    if stored is None or not verify_password(payload.current_password, stored.password_hash):
        raise HTTPException(status_code=400, detail="كلمة السر الحالية غير صحيحة")
    if payload.current_password == payload.new_password:
        raise HTTPException(status_code=400, detail="كلمة السر الجديدة يجب أن تختلف عن الحالية")
    try:
        validate_password_strength(payload.new_password, username=user.username)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    stored.password_hash = hash_password(payload.new_password)
    await record_audit(
        session,
        actor=user.username,
        action="password_change",
        resource_type="user",
        resource_id=user.id,
        ip_address=_client_ip(request),
    )
    await session.commit()
    return {"status": "password_changed"}


@router.get("/users")
async def list_users(
    _admin: AdminUser,
    session: SessionDep,
) -> list[dict[str, Any]]:
    rows = (
        await session.execute(select(User).order_by(User.created_at.desc()))
    ).scalars()
    return [user_to_dict(row) for row in rows]


@router.post("/users", status_code=201)
async def create_user(
    payload: UserCreateRequest,
    request: Request,
    admin: AdminUser,
    session: SessionDep,
) -> dict[str, Any]:
    exists = (
        await session.execute(
            select(User).where(
                (User.username == payload.username) | (User.email == payload.email)
            )
        )
    ).scalars().first()
    if exists is not None:
        raise HTTPException(status_code=409, detail="اسم المستخدم أو البريد مستخدم")
    try:
        validate_password_strength(payload.password, username=payload.username)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    user = User(
        username=payload.username,
        email=payload.email,
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    session.add(user)
    await record_audit(
        session,
        actor=admin.username,
        action="user_create",
        resource_type="user",
        resource_id=user.id,
        detail={"username": user.username, "role": user.role},
        ip_address=_client_ip(request),
    )
    await session.commit()
    await session.refresh(user)
    return user_to_dict(user)


@router.patch("/users/{user_id}")
async def update_user(
    user_id: str,
    payload: UserUpdateRequest,
    request: Request,
    admin: AdminUser,
    session: SessionDep,
) -> dict[str, Any]:
    user = await session.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="المستخدم غير موجود")
    if payload.is_active is False and user.id == admin.id:
        raise HTTPException(status_code=400, detail="لا يمكنك تعطيل حسابك")
    if payload.role is not None and payload.role != "admin":
        admins = int(
            (
                await session.execute(
                    select(func.count()).select_from(User).where(
                        User.role == "admin", User.is_active.is_(True)
                    )
                )
            ).scalar_one()
        )
        if user.role == "admin" and admins <= 1:
            raise HTTPException(status_code=400, detail="لا يمكن إزالة آخر مسؤول")
    if payload.email is not None and payload.email != user.email:
        duplicate = (
            await session.execute(select(User).where(User.email == payload.email))
        ).scalars().first()
        if duplicate is not None and duplicate.id != user.id:
            raise HTTPException(status_code=409, detail="البريد الإلكتروني مستخدم")
        user.email = payload.email
    if payload.role is not None:
        user.role = payload.role
    if payload.is_active is not None:
        user.is_active = payload.is_active
    await record_audit(
        session,
        actor=admin.username,
        action="user_update",
        resource_type="user",
        resource_id=user.id,
        detail={"role": user.role, "is_active": user.is_active},
        ip_address=_client_ip(request),
    )
    await session.commit()
    return user_to_dict(user)


@router.post("/users/{user_id}/reset-password")
async def admin_reset_password(
    user_id: str,
    payload: AdminPasswordResetRequest,
    request: Request,
    admin: AdminUser,
    session: SessionDep,
) -> dict[str, str]:
    user = await session.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="المستخدم غير موجود")
    try:
        validate_password_strength(payload.new_password, username=user.username)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    user.password_hash = hash_password(payload.new_password)
    await record_audit(
        session,
        actor=admin.username,
        action="password_reset",
        resource_type="user",
        resource_id=user.id,
        detail={"by": "admin"},
        ip_address=_client_ip(request),
    )
    await session.commit()
    return {"status": "password_reset"}


@router.get("/audit")
async def audit_log(
    _admin: AdminUser,
    session: SessionDep,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    action: str | None = None,
    actor: str | None = None,
    resource_type: str | None = None,
    hours: int = Query(24 * 30, ge=1, le=24 * 365),
) -> dict[str, Any]:
    conditions = [AuditLog.created_at >= datetime.now(UTC) - timedelta(hours=hours)]
    if action:
        conditions.append(AuditLog.action == action)
    if actor:
        conditions.append(func.lower(AuditLog.actor).like(f"%{actor.lower()}%"))
    if resource_type:
        conditions.append(AuditLog.resource_type == resource_type)
    total = int(
        (
            await session.execute(
                select(func.count()).select_from(AuditLog).where(*conditions)
            )
        ).scalar_one()
    )
    rows = (
        await session.execute(
            select(AuditLog)
            .where(*conditions)
            .order_by(AuditLog.created_at.desc())
            .offset(offset)
            .limit(limit)
        )
    ).scalars()
    return {
        "items": [audit_to_dict(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }
