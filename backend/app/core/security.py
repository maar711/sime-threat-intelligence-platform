"""Password hashing, JWT issuance and RBAC dependencies."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, VerifyMismatchError
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db import get_session
from app.models import User

_hasher = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)
_bearer = HTTPBearer(auto_error=False)

_COMMON_PASSWORDS = {
    "admin",
    "admin123",
    "admin12345",
    "password",
    "password123",
    "12345678",
    "qwerty123",
    "letmein",
    "welcome",
}


def validate_password_strength(password: str, *, username: str | None = None) -> None:
    """Raise ValueError when a password does not meet the platform policy."""
    if len(password) < 10:
        raise ValueError("كلمة السر يجب أن تكون 10 أحرف على الأقل")
    if len(password) > 256:
        raise ValueError("كلمة السر أطول من الحد المسموح")
    if password.lower() in _COMMON_PASSWORDS:
        raise ValueError("كلمة السر شائعة جداً — اختر كلمة أقوى")
    if password.isdigit() or password.isalpha():
        raise ValueError("كلمة السر يجب أن تجمع بين الحروف والأرقام")
    if not any(char.islower() for char in password):
        raise ValueError("كلمة السر يجب أن تحتوي حرفاً لاتينياً صغيراً")
    if not any(char.isupper() for char in password):
        raise ValueError("كلمة السر يجب أن تحتوي حرفاً لاتينياً كبيراً")
    if not any(char.isdigit() for char in password):
        raise ValueError("كلمة السر يجب أن تحتوي رقماً")
    if username and username.lower() in password.lower():
        raise ValueError("كلمة السر يجب ألا تحتوي اسم المستخدم")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError):
        return False


def create_access_token(user: User) -> tuple[str, datetime]:
    settings = get_settings()
    expires_at = datetime.now(UTC) + timedelta(hours=settings.jwt_ttl_hours)
    payload: dict[str, Any] = {
        "sub": user.id,
        "username": user.username,
        "role": user.role,
        "type": "access",
        "iat": int(datetime.now(UTC).timestamp()),
        "exp": int(expires_at.timestamp()),
        "iss": "threat-intel-platform",
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    return token, expires_at


def decode_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
            issuer="threat-intel-platform",
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="رمز الدخول غير صالح أو منتهٍ",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    if payload.get("type") != "access":
        raise HTTPException(status_code=401, detail="نوع الرمز غير صالح")
    return payload


async def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> User:
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="يلزم تسجيل الدخول",
            headers={"WWW-Authenticate": "Bearer"},
        )
    payload = decode_token(credentials.credentials)
    user = (
        await session.execute(select(User).where(User.id == str(payload.get("sub"))))
    ).scalars().first()
    if user is None or not user.is_active:
        raise HTTPException(status_code=401, detail="الحساب غير موجود أو معطّل")
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require_roles(*roles: str):
    async def _dependency(user: CurrentUser) -> User:
        if roles and user.role not in roles:
            raise HTTPException(status_code=403, detail="صلاحيات غير كافية")
        return user

    return _dependency


WriteUser = Annotated[User, Depends(require_roles("admin", "analyst"))]
AdminUser = Annotated[User, Depends(require_roles("admin"))]
