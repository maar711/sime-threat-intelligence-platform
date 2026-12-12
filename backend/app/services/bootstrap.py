"""First-run bootstrap: admin user, CTI seed and demo data helpers."""

from __future__ import annotations

import json
import logging

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import DATA_DIR, get_settings
from app.core.constants import normalize_severity
from app.core.security import hash_password
from app.models import IOC, User, utcnow

log = logging.getLogger(__name__)


async def bootstrap_admin(session: AsyncSession) -> User:
    settings = get_settings()
    existing = (
        await session.execute(
            select(User).where(User.username == settings.admin_username)
        )
    ).scalars().first()
    if existing is not None:
        return existing

    admin = User(
        username=settings.admin_username,
        email=settings.admin_email,
        password_hash=hash_password(settings.admin_password),
        role="admin",
        is_active=True,
    )
    session.add(admin)
    await session.commit()
    log.warning(
        "bootstrap_admin_created",
        extra={"username": settings.admin_username},
    )
    return admin


async def seed_iocs(session: AsyncSession, *, only_if_empty: bool = True) -> int:
    if only_if_empty:
        count = (await session.execute(select(IOC.id).limit(1))).scalars().first()
        if count is not None:
            return 0

    payload = json.loads((DATA_DIR / "ioc_seed.json").read_text(encoding="utf-8"))
    inserted = 0
    for item in payload.get("items", []):
        value = str(item["value"]).strip()
        ioc_type = str(item["ioc_type"])
        exists = (
            await session.execute(
                select(IOC).where(IOC.ioc_type == ioc_type, IOC.value == value)
            )
        ).scalars().first()
        if exists is not None:
            continue
        session.add(
            IOC(
                ioc_type=ioc_type,
                value=value,
                source=str(item.get("source") or "seed"),
                confidence=int(item.get("confidence") or 70),
                severity=normalize_severity(item.get("severity")),
                tags=[str(tag) for tag in (item.get("tags") or [])],
                description=item.get("description"),
                is_active=True,
                first_seen=utcnow(),
                last_seen=utcnow(),
            )
        )
        inserted += 1
    await session.commit()
    return inserted
