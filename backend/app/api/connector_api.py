"""Pull connector configuration, connectivity test and manual pull."""

from __future__ import annotations

from typing import Annotated, Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import AdminUser, CurrentUser
from app.db import get_session
from app.schemas import ConnectorConfigRequest
from app.serializers import connector_to_dict
from app.services import connector
from app.services.audit import record_audit

router = APIRouter(tags=["connector"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.get("/connector")
async def read_connector(
    _user: CurrentUser,
    session: SessionDep,
) -> dict[str, Any]:
    state = await connector.get_state(session)
    return connector_to_dict(state)


@router.put("/connector")
async def update_connector(
    payload: ConnectorConfigRequest,
    request: Request,
    admin: AdminUser,
    session: SessionDep,
) -> dict[str, Any]:
    values = payload.model_dump(exclude_none=True)
    if values.get("base_url"):
        parsed = urlsplit(values["base_url"])
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise HTTPException(status_code=400, detail="عنوان المشروع الأول غير صالح")
        values["base_url"] = values["base_url"].rstrip("/")
    state = await connector.update_state(session, values)
    await record_audit(
        session,
        actor=admin.username,
        action="connector_update",
        resource_type="connector",
        resource_id=state.id,
        detail={
            "enabled": state.enabled,
            "base_url": state.base_url,
            "events_subscription_id": state.events_subscription_id,
            "alerts_subscription_id": state.alerts_subscription_id,
        },
        ip_address=_client_ip(request),
    )
    await session.commit()
    return connector_to_dict(state)


@router.post("/connector/test")
async def test_connector(
    _admin: AdminUser,
    session: SessionDep,
) -> dict[str, Any]:
    state = await connector.get_state(session)
    return await connector.test_connection(state)


@router.post("/connector/pull")
async def pull_now(
    request: Request,
    admin: AdminUser,
    session: SessionDep,
) -> dict[str, Any]:
    result = await connector.pull_once(session)
    await record_audit(
        session,
        actor=admin.username,
        action="connector_pull",
        resource_type="connector",
        resource_id="default",
        detail={key: value for key, value in result.items() if key != "message"},
        ip_address=_client_ip(request),
    )
    await session.commit()
    return result
