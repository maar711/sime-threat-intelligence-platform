"""Pull connector for Project 1's authenticated NDJSON handoff endpoints."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db import session_scope
from app.models import ConnectorState, utcnow
from app.services.ingest import ingest_records, parse_ndjson

log = logging.getLogger(__name__)

_STATE_ID = "default"


def _base_url(value: str) -> str:
    return value.rstrip("/")


async def ensure_state(session: AsyncSession) -> ConnectorState:
    state = await session.get(ConnectorState, _STATE_ID)
    if state is None:
        settings = get_settings()
        state = ConnectorState(
            id=_STATE_ID,
            enabled=settings.connector_enabled,
            base_url=_base_url(settings.connector_base_url),
            username=settings.connector_username,
            password=settings.connector_password,
            bearer_token=settings.connector_bearer_token,
            events_subscription_id=settings.connector_events_subscription_id,
            alerts_subscription_id=settings.connector_alerts_subscription_id,
        )
        session.add(state)
        await session.commit()
    return state


async def get_state(session: AsyncSession) -> ConnectorState:
    return await ensure_state(session)


async def update_state(session: AsyncSession, values: dict[str, Any]) -> ConnectorState:
    state = await ensure_state(session)
    for field in (
        "enabled",
        "base_url",
        "username",
        "password",
        "bearer_token",
        "events_subscription_id",
        "alerts_subscription_id",
    ):
        if field in values and values[field] is not None:
            setattr(state, field, values[field])
    state.updated_at = utcnow()
    await session.commit()
    return state


async def _login(client: httpx.AsyncClient, base_url: str, username: str, password: str) -> str:
    response = await client.post(
        urljoin(_base_url(base_url) + "/", "/api/v1/auth/login"),
        json={"username": username, "password": password},
    )
    if response.status_code != 200:
        raise RuntimeError(f"login_failed_http_{response.status_code}")
    payload = response.json()
    token = payload.get("access_token")
    if not token:
        raise RuntimeError("login_response_missing_access_token")
    return str(token)


_TOKEN_CACHE: dict[str, tuple[str, float]] = {}
_TOKEN_TTL_SECONDS = 600


def _token_key(state: ConnectorState) -> str:
    return f"{_base_url(state.base_url)}|{state.username}"


async def _authorization_headers(
    client: httpx.AsyncClient, state: ConnectorState
) -> dict[str, str]:
    if state.bearer_token:
        return {"Authorization": f"Bearer {state.bearer_token}"}
    if state.username and state.password:
        key = _token_key(state)
        cached = _TOKEN_CACHE.get(key)
        if cached and cached[1] > time.monotonic():
            return {"Authorization": f"Bearer {cached[0]}"}
        token = await _login(client, state.base_url, state.username, state.password)
        _TOKEN_CACHE[key] = (token, time.monotonic() + _TOKEN_TTL_SECONDS)
        return {"Authorization": f"Bearer {token}"}
    raise RuntimeError("connector_credentials_missing")


async def _pull_resource(
    session: AsyncSession,
    client: httpx.AsyncClient,
    state: ConnectorState,
    *,
    subscription_id: str,
    cursor: str | None,
) -> tuple[dict[str, Any] | None, str | None]:
    settings = get_settings()
    if not subscription_id:
        return None, cursor

    url = urljoin(
        _base_url(state.base_url) + "/",
        f"/api/v1/handoff/subscriptions/{subscription_id}/records.ndjson",
    )
    headers = await _authorization_headers(client, state)
    response = await client.get(
        url,
        params={"cursor": cursor or "", "limit": settings.connector_page_size},
        headers=headers,
    )
    if response.status_code == 401:
        if state.bearer_token:
            raise RuntimeError("project1_token_rejected")
        _TOKEN_CACHE.pop(_token_key(state), None)
        response = await client.get(
            url,
            params={"cursor": cursor or "", "limit": settings.connector_page_size},
            headers=await _authorization_headers(client, state),
        )
    if response.status_code != 200:
        raise RuntimeError(f"pull_failed_http_{response.status_code}")

    next_cursor = response.headers.get("X-Next-Cursor") or cursor
    records, invalid, errors = parse_ndjson(response.content)
    if not records:
        return {
            "records": 0,
            "events": 0,
            "alerts": 0,
            "invalid": invalid,
            "next_cursor": next_cursor,
            "has_more": response.headers.get("X-Has-More") == "true",
        }, next_cursor

    stats = await ingest_records(
        session,
        records,
        channel="pull",
        subscription_id=subscription_id,
        cursor=next_cursor,
        authenticated=True,
        invalid_lines=invalid,
        parse_errors=errors,
    )

    if next_cursor and next_cursor != cursor:
        ack_url = urljoin(
            _base_url(state.base_url) + "/",
            f"/api/v1/handoff/subscriptions/{subscription_id}/cursor",
        )
        ack_headers = await _authorization_headers(client, state)
        ack = await client.post(
            ack_url,
            json={"cursor": next_cursor},
            headers=ack_headers,
        )
        if ack.status_code not in (200, 201, 204):
            raise RuntimeError(f"cursor_ack_failed_http_{ack.status_code}")

    stats["next_cursor"] = next_cursor
    stats["has_more"] = response.headers.get("X-Has-More") == "true"
    return stats, next_cursor


async def pull_once(session: AsyncSession, *, max_pages: int = 3) -> dict[str, Any]:
    state = await ensure_state(session)
    if not state.enabled:
        return {"ok": False, "message": "الموصّل معطّل", "records": 0}
    if not state.base_url:
        return {"ok": False, "message": "عنوان المشروع الأول غير مضبوط", "records": 0}
    if not state.events_subscription_id and not state.alerts_subscription_id:
        return {"ok": False, "message": "لا يوجد معرّف اشتراك للسحب", "records": 0}

    started = time.perf_counter()
    total_records = 0
    total_events = 0
    total_alerts = 0
    pages = 0
    last_error: str | None = None

    try:
        async with httpx.AsyncClient(
            timeout=30.0, follow_redirects=False, trust_env=False
        ) as client:
            for _ in range(max_pages):
                progressed = False
                for subscription_id, cursor_field in (
                    (state.events_subscription_id, "events_cursor"),
                    (state.alerts_subscription_id, "alerts_cursor"),
                ):
                    if not subscription_id:
                        continue
                    cursor = getattr(state, cursor_field)
                    stats, next_cursor = await _pull_resource(
                        session,
                        client,
                        state,
                        subscription_id=subscription_id,
                        cursor=cursor,
                    )
                    pages += 1
                    if stats is None:
                        continue
                    total_records += int(stats.get("records") or 0)
                    total_events += int(stats.get("events") or 0)
                    total_alerts += int(stats.get("alerts") or 0)
                    if next_cursor and next_cursor != cursor:
                        setattr(state, cursor_field, next_cursor)
                    if stats.get("has_more"):
                        progressed = True
                if not progressed:
                    break
    except Exception as exc:
        last_error = f"{type(exc).__name__}: {exc}"
        state.last_error = last_error
        state.last_pull_at = utcnow()
        await session.commit()
        log.warning("connector_pull_failed", extra={"error": last_error})
        return {
            "ok": False,
            "message": "فشل السحب",
            "error": last_error,
            "records": total_records,
        }

    state.last_pull_at = utcnow()
    state.last_success_at = utcnow()
    state.last_error = None
    state.records_pulled += total_records
    await session.commit()
    elapsed = round((time.perf_counter() - started) * 1000, 1)
    return {
        "ok": True,
        "message": "تم السحب",
        "records": total_records,
        "events": total_events,
        "alerts": total_alerts,
        "pages": pages,
        "elapsed_ms": elapsed,
        "events_cursor": state.events_cursor,
        "alerts_cursor": state.alerts_cursor,
    }


async def test_connection(state: ConnectorState) -> dict[str, Any]:
    if not state.base_url or not urlsplit(state.base_url).scheme:
        return {"ok": False, "reachable": False, "message": "عنوان غير صالح"}

    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(
            timeout=8.0, follow_redirects=False, trust_env=False
        ) as client:
            headers: dict[str, str] = {}
            authenticated = False
            auth_error: str | None = None
            try:
                headers = await _authorization_headers(client, state)
                authenticated = True
            except Exception as exc:
                auth_error = str(exc)

            response = await client.get(
                urljoin(_base_url(state.base_url) + "/", "/api/v1/system/health"),
                headers=headers,
            )
            elapsed = round((time.perf_counter() - started) * 1000, 1)
            return {
                "ok": response.status_code < 500,
                "reachable": True,
                "http_status": response.status_code,
                "authenticated": authenticated,
                "auth_error": auth_error,
                "elapsed_ms": elapsed,
                "message": "الاتصال بالمشروع الأول ناجح"
                if response.status_code < 500
                else "المشروع الأول أعاد خطأ خادم",
            }
    except Exception as exc:
        return {
            "ok": False,
            "reachable": False,
            "error": f"{type(exc).__name__}: {exc}",
            "message": "تعذّر الوصول إلى المشروع الأول",
        }


async def connector_loop() -> None:
    settings = get_settings()
    while True:
        try:
            async with session_scope() as session:
                state = await ensure_state(session)
                if state.enabled:
                    result = await pull_once(session)
                    if result.get("records"):
                        log.info(
                            "connector_pull records=%s events=%s alerts=%s pages=%s",
                            result.get("records"),
                            result.get("events"),
                            result.get("alerts"),
                            result.get("pages"),
                        )
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("connector_loop_error")
        await asyncio.sleep(max(5, settings.connector_interval_seconds))
