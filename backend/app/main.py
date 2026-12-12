"""FastAPI application for Project 2 — Threat Detection & CTI Platform."""

from __future__ import annotations

import asyncio
import logging
import uuid
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse

from app.api.router import api_router
from app.core.config import get_settings
from app.db import dispose_db, init_db, session_scope
from app.services.bootstrap import bootstrap_admin, seed_iocs
from app.services.connector import connector_loop, ensure_state

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
log = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    await init_db()
    async with session_scope() as session:
        await bootstrap_admin(session)
        await seed_iocs(session)
        await ensure_state(session)

    task: asyncio.Task[None] | None = None
    if settings.environment.lower() not in {"test", "testing"}:
        task = asyncio.create_task(connector_loop())
        log.info("connector_loop_scheduled")

    yield

    if task is not None:
        task.cancel()
        with suppress(asyncio.CancelledError, Exception):
            await task
    await dispose_db()


settings = get_settings()
app = FastAPI(
    title="SIME Threat Intelligence Platform",
    description=(
        "المشروع الثاني — منصة كشف التهديدات والاستخبارات السيبرانية. "
        "تستهلك الأحداث الموحّدة والتنبيهات الأولية من المشروع الأول، "
        "تربطها، تُثريها، وتُصنّفها على MITRE ATT&CK."
    ),
    version=settings.app_version,
    lifespan=lifespan,
)

app.add_middleware(GZipMiddleware, minimum_size=1024)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("X-XSS-Protection", "0")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=()")
    if not request.url.path.startswith(("/docs", "/redoc", "/openapi.json")):
        response.headers.setdefault(
            "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"
        )
    response.headers.setdefault("X-Request-ID", request.headers.get("X-Request-ID") or uuid.uuid4().hex)
    if request.url.path.endswith("/auth/login"):
        response.headers.setdefault("Cache-Control", "no-store")
    if settings.is_production:
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response


@app.exception_handler(Exception)
async def unhandled_exception(request: Request, exc: Exception):
    log.exception("unhandled_error", extra={"path": request.url.path})
    return JSONResponse(status_code=500, content={"detail": "خطأ داخلي غير متوقع"})


app.include_router(api_router, prefix=settings.api_prefix)


@app.get("/", include_in_schema=False)
async def root() -> dict[str, str]:
    return {
        "service": settings.app_name,
        "version": settings.app_version,
        "docs": "/docs",
        "health": f"{settings.api_prefix}/health",
        "role": "project_2",
    }
