"""FastAPI entrypoint for AETHER SYSTEMS Cloud Forensics Workbench."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from .config import (
    COMPETITION_SCOPE_HEADER,
    get_settings,
    load_or_create_instance_secret,
)
from .db import execute_state_read, init_state_db, readonly_evidence_cursor
from .routes import evidence, iam, investigation
from .seed_data import build_evidence_database


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    if not settings.evidence_db_path.exists() or not settings.artifacts_dir.exists():
        build_evidence_database(settings.evidence_db_path, make_readonly=True)
    init_state_db(settings)
    load_or_create_instance_secret(settings)
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    is_prod = settings.environment == "production"

    app = FastAPI(
        title=settings.app_name,
        docs_url=None if is_prod else "/docs",
        redoc_url=None if is_prod else "/redoc",
        openapi_url=None if is_prod else "/openapi.json",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def harden_api_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers["X-Competition-Scope"] = COMPETITION_SCOPE_HEADER
        if request.url.path.startswith("/api/investigation"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
            response.headers["Pragma"] = "no-cache"
        return response

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": str(exc.detail)},
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(_: Request, __: RequestValidationError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": "Invalid request parameters or payload."})

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_: Request, __: Exception) -> JSONResponse:
        return JSONResponse(status_code=500, content={"detail": "Internal server error."})

    app.include_router(evidence.router)
    app.include_router(iam.router)
    app.include_router(investigation.router)

    @app.get("/health", tags=["health"])
    def healthcheck() -> dict[str, str]:
        with readonly_evidence_cursor(settings) as cur:
            cur.execute("SELECT 1").fetchone()
        execute_state_read(settings, lambda conn: conn.execute("SELECT 1").fetchone())
        return {"status": "ok"}

    return app


app = create_app()
