"""FastAPI application entry point for SentinelX."""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.exc import OperationalError

import app.models  # noqa: F401
from app.api.v1 import api_router
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.db.base import Base
from app.db.session import SessionLocal, engine
from app.services.auth_service import AuthService

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Application startup/shutdown lifecycle."""
    settings = get_settings()
    configure_logging(settings.log_level)
    if settings.app_env.lower() != "testing":
        if os.environ.get("VERCEL") and settings.database_url.startswith("sqlite"):
            Base.metadata.create_all(bind=engine)
        if settings.bootstrap_admin_username and settings.bootstrap_admin_password:
            db = SessionLocal()
            try:
                AuthService(db, settings).bootstrap_admin_if_configured()
            except OperationalError:
                logger.warning(
                    "Database tables not initialized yet; run 'alembic upgrade head' first."
                )
            finally:
                db.close()
    yield


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    settings = get_settings()
    is_vercel = bool(os.environ.get("VERCEL"))
    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        description="SentinelX — Detection Engineering & Incident Investigation Platform",
        docs_url="/api/docs" if is_vercel else "/docs",
        redoc_url="/api/redoc" if is_vercel else "/redoc",
        openapi_url="/api/openapi.json" if is_vercel else "/openapi.json",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next) -> Response:  # type: ignore[no-untyped-def]
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    app.include_router(api_router)
    return app


app = create_app()
