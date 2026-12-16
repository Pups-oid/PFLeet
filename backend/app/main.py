from __future__ import annotations

import logging
import secrets
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import __version__
from .api import api_router
from .config import Settings
from .database import Runtime
from .services.scheduler import start_scheduler, stop_scheduler
from .services.seed import seed_initial_data


def _configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def create_app(
    settings: Settings | None = None,
    http_transport: Any = None,
) -> FastAPI:
    settings = settings or Settings()
    _configure_logging(settings.log_level)
    if not settings.secret_key:
        settings.secret_key = secrets.token_urlsafe(48)
        logging.getLogger("pfleet").warning(
            "SECRET_KEY is not set; generated an ephemeral key. "
            "Set SECRET_KEY in the environment for persistent sessions and encrypted data."
        )
    runtime = Runtime(settings, http_transport=http_transport)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await runtime.init_db()
        await seed_initial_data(runtime)
        task = start_scheduler(runtime) if settings.scheduler_enabled else None
        if task is not None:
            logging.getLogger("pfleet").info(
                "Scheduler started (poll every %ss)", settings.poll_interval_seconds
            )
        try:
            yield
        finally:
            if task is not None:
                await stop_scheduler(task)
            await runtime.dispose()

    app = FastAPI(
        title="Pfleet API",
        description="Centralized management for multiple pfSense firewalls",
        version=__version__,
        lifespan=lifespan,
        docs_url="/api/docs" if settings.expose_api_docs else None,
        openapi_url="/api/openapi.json" if settings.expose_api_docs else None,
        redoc_url=None,
    )
    app.state.runtime = runtime
    app.state.settings = settings
    if settings.cors_origin_list:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origin_list,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )
    app.include_router(api_router)

    @app.get("/api/health", tags=["system"])
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    return app


app = create_app()
