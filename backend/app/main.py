from __future__ import annotations

import logging
import json
import os
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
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


def _default_key_file(settings: Settings) -> Path:
    if settings.secret_key_file:
        return Path(settings.secret_key_file)
    url = settings.database_url
    if url.startswith("sqlite"):
        path_part = url.split("///", 1)[-1]
        if path_part and not path_part.startswith(":"):
            return Path(path_part).parent / ".pfleet_keys.json"
    return Path("./data/.pfleet_keys.json")


def _resolve_secret_key(settings: Settings) -> str:
    """Return SECRET_KEY from env, or load/generate a persistent key file.

    Encrypted data (backups, node API keys, SSH credentials, channel secrets) is
    derived from this key; losing it makes that data unreadable. Therefore a
    generated key is stored on disk once and reused on every restart.
    """
    if settings.secret_key:
        return settings.secret_key
    path = _default_key_file(settings)
    log = logging.getLogger("pfleet")
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            key = data.get("secret_key") if isinstance(data, dict) else None
        except (OSError, ValueError) as exc:
            raise RuntimeError(
                f"Cannot read secret key file {path}: {exc}. "
                "Set SECRET_KEY in the environment or restore the key file."
            ) from exc
        if not isinstance(key, str) or len(key) < 32:
            raise RuntimeError(
                f"Secret key file {path} is invalid or empty. "
                "Set SECRET_KEY in the environment or restore the key file."
            )
        log.info("Loaded SECRET_KEY from %s", path)
        return key

    generated = secrets.token_urlsafe(48)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "secret_key": generated,
                    "created_at": datetime.now(timezone.utc).isoformat(),
                },
                handle,
            )
        os.replace(tmp, path)
    except OSError as exc:
        raise RuntimeError(
            f"Cannot persist generated SECRET_KEY to {path}: {exc}. "
            "Set SECRET_KEY in the environment (and FERNET_KEY if required)."
        ) from exc
    log.warning(
        "SECRET_KEY is not set; generated a new persistent key in %s. "
        "Back up this file (or set SECRET_KEY explicitly) — without it encrypted "
        "backups, node credentials and channel secrets cannot be decrypted.",
        path,
    )
    return generated


def create_app(
    settings: Settings | None = None,
    http_transport: Any = None,
) -> FastAPI:
    settings = settings or Settings()
    _configure_logging(settings.log_level)
    settings.secret_key = _resolve_secret_key(settings)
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
