from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from .config import Settings
from .models import Base
from .security import SecretBox


class Runtime:
    """Per-application runtime state (settings, DB engine, secret box)."""

    def __init__(self, settings: Settings, http_transport: Any = None) -> None:
        self.settings = settings
        self.http_transport = http_transport  # test hook: httpx transport for pfSense calls
        self.box = SecretBox(settings.fernet_key, settings.secret_key)
        self.engine: AsyncEngine | None = None
        self.session_factory: async_sessionmaker[AsyncSession] | None = None
        self._node_locks: dict[int, asyncio.Lock] = {}

    def node_lock(self, node_id: int) -> asyncio.Lock:
        """Serialize polling/backup mutations for one node within this process."""
        lock = self._node_locks.get(node_id)
        if lock is None:
            lock = asyncio.Lock()
            self._node_locks[node_id] = lock
        return lock

    async def init_db(self) -> None:
        url = self.settings.database_url
        if url.startswith("sqlite"):
            path_part = url.split("///", 1)[-1]
            if path_part and not path_part.startswith(":"):
                db_path = Path(path_part)
                if str(db_path.parent) not in ("", "."):
                    db_path.parent.mkdir(parents=True, exist_ok=True)
        self.engine = create_async_engine(url, future=True)
        if url.startswith("sqlite"):
            is_memory = url.rstrip("/").endswith(":memory:")

            @event.listens_for(self.engine.sync_engine, "connect")
            def _set_sqlite_pragma(dbapi_connection: Any, _connection_record: Any) -> None:
                cursor = dbapi_connection.cursor()
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.execute("PRAGMA busy_timeout=5000")
                if not is_memory:
                    cursor.execute("PRAGMA journal_mode=WAL")
                cursor.close()
        async with self.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        self.session_factory = async_sessionmaker(self.engine, expire_on_commit=False)

    def session(self) -> AsyncSession:
        if self.session_factory is None:
            raise RuntimeError("Database is not initialized")
        return self.session_factory()

    async def dispose(self) -> None:
        if self.engine is not None:
            await self.engine.dispose()
            self.engine = None
