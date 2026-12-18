"""Idempotent tail cursor for line-oriented pfSense logs.

The previous implementation stored only the fingerprint of the last line and
reprocessed the entire buffer when that line disappeared (log rotation, limit
truncation, out-of-order response). Here we keep a bounded window of recent
fingerprints and find the longest suffix of the previous window that still
occurs contiguously in the new buffer. Everything after that overlap is new.
"""

from __future__ import annotations

import hashlib
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from ..models import LogCursor

CURSOR_WINDOW = 2000


def fingerprint(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8", errors="replace")).hexdigest()


def select_new_lines(previous: list[str], logs: list[str]) -> list[str]:
    """Return the suffix of ``logs`` that has not been consumed yet."""
    if not logs:
        return []
    new_fps = [fingerprint(line) for line in logs]
    if not previous:
        return list(logs)
    limit = min(len(previous), len(new_fps))
    for size in range(limit, 0, -1):
        suffix = previous[-size:]
        matches = [
            index
            for index in range(0, len(new_fps) - size + 1)
            if new_fps[index : index + size] == suffix
        ]
        if matches:
            return list(logs[matches[0] + size :])
    # No overlap at all: the log was rotated/truncated or the whole previous
    # window fell out of the returned slice; everything present is new.
    return list(logs)


async def new_log_lines(
    db: AsyncSession, node_id: int, kind: str, logs: list[str]
) -> list[str]:
    if not logs:
        return []
    state = await db.get(LogCursor, (node_id, kind))
    previous = list(state.fingerprints or []) if state is not None else []
    new_lines = select_new_lines(previous, logs)
    if state is None:
        state = LogCursor(node_id=node_id, kind=kind, fingerprints=[])
        db.add(state)
    state.fingerprints = [fingerprint(line) for line in logs][-CURSOR_WINDOW:]
    return new_lines
