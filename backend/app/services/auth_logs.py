"""Ingest pfSense authentication events into the central audit log.

Authentication events come from ``/api/v2/status/logs/auth`` (raw /var/log/auth.log).
Recognised entries (SSH and webConfigurator logins) are stored as audit records:
username, source address, node, event type and raw line.
"""

from __future__ import annotations

import hashlib
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import AuditLog, AuthLogState, Node, utcnow
from ..pfsense import PfSenseError, pfsense_client

logger = logging.getLogger("pfleet.auth_logs")

_IP = r"[0-9a-fA-F:.]+"
_USER = r"[A-Za-z0-9._@\\-]+"
_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (
        re.compile(rf"Accepted\s+\S+\s+for\s+(?:invalid user\s+)?(?P<user>{_USER})\s+from\s+(?P<ip>{_IP})", re.I),
        "success",
        "ssh",
    ),
    (
        re.compile(rf"Failed\s+\S+\s+for\s+(?:invalid user\s+)?(?P<user>{_USER})\s+from\s+(?P<ip>{_IP})", re.I),
        "failed",
        "ssh",
    ),
    (
        re.compile(rf"Invalid user\s+(?P<user>{_USER})\s+from\s+(?P<ip>{_IP})", re.I),
        "failed",
        "ssh",
    ),
    (
        re.compile(rf"Successful login for user\s+['\"]?(?P<user>{_USER})['\"]?\s+from:?\s+(?P<ip>{_IP})", re.I),
        "success",
        "webgui",
    ),
    (
        re.compile(rf"Failed login for user\s+['\"]?(?P<user>{_USER})['\"]?\s+from:?\s+(?P<ip>{_IP})", re.I),
        "failed",
        "webgui",
    ),
    (
        re.compile(rf"authentication\s+(?:succeeded|success)\s+for\s+user\s+['\"]?(?P<user>{_USER})['\"]?\s+from\s+(?P<ip>{_IP})", re.I),
        "success",
        "auth",
    ),
    (
        re.compile(rf"authentication\s+failed\s+for\s+user\s+['\"]?(?P<user>{_USER})['\"]?\s+from\s+(?P<ip>{_IP})", re.I),
        "failed",
        "auth",
    ),
]

_SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Za-z]{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
)
_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def _fingerprint(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8", errors="replace")).hexdigest()


def _parse_event_time(line: str) -> datetime:
    now = utcnow()
    match = _SYSLOG_RE.match(line)
    if not match:
        return now
    month = _MONTHS.get(match.group("mon"), now.month)
    try:
        hh, mm, ss = (int(x) for x in match.group("time").split(":"))
        event = datetime(now.year, month, int(match.group("day")), hh, mm, ss, tzinfo=timezone.utc)
        if event > now + timedelta(days=1):
            event = event.replace(year=now.year - 1)
        return event
    except ValueError:
        return now


def parse_auth_line(line: str) -> dict[str, Any] | None:
    if not line:
        return None
    for pattern, result, channel in _PATTERNS:
        match = pattern.search(line)
        if match:
            return {
                "username": match.group("user")[:64],
                "ip_address": match.group("ip")[:64],
                "result": result,
                "channel": channel,
                "event_time": _parse_event_time(line),
                "raw": line.strip()[:2000],
            }
    return None


async def collect_auth_logs(
    runtime: Any, db: AsyncSession, node: Node, logs: list[str]
) -> dict[str, Any]:
    state = await db.get(AuthLogState, node.id)
    if state is None:
        state = AuthLogState(node_id=node.id)
        db.add(state)
    new_lines: list[str]
    if state.last_fingerprint:
        index = -1
        for i in range(len(logs) - 1, -1, -1):
            if _fingerprint(logs[i]) == state.last_fingerprint:
                index = i
                break
        new_lines = logs[index + 1:] if index >= 0 else logs
    else:
        new_lines = logs
    recorded = 0
    for line in new_lines:
        event = parse_auth_line(line)
        if event is None:
            continue
        action = "node.auth.login_success" if event["result"] == "success" else "node.auth.login_failed"
        details = (
            f"{event['channel']}: {event['raw']}"
        )
        db.add(
            AuditLog(
                created_at=event["event_time"],
                username=event["username"],
                action=action,
                node_id=node.id,
                details=details[:4000],
                ip_address=event["ip_address"],
            )
        )
        recorded += 1
    if logs:
        state.last_fingerprint = _fingerprint(logs[-1])
    await db.commit()
    return {"processed": len(new_lines), "recorded": recorded}


async def fetch_and_collect_auth_logs(
    runtime: Any, db: AsyncSession, node: Node
) -> dict[str, Any]:
    try:
        async with pfsense_client(runtime, node) as client:
            entries = await client.get_auth_logs(500)
    except PfSenseError as exc:
        logger.warning("Auth log fetch failed for %s: %s", node.name, exc)
        return {"processed": 0, "recorded": 0, "error": str(exc)}
    logs = [str(item.get("text") or "") for item in entries if isinstance(item, dict)]
    return await collect_auth_logs(runtime, db, node, logs)
