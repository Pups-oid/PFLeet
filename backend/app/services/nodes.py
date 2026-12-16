from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Alert, Backup, Node
from ..pfsense import PfSenseError, pfsense_client
from .serializers import serialize_node, serialize_node_detail


def normalize_base_url(url: str) -> str:
    url = (url or "").strip().rstrip("/")
    if not url.startswith(("http://", "https://")):
        raise ValueError("URL должен начинаться с http:// или https://")
    return url


async def node_stats(db: AsyncSession, node_id: int) -> tuple[datetime | None, int]:
    last_backup_at = (
        await db.execute(select(func.max(Backup.created_at)).where(Backup.node_id == node_id))
    ).scalar_one_or_none()
    active_alerts = (
        await db.execute(
            select(func.count(Alert.id)).where(
                Alert.node_id == node_id, Alert.status == "active"
            )
        )
    ).scalar_one()
    return last_backup_at, int(active_alerts or 0)


async def node_as_dict(db: AsyncSession, node: Node, *, detail: bool = False) -> dict[str, Any]:
    last_backup_at, active_alerts = await node_stats(db, node.id)
    if detail:
        return serialize_node_detail(
            node, last_backup_at=last_backup_at, active_alerts=active_alerts
        )
    return serialize_node(node, last_backup_at=last_backup_at, active_alerts=active_alerts)


async def test_connection(runtime: Any, node: Node) -> dict[str, Any]:
    try:
        async with pfsense_client(runtime, node) as client:
            status, version = await asyncio.gather(
                client.get_system_status(), client.get_version()
            )
        return {
            "ok": True,
            "platform": status.get("platform") if isinstance(status, dict) else None,
            "serial": status.get("serial") if isinstance(status, dict) else None,
            "version": version.get("version") if isinstance(version, dict) else None,
            "error": None,
        }
    except PfSenseError as exc:
        return {"ok": False, "error": str(exc)}
