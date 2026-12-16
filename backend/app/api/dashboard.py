from __future__ import annotations

from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Alert, Backup, Node, User, utcnow
from ..services.serializers import (
    package_updates_count,
    serialize_alert,
    serialize_backup,
    serialize_node,
)
from .deps import get_current_user, get_db

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary")
async def dashboard_summary(
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    nodes = (await db.execute(select(Node).order_by(Node.name))).scalars().all()
    backup_rows = dict(
        (
            await db.execute(
                select(Backup.node_id, func.max(Backup.created_at)).group_by(Backup.node_id)
            )
        ).all()
    )
    alert_rows = dict(
        (
            await db.execute(
                select(Alert.node_id, func.count(Alert.id))
                .where(Alert.status == "active")
                .group_by(Alert.node_id)
            )
        ).all()
    )
    node_items = [
        serialize_node(
            node,
            last_backup_at=backup_rows.get(node.id),
            active_alerts=int(alert_rows.get(node.id, 0)),
        )
        for node in nodes
    ]

    active_rows = (
        await db.execute(
            select(Alert, Node.name)
            .join(Node, Alert.node_id == Node.id)
            .where(Alert.status == "active")
            .order_by(Alert.created_at.desc(), Alert.id.desc())
            .limit(20)
        )
    ).all()
    recent_backup_rows = (
        await db.execute(
            select(Backup, Node.name)
            .join(Node, Backup.node_id == Node.id)
            .order_by(Backup.id.desc())
            .limit(10)
        )
    ).all()

    active_count = int(
        (
            await db.execute(select(func.count(Alert.id)).where(Alert.status == "active"))
        ).scalar_one()
    )
    critical_count = int(
        (
            await db.execute(
                select(func.count(Alert.id)).where(
                    Alert.status == "active", Alert.severity == "critical"
                )
            )
        ).scalar_one()
    )
    backups_total = int((await db.execute(select(func.count(Backup.id)))).scalar_one())
    backups_24h = int(
        (
            await db.execute(
                select(func.count(Backup.id)).where(
                    Backup.created_at >= utcnow() - timedelta(hours=24)
                )
            )
        ).scalar_one()
    )

    return {
        "counts": {
            "nodes_total": len(nodes),
            "nodes_online": sum(1 for n in nodes if n.status == "online"),
            "nodes_offline": sum(1 for n in nodes if n.status == "offline"),
            "nodes_unknown": sum(1 for n in nodes if n.status not in ("online", "offline")),
            "active_alerts": active_count,
            "critical_alerts": critical_count,
            "package_updates": sum(package_updates_count(n) for n in nodes),
            "backups_total": backups_total,
            "backups_last_24h": backups_24h,
        },
        "nodes": node_items,
        "active_alerts": [
            serialize_alert(alert, node_name=node_name) for alert, node_name in active_rows
        ],
        "recent_backups": [
            serialize_backup(backup, node_name=node_name)
            for backup, node_name in recent_backup_rows
        ],
    }
