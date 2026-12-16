from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Alert, Node, User
from ..services.alerts import resolve_alert_by_id
from ..services.audit import log_audit
from ..services.serializers import serialize_alert
from .deps import client_ip, get_current_user, get_db, get_runtime, require_roles

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("")
async def list_alerts(
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    node_id: int | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(Alert, Node.name).join(Node, Alert.node_id == Node.id)
    if status:
        stmt = stmt.where(Alert.status == status)
    if severity:
        stmt = stmt.where(Alert.severity == severity)
    if node_id is not None:
        stmt = stmt.where(Alert.node_id == node_id)
    stmt = stmt.order_by(Alert.created_at.desc(), Alert.id.desc()).offset(offset).limit(limit)
    rows = (await db.execute(stmt)).all()
    return [serialize_alert(alert, node_name=name) for alert, name in rows]


@router.post("/{alert_id}/resolve")
async def resolve_alert_endpoint(
    alert_id: int,
    request: Request,
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    alert = await db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Оповещение не найдено")
    node = await db.get(Node, alert.node_id)
    if alert.status == "active":
        await resolve_alert_by_id(get_runtime(request), db, alert, node)
        await log_audit(
            db,
            username=current.username,
            user_id=current.id,
            action="alert.resolve",
            node_id=alert.node_id,
            details=f"alert #{alert.id} {alert.type}",
            ip_address=client_ip(request),
        )
    return serialize_alert(alert, node_name=node.name if node else None)
