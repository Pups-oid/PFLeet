from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import AuditLog, User
from ..services.serializers import serialize_audit
from .deps import get_db, require_roles

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("")
async def list_audit(
    node_id: int | None = Query(default=None),
    action: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    _: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(AuditLog)
    if node_id is not None:
        stmt = stmt.where(AuditLog.node_id == node_id)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    stmt = stmt.order_by(AuditLog.id.desc()).offset(offset).limit(limit)
    entries = (await db.execute(stmt)).scalars().all()
    return [serialize_audit(entry) for entry in entries]
