from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Node, User
from ..services import central
from ..services import remote_logging
from ..services.audit import log_audit
from .deps import client_ip, get_current_user, get_db, get_runtime, require_roles

router = APIRouter(prefix="/central/remote-logging", tags=["remote-logging"])


class RemoteLoggingBody(BaseModel):
    config: dict[str, Any] = Field(default_factory=dict)
    node_ids: list[int] | str | None = "all"
    dry_run: bool = False


@router.get("")
async def get_remote_logging(
    request: Request,
    node_ids: str | None = Query(default=None, description="Comma-separated node IDs"),
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    if node_ids:
        try:
            ids = [int(x) for x in node_ids.split(",") if x.strip()]
        except ValueError:
            raise HTTPException(status_code=400, detail="node_ids должен быть списком ID")
        nodes = (
            await db.execute(select(Node).where(Node.id.in_(ids)).order_by(Node.id))
        ).scalars().all()
    else:
        nodes = (
            await db.execute(select(Node).where(Node.enabled.is_(True)).order_by(Node.name))
        ).scalars().all()
    return {"nodes": await remote_logging.get_remote_logging(get_runtime(request), list(nodes))}


@router.post("")
async def apply_remote_logging(
    payload: RemoteLoggingBody,
    request: Request,
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    try:
        nodes = await central._select_nodes(db, payload.node_ids)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    try:
        results = await remote_logging.apply_remote_logging(
            get_runtime(request), nodes, payload.config, dry_run=payload.dry_run
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not payload.dry_run:
        await log_audit(
            db,
            username=current.username,
            user_id=current.id,
            action="central.remote_logging",
            details=", ".join(
                f"{r['node_name']}={'ok' if r['ok'] else 'error'}" for r in results
            ),
            ip_address=client_ip(request),
        )
    return {"dry_run": payload.dry_run, "results": results}
