from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Backup, Node, User
from ..services.audit import log_audit
from ..services.backups import backup_xml, compute_backup_diff, get_previous_backup_id
from ..services.serializers import serialize_backup
from .deps import client_ip, get_current_user, get_db, get_runtime, require_roles

router = APIRouter(prefix="/backups", tags=["backups"])


async def _get_backup(db: AsyncSession, backup_id: int) -> Backup:
    backup = await db.get(Backup, backup_id)
    if backup is None:
        raise HTTPException(status_code=404, detail="Резервная копия не найдена")
    return backup


def _safe_filename(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip("-") or "node"


@router.get("")
async def list_backups(
    node_id: int | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(Backup, Node.name).join(Node, Backup.node_id == Node.id)
    if node_id is not None:
        stmt = stmt.where(Backup.node_id == node_id)
    stmt = stmt.order_by(Backup.node_id, Backup.id)
    rows = (await db.execute(stmt)).all()
    last_by_node: dict[int, int] = {}
    items: list[dict[str, Any]] = []
    for backup, node_name in rows:
        previous_id = last_by_node.get(backup.node_id)
        items.append(
            serialize_backup(backup, node_name=node_name, previous_id=previous_id)
        )
        last_by_node[backup.node_id] = backup.id
    items.sort(key=lambda item: item["id"], reverse=True)
    return items[offset : offset + limit]


@router.get("/{backup_id}")
async def get_backup(
    backup_id: int,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    backup = await _get_backup(db, backup_id)
    node = await db.get(Node, backup.node_id)
    previous_id = await get_previous_backup_id(db, backup)
    return serialize_backup(
        backup, node_name=node.name if node else None, previous_id=previous_id
    )


@router.get("/{backup_id}/content", response_class=PlainTextResponse)
async def download_backup(
    backup_id: int,
    request: Request,
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> PlainTextResponse:
    backup = await _get_backup(db, backup_id)
    node = await db.get(Node, backup.node_id)
    runtime = get_runtime(request)
    try:
        xml = backup_xml(runtime, backup)
    except ValueError as exc:
        raise HTTPException(status_code=500, detail=str(exc))
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="backup.download",
        node_id=backup.node_id,
        details=f"backup #{backup.id}",
        ip_address=client_ip(request),
    )
    filename = (
        f"{_safe_filename(node.name if node else 'node')}-config-"
        f"{backup.created_at.strftime('%Y%m%d-%H%M%S')}.xml"
    )
    return PlainTextResponse(
        xml,
        media_type="application/xml",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/{backup_id}/diff")
async def backup_diff(
    backup_id: int,
    request: Request,
    against: int | None = Query(default=None),
    _: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    backup = await _get_backup(db, backup_id)
    node = await db.get(Node, backup.node_id)
    runtime = get_runtime(request)
    try:
        result = await compute_backup_diff(runtime, db, backup, against)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    base: Backup | None = None
    if result.get("base_id") is not None:
        base = await db.get(Backup, result["base_id"])
    node_name = node.name if node else None
    return {
        "backup": serialize_backup(
            backup,
            node_name=node_name,
            previous_id=await get_previous_backup_id(db, backup),
        ),
        "against": serialize_backup(base, node_name=node_name) if base is not None else None,
        "unified": result["unified"],
        "added": result["added"],
        "removed": result["removed"],
        "identical": result["identical"],
    }


@router.delete("/{backup_id}")
async def delete_backup(
    backup_id: int,
    request: Request,
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    backup = await _get_backup(db, backup_id)
    node_id = backup.node_id
    await db.delete(backup)
    await db.commit()
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="backup.delete",
        node_id=node_id,
        details=f"backup #{backup_id}",
        ip_address=client_ip(request),
    )
    return {"ok": True}
