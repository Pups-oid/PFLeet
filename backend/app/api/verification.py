from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Node, User
from ..services import verification
from ..services.audit import log_audit
from .deps import client_ip, get_current_user, get_db, get_runtime, require_roles

router = APIRouter(prefix="/verification", tags=["verification"])


class RunBody(BaseModel):
    node_id: int | None = None


@router.get("/summary")
async def verification_summary(
    request: Request,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await verification.summary(get_runtime(request), db)


@router.get("/results")
async def verification_results(
    request: Request,
    node_id: int | None = Query(default=None),
    object_type: str | None = Query(default=None),
    status: str | None = Query(default=None),
    limit: int = Query(default=500, ge=1, le=2000),
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    return await verification.list_results(
        get_runtime(request),
        db,
        node_id=node_id,
        object_type=object_type,
        status=status,
        limit=limit,
    )


@router.get("/history")
async def verification_history(
    node_id: int | None = Query(default=None),
    object_type: str | None = Query(default=None),
    object_key: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    return await verification.list_history(
        db,
        node_id=node_id,
        object_type=object_type,
        object_key=object_key,
        limit=limit,
    )


@router.post("/run")
async def run_verification(
    request: Request,
    payload: RunBody | None = None,
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    runtime = get_runtime(request)
    body = payload or RunBody()
    if body.node_id is not None:
        node = await db.get(Node, body.node_id)
        if node is None:
            raise HTTPException(status_code=404, detail="Узел не найден")
        async with runtime.node_lock(node.id):
            results = await verification.verify_node(runtime, db, node, manual=True)
        checked = len(results)
        errors = sum(1 for r in results if r.status == "error")
        node_ids = [node.id]
    else:
        outcome = await verification.verify_all(runtime, manual=True)
        checked = outcome["checked"]
        errors = outcome["errors"]
        node_ids = []
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="verification.run",
        node_id=body.node_id,
        details=f"checked={checked} errors={errors}",
        ip_address=client_ip(request),
    )
    return {
        "ok": errors == 0,
        "checked": checked,
        "errors": errors,
        "node_ids": node_ids,
        "summary": await verification.summary(runtime, db),
    }
