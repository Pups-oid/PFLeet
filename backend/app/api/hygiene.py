from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Node, User
from ..services.hygiene import analyze_all, analyze_node
from .deps import get_current_user, get_db, get_runtime

router = APIRouter(prefix="/hygiene", tags=["hygiene"])


@router.get("/summary")
async def hygiene_summary(
    request: Request,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await analyze_all(get_runtime(request), db)


@router.get("/nodes/{node_id}")
async def hygiene_node(
    node_id: int,
    request: Request,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await db.get(Node, node_id)
    if node is None:
        raise HTTPException(status_code=404, detail="Узел не найден")
    return await analyze_node(get_runtime(request), db, node)
