from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Node, User
from ..services.network_inventory import route_inventory, vlan_inventory
from .deps import get_current_user, get_db, get_runtime

router = APIRouter(prefix="/network", tags=["network"])


async def _enabled_nodes(db: AsyncSession) -> list[Node]:
    return list(
        (
            await db.execute(
                select(Node).where(Node.enabled.is_(True)).order_by(Node.name)
            )
        ).scalars().all()
    )


@router.get("/vlans")
async def get_vlan_inventory(
    request: Request,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    nodes = await _enabled_nodes(db)
    return await vlan_inventory(get_runtime(request), nodes)


@router.get("/routes")
async def get_route_inventory(
    request: Request,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    nodes = await _enabled_nodes(db)
    return await route_inventory(get_runtime(request), nodes)
