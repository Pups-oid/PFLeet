from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Node, User
from ..services import central
from ..services import packages as pkg_service
from ..services.audit import log_audit
from .deps import client_ip, get_current_user, get_db, get_runtime, require_roles

router = APIRouter(prefix="/packages", tags=["packages"])


class PackageChangeBody(BaseModel):
    package_name: str | None = None
    profile_id: str | None = None
    node_ids: list[int] | str | None = "all"


class PackageConfigureBody(BaseModel):
    profile_id: str
    config: dict[str, Any] = Field(default_factory=dict)
    node_ids: list[int] | str | None = "all"
    ensure_installed: bool = True


async def _nodes(db: AsyncSession, node_ids: list[int] | str | None) -> list[Node]:
    try:
        return await central._select_nodes(db, node_ids)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/profiles")
async def profiles(_: User = Depends(get_current_user)) -> dict[str, Any]:
    return {"profiles": pkg_service.public_profiles()}


@router.get("/catalog")
async def catalog(
    request: Request,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    nodes = (
        await db.execute(select(Node).where(Node.enabled.is_(True)).order_by(Node.name))
    ).scalars().all()
    return await pkg_service.build_catalog(get_runtime(request), list(nodes))


@router.get("/deployments")
async def deployments(
    request: Request,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    return await pkg_service.list_deployments(get_runtime(request), db)


@router.post("/install")
async def install_packages(
    payload: PackageChangeBody,
    request: Request,
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    nodes = await _nodes(db, payload.node_ids)
    if not payload.package_name and not payload.profile_id:
        raise HTTPException(status_code=400, detail="Укажите package_name или profile_id")
    results = await pkg_service.change_package(
        get_runtime(request),
        nodes,
        package_name=payload.package_name,
        profile_id=payload.profile_id,
        remove=False,
    )
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="package.install",
        details=f"{payload.package_name or payload.profile_id}: "
        + ", ".join(f"{r['node_name']}={'ok' if r['ok'] else 'error'}" for r in results),
        ip_address=client_ip(request),
    )
    return {"results": results}


@router.post("/remove")
async def remove_packages(
    payload: PackageChangeBody,
    request: Request,
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    nodes = await _nodes(db, payload.node_ids)
    if not payload.package_name and not payload.profile_id:
        raise HTTPException(status_code=400, detail="Укажите package_name или profile_id")
    results = await pkg_service.change_package(
        get_runtime(request),
        nodes,
        package_name=payload.package_name,
        profile_id=payload.profile_id,
        remove=True,
    )
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="package.remove",
        details=f"{payload.package_name or payload.profile_id}: "
        + ", ".join(f"{r['node_name']}={'ok' if r['ok'] else 'error'}" for r in results),
        ip_address=client_ip(request),
    )
    return {"results": results}


@router.post("/configure")
async def configure_packages(
    payload: PackageConfigureBody,
    request: Request,
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    nodes = await _nodes(db, payload.node_ids)
    try:
        results = await pkg_service.configure_profile(
            get_runtime(request),
            db,
            nodes,
            profile_id=payload.profile_id,
            config=payload.config,
            ensure_installed=payload.ensure_installed,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="package.configure",
        details=f"{payload.profile_id}: "
        + ", ".join(f"{r['node_name']}={'ok' if r['ok'] else 'error'}" for r in results),
        ip_address=client_ip(request),
    )
    return {"results": results}
