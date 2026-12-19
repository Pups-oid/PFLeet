from __future__ import annotations

from datetime import timedelta
from typing import Any, Literal
from urllib.parse import urlparse

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Alert, Backup, MetricSample, Node, SshHostKey, User, utcnow
from ..pfsense import PfSenseError
from ..services import updates as updates_service
from ..services.audit import log_audit
from ..services.backups import create_backup
from ..services.backups import get_previous_backup_id
from ..services.monitor import refresh_node
from ..services.nodes import node_as_dict, normalize_base_url, test_connection
from ..services.rule_stats import fetch_node_rule_stats
from ..services.serializers import (
    iso,
    serialize_backup,
    serialize_node,
)
from .deps import client_ip, get_current_user, get_db, get_runtime, require_roles

router = APIRouter(prefix="/nodes", tags=["nodes"])


class NodeCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    base_url: str
    api_key: str = Field(min_length=1)
    description: str | None = None
    location: str | None = None
    tags: list[str] = Field(default_factory=list)
    verify_tls: bool = True
    enabled: bool = True
    backup_interval_hours: int | None = Field(default=None, ge=0, le=24 * 365)
    backup_retention: int | None = Field(default=None, ge=0, le=10000)
    backup_transport: Literal["auto", "api", "ssh"] = "auto"
    ssh_host: str | None = None
    ssh_port: int = Field(default=22, ge=1, le=65535)
    ssh_username: str | None = None
    ssh_password: str | None = None
    ssh_private_key: str | None = None


class NodeUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    base_url: str | None = None
    api_key: str | None = None
    description: str | None = None
    location: str | None = None
    tags: list[str] | None = None
    verify_tls: bool | None = None
    enabled: bool | None = None
    backup_interval_hours: int | None = Field(default=None, ge=0, le=24 * 365)
    backup_retention: int | None = Field(default=None, ge=0, le=10000)
    backup_transport: Literal["auto", "api", "ssh"] | None = None
    ssh_host: str | None = None
    ssh_port: int | None = Field(default=None, ge=1, le=65535)
    ssh_username: str | None = None
    ssh_password: str | None = None
    ssh_private_key: str | None = None


async def _get_node(db: AsyncSession, node_id: int) -> Node:
    node = await db.get(Node, node_id)
    if node is None:
        raise HTTPException(status_code=404, detail="Узел не найден")
    return node


def _effective_ssh_host(base_url: str, ssh_host: str | None) -> str:
    if ssh_host and ssh_host.strip():
        return ssh_host.strip().lower()
    return (urlparse(base_url).hostname or "").strip().lower()


@router.get("")
async def list_nodes(
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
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
    return [
        serialize_node(
            node,
            last_backup_at=backup_rows.get(node.id),
            active_alerts=int(alert_rows.get(node.id, 0)),
        )
        for node in nodes
    ]


@router.post("")
async def create_node(
    payload: NodeCreate,
    request: Request,
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    runtime = get_runtime(request)
    try:
        base_url = normalize_base_url(payload.base_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    name = payload.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Имя узла не может быть пустым")
    existing = (
        await db.execute(select(Node).where(Node.name == name))
    ).scalars().first()
    if existing is not None:
        raise HTTPException(status_code=409, detail="Узел с таким именем уже существует")
    node = Node(
        name=name,
        base_url=base_url,
        description=payload.description,
        location=payload.location,
        tags=[str(t) for t in payload.tags],
        api_key_enc=runtime.box.encrypt(payload.api_key),
        verify_tls=payload.verify_tls,
        enabled=payload.enabled,
        backup_interval_hours=payload.backup_interval_hours,
        backup_retention=payload.backup_retention,
        backup_transport=payload.backup_transport,
        ssh_host=(payload.ssh_host.strip() if payload.ssh_host else None),
        ssh_port=payload.ssh_port,
        ssh_username=(payload.ssh_username.strip() if payload.ssh_username else None),
        ssh_password_enc=(runtime.box.encrypt(payload.ssh_password) if payload.ssh_password else None),
        ssh_private_key_enc=(runtime.box.encrypt(payload.ssh_private_key) if payload.ssh_private_key else None),
    )
    db.add(node)
    await db.commit()
    await db.refresh(node)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="node.create",
        node_id=node.id,
        details=f"{node.name} ({node.base_url})",
        ip_address=client_ip(request),
    )
    return await node_as_dict(db, node, detail=True)


@router.get("/{node_id}")
async def get_node(
    node_id: int,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    return await node_as_dict(db, node, detail=True)


@router.patch("/{node_id}")
async def update_node(
    node_id: int,
    payload: NodeUpdate,
    request: Request,
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    runtime = get_runtime(request)
    node = await _get_node(db, node_id)
    data = payload.model_dump(exclude_unset=True)

    if data.get("name") is not None:
        name = str(data["name"]).strip()
        if not name:
            raise HTTPException(status_code=400, detail="Имя узла не может быть пустым")
        clash = (
            await db.execute(select(Node).where(Node.name == name, Node.id != node.id))
        ).scalars().first()
        if clash is not None:
            raise HTTPException(status_code=409, detail="Узел с таким именем уже существует")
        node.name = name
    new_base_url = node.base_url
    if data.get("base_url") is not None:
        try:
            new_base_url = normalize_base_url(data["base_url"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    new_ssh_host = node.ssh_host
    if "ssh_host" in data:
        new_ssh_host = (str(data["ssh_host"]).strip() if data["ssh_host"] else None)

    # An operator may edit nodes, but must not be able to redirect stored
    # credentials to an endpoint they control. Changing where credentials are
    # sent requires either admin rights or fresh credentials for the new endpoint.
    if current.role != "admin":
        base_url_changed = new_base_url != node.base_url
        verify_disabled = bool(node.verify_tls and data.get("verify_tls") is False)
        if (base_url_changed or verify_disabled) and not data.get("api_key"):
            raise HTTPException(
                status_code=403,
                detail=(
                    "Смена адреса узла или отключение проверки TLS оператором требует "
                    "повторного ввода API-ключа для нового адреса"
                ),
            )
        has_stored_ssh = bool(node.ssh_password_enc or node.ssh_private_key_enc)
        old_ssh_host = _effective_ssh_host(node.base_url, node.ssh_host)
        new_ssh_host_effective = _effective_ssh_host(new_base_url, new_ssh_host)
        fresh_ssh = bool(data.get("ssh_password") or data.get("ssh_private_key"))
        if has_stored_ssh and old_ssh_host != new_ssh_host_effective and not fresh_ssh:
            raise HTTPException(
                status_code=403,
                detail=(
                    "Смена SSH-хоста оператором требует повторного ввода SSH-пароля "
                    "или приватного ключа"
                ),
            )
    node.base_url = new_base_url
    if data.get("api_key"):
        node.api_key_enc = runtime.box.encrypt(str(data["api_key"]))
    if "description" in data:
        node.description = data["description"]
    if "location" in data:
        node.location = data["location"]
    if "tags" in data:
        node.tags = [str(t) for t in (data["tags"] or [])]
    if data.get("verify_tls") is not None:
        node.verify_tls = bool(data["verify_tls"])
    if data.get("enabled") is not None:
        node.enabled = bool(data["enabled"])
    if "backup_interval_hours" in data:
        node.backup_interval_hours = data["backup_interval_hours"]
    if "backup_retention" in data:
        node.backup_retention = data["backup_retention"]
    if data.get("backup_transport") is not None:
        node.backup_transport = data["backup_transport"]
    if "ssh_host" in data:
        node.ssh_host = new_ssh_host
    if data.get("ssh_port") is not None:
        node.ssh_port = int(data["ssh_port"])
    if "ssh_username" in data:
        node.ssh_username = (str(data["ssh_username"]).strip() if data["ssh_username"] else None)
    if "ssh_password" in data:
        node.ssh_password_enc = (
            runtime.box.encrypt(str(data["ssh_password"])) if data["ssh_password"] else None
        )
    if "ssh_private_key" in data:
        node.ssh_private_key_enc = (
            runtime.box.encrypt(str(data["ssh_private_key"])) if data["ssh_private_key"] else None
        )
    await db.commit()
    await db.refresh(node)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="node.update",
        node_id=node.id,
        details=", ".join(k for k in data if k not in ("api_key", "ssh_password", "ssh_private_key")),
        ip_address=client_ip(request),
    )
    return await node_as_dict(db, node, detail=True)


@router.delete("/{node_id}")
async def delete_node(
    node_id: int,
    request: Request,
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    name = node.name
    await db.delete(node)
    await db.commit()
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="node.delete",
        details=f"{name} (#{node_id})",
        ip_address=client_ip(request),
    )
    return {"ok": True}


@router.post("/{node_id}/test")
async def test_node(
    node_id: int,
    request: Request,
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    runtime = get_runtime(request)
    result = await test_connection(runtime, node)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="node.test",
        node_id=node.id,
        details="ok" if result.get("ok") else f"fail: {result.get('error')}",
        ip_address=client_ip(request),
    )
    return result


@router.post("/{node_id}/poll")
async def poll_node(
    node_id: int,
    request: Request,
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    runtime = get_runtime(request)
    async with runtime.node_lock(node_id):
        await refresh_node(runtime, db, node)
    await db.refresh(node)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="node.poll",
        node_id=node.id,
        details=node.status,
        ip_address=client_ip(request),
    )
    return await node_as_dict(db, node, detail=True)


@router.get("/{node_id}/metrics")
async def node_metrics(
    node_id: int,
    hours: float = Query(default=24, ge=0, le=24 * 31),
    limit: int = Query(default=5000, ge=1, le=20000),
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    await _get_node(db, node_id)
    stmt = select(MetricSample).where(MetricSample.node_id == node_id)
    if hours > 0:
        stmt = stmt.where(MetricSample.timestamp >= utcnow() - timedelta(hours=hours))
    stmt = stmt.order_by(MetricSample.timestamp.desc()).limit(limit)
    samples = list((await db.execute(stmt)).scalars().all())
    samples.reverse()
    return [
        {
            "timestamp": iso(s.timestamp),
            "cpu_usage": s.cpu_usage,
            "mem_usage": s.mem_usage,
            "disk_usage": s.disk_usage,
            "temp_c": s.temp_c,
        }
        for s in samples
    ]


@router.get("/{node_id}/rule-stats")
async def node_rule_stats(
    node_id: int,
    request: Request,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    runtime = get_runtime(request)
    async with runtime.node_lock(node_id):
        return await fetch_node_rule_stats(runtime, db, node)


@router.get("/{node_id}/backups")
async def node_backups(
    node_id: int,
    limit: int = Query(default=100, ge=1, le=1000),
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    node = await _get_node(db, node_id)
    rows = (
        await db.execute(
            select(Backup)
            .where(Backup.node_id == node_id)
            .order_by(Backup.id.desc())
            .limit(limit)
        )
    ).scalars().all()
    ordered = list(rows)
    previous_by_id: dict[int, int | None] = {}
    for i, backup in enumerate(ordered):
        previous_by_id[backup.id] = ordered[i + 1].id if i + 1 < len(ordered) else None
    return [
        serialize_backup(b, node_name=node.name, previous_id=previous_by_id.get(b.id))
        for b in ordered
    ]


@router.post("/{node_id}/backups")
async def create_node_backup(
    node_id: int,
    request: Request,
    payload: dict[str, Any] = Body(default={}),
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    runtime = get_runtime(request)
    note = payload.get("note") if isinstance(payload, dict) else None
    try:
        async with runtime.node_lock(node_id):
            backup, created = await create_backup(
                runtime, db, node, source="manual", note=str(note) if note else None
            )
    except PfSenseError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="backup.create",
        node_id=node.id,
        details=f"backup #{backup.id}, created={created}",
        ip_address=client_ip(request),
    )
    return {
        "created": created,
        "backup": serialize_backup(
            backup,
            node_name=node.name,
            previous_id=await get_previous_backup_id(db, backup) if created else None,
        ),
    }


@router.get("/{node_id}/updates")
async def get_node_updates(
    node_id: int,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    return {
        "version": node.version_info or {},
        "version_str": node.pfsense_version,
        "packages": node.packages or [],
        "last_updated": iso(node.last_packages_at),
    }


@router.post("/{node_id}/updates/refresh")
async def refresh_node_updates(
    node_id: int,
    request: Request,
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    runtime = get_runtime(request)
    try:
        data = await updates_service.refresh_updates(runtime, db, node)
    except PfSenseError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="updates.refresh",
        node_id=node.id,
        ip_address=client_ip(request),
    )
    return data


@router.post("/{node_id}/updates/packages")
async def install_node_package(
    node_id: int,
    request: Request,
    payload: dict[str, Any] = Body(...),
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    runtime = get_runtime(request)
    name = str(payload.get("name") or "")
    try:
        result = await updates_service.install_package(runtime, node, name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except PfSenseError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="package.install",
        node_id=node.id,
        details=name,
        ip_address=client_ip(request),
    )
    return {"ok": True, "data": result}


@router.delete("/{node_id}/updates/packages/{package_name}")
async def remove_node_package(
    node_id: int,
    package_name: str,
    request: Request,
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    runtime = get_runtime(request)
    try:
        result = await updates_service.remove_package(runtime, node, package_name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except PfSenseError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="package.remove",
        node_id=node.id,
        details=package_name,
        ip_address=client_ip(request),
    )
    return {"ok": True, "data": result}


@router.post("/{node_id}/updates/system")
async def system_update_node(
    node_id: int,
    request: Request,
    payload: dict[str, Any] = Body(default={}),
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    if not payload.get("confirm"):
        raise HTTPException(
            status_code=400,
            detail="Для запуска обновления системы передайте confirm=true",
        )
    runtime = get_runtime(request)
    try:
        result = await updates_service.trigger_system_update(runtime, node)
    except PfSenseError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="updates.system",
        node_id=node.id,
        details="system update triggered",
        ip_address=client_ip(request),
    )
    return {"ok": True, "data": result}


@router.delete("/{node_id}/ssh-host-key")
async def reset_ssh_host_key(
    node_id: int,
    request: Request,
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Forget the pinned SSH host key; the next SSH backup trusts the new key (TOFU)."""
    node = await _get_node(db, node_id)
    stored = await db.get(SshHostKey, node.id)
    existed = stored is not None
    if stored is not None:
        await db.delete(stored)
        await db.commit()
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="node.ssh_host_key.reset",
        node_id=node.id,
        details=f"host key reset (existed={existed})",
        ip_address=client_ip(request),
    )
    return {"ok": True, "reset": existed}
