from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import ProvisioningSession, User
from ..services import provisioning
from ..services.audit import log_audit
from .deps import client_ip, get_db, get_runtime, require_roles

router = APIRouter(prefix="/provisioning", tags=["provisioning"])


def _http_error(exc: Exception) -> HTTPException:
    return HTTPException(status_code=400, detail=str(exc))


class SessionCreateBody(BaseModel):
    mode: Literal["mock", "real"] = "mock"
    node_name: str
    host: str | None = None
    ssh_port: int = 22
    ssh_username: str | None = None
    ssh_password: str | None = None
    pfrest_url: str | None = None
    verify_tls: bool = False
    rollback_seconds: int | None = None


class InterfaceBody(BaseModel):
    interface: str
    type: Literal["none", "static", "dhcp"] = "none"
    ip_cidr: str | None = None
    gateway: str | None = None
    descr: str | None = None


class MgmtVlanBody(BaseModel):
    enabled: bool = False
    parent_if: str | None = None
    tag: int | None = None
    ip_cidr: str | None = None
    gateway: str | None = None
    descr: str | None = "MGMT"


class DhcpBody(BaseModel):
    enabled: bool = True
    interface: str = "lan"
    range_from: str | None = None
    range_to: str | None = None
    gateway: str | None = None
    domain: str | None = None
    dnsserver: list[str] = Field(default_factory=list)
    defaultleasetime: int = 86400
    maxleasetime: int = 86400


class SystemDnsBody(BaseModel):
    dnsserver: list[str] = Field(default_factory=list)
    dnsallowoverride: bool = True
    dnslocalhost: Literal["auto", "local", "remote"] | None = "auto"


class DnsResolverBody(BaseModel):
    enable: bool = True
    dnssec: bool = True
    forwarding: bool = False


class ExecuteBody(BaseModel):
    pfsense_hostname: str | None = None
    domain: str | None = None
    interfaces: list[InterfaceBody] = Field(default_factory=list)
    mgmt_vlan: MgmtVlanBody = Field(default_factory=MgmtVlanBody)
    dhcp: DhcpBody = Field(default_factory=DhcpBody)
    system_dns: SystemDnsBody = Field(default_factory=SystemDnsBody)
    dns_resolver: DnsResolverBody = Field(default_factory=DnsResolverBody)
    baseline_rules: dict[str, bool] = Field(default_factory=dict)
    central_rule_ids: list[int] = Field(default_factory=list)
    central_alias_ids: list[int] = Field(default_factory=list)


@router.get("/options")
async def provisioning_options(
    _: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await provisioning.get_options(db)


@router.get("/sessions")
async def list_sessions(
    request: Request,
    _: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    runtime = get_runtime(request)
    await provisioning.expire_overdue_sessions(runtime)
    rows = (
        await db.execute(select(ProvisioningSession).order_by(ProvisioningSession.id.desc()).limit(50))
    ).scalars().all()
    return [provisioning.serialize_session(s, runtime) for s in rows]


@router.post("/sessions")
async def create_session(
    payload: SessionCreateBody,
    request: Request,
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    runtime = get_runtime(request)
    data = payload.model_dump()
    if payload.mode == "real":
        if not payload.host or not payload.ssh_password:
            raise HTTPException(status_code=400, detail="Для реального узла укажите SSH-хост и пароль bootstrap-пользователя")
        data["ssh_username"] = payload.ssh_username or "admin"
        if not payload.pfrest_url:
            host = payload.host.strip().rstrip("/")
            data["pfrest_url"] = host if host.startswith(("http://", "https://")) else f"https://{host}"
    try:
        session = await provisioning.create_session(runtime, db, username=current.username, data=data)
    except ValueError as exc:
        raise _http_error(exc)
    except Exception as exc:  # noqa: BLE001
        raise _http_error(exc)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="provisioning.session.create",
        details=f"#{session.id} node={session.node_name} mode={session.mode}",
        ip_address=client_ip(request),
    )
    return provisioning.serialize_session(session, runtime)


@router.get("/sessions/{session_id}")
async def get_session(
    session_id: int,
    request: Request,
    _: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    runtime = get_runtime(request)
    try:
        session = await provisioning.get_session(runtime, db, session_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return provisioning.serialize_session(session, runtime)


@router.post("/sessions/{session_id}/discover")
async def discover_session(
    session_id: int,
    request: Request,
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    runtime = get_runtime(request)
    try:
        session = await provisioning.get_session(runtime, db, session_id)
        session = await provisioning.discover(runtime, db, session)
    except ValueError as exc:
        raise _http_error(exc)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="provisioning.session.discover",
        details=f"#{session.id} node={session.node_name} status={session.status}",
        ip_address=client_ip(request),
    )
    return provisioning.serialize_session(session, runtime)


@router.post("/sessions/{session_id}/execute")
async def execute_session(
    session_id: int,
    payload: ExecuteBody,
    request: Request,
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    runtime = get_runtime(request)
    try:
        session = await provisioning.get_session(runtime, db, session_id)
        session = await provisioning.execute(runtime, db, session, payload.model_dump())
    except ValueError as exc:
        raise _http_error(exc)
    except Exception as exc:  # noqa: BLE001
        raise _http_error(exc)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="provisioning.session.execute",
        details=f"#{session.id} node={session.node_name} status={session.status}",
        ip_address=client_ip(request),
    )
    return provisioning.serialize_session(session, runtime)


@router.post("/sessions/{session_id}/confirm")
async def confirm_session(
    session_id: int,
    request: Request,
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    runtime = get_runtime(request)
    try:
        session = await provisioning.get_session(runtime, db, session_id)
        session = await provisioning.confirm(runtime, db, session)
    except ValueError as exc:
        raise _http_error(exc)
    except Exception as exc:  # noqa: BLE001
        raise _http_error(exc)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="provisioning.session.confirm",
        details=f"#{session.id} node={session.node_name} status={session.status} report={(session.report or {}).get('overall')}",
        ip_address=client_ip(request),
    )
    return provisioning.serialize_session(session, runtime)


@router.post("/sessions/{session_id}/rollback")
async def rollback_session(
    session_id: int,
    request: Request,
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    runtime = get_runtime(request)
    try:
        session = await provisioning.get_session(runtime, db, session_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    if session.status in ("rolled_back", "rollback_failed"):
        return provisioning.serialize_session(session, runtime)
    if not session.rollback_snapshot_enc:
        raise HTTPException(status_code=400, detail="Снимок для отката ещё не создан")
    session = await provisioning.rollback(runtime, db, session, reason="Ручной откат администратором")
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="provisioning.session.rollback",
        details=f"#{session.id} node={session.node_name} status={session.status}",
        ip_address=client_ip(request),
    )
    return provisioning.serialize_session(session, runtime)
