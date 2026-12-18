from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Node, User
from ..pfsense import PfSenseError
from ..services import firewall as fw
from ..services import verification
from ..services.audit import log_audit
from .deps import client_ip, get_current_user, get_db, get_runtime, require_roles

router = APIRouter(prefix="/nodes/{node_id}/firewall", tags=["firewall"])


async def _get_node(db: AsyncSession, node_id: int) -> Node:
    node = await db.get(Node, node_id)
    if node is None:
        raise HTTPException(status_code=404, detail="Узел не найден")
    return node


def _bad_gateway(exc: PfSenseError) -> HTTPException:
    return HTTPException(status_code=502, detail=str(exc))


@router.get("/rules")
async def list_rules(
    node_id: int,
    request: Request,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    try:
        rules = await fw.list_rules(get_runtime(request), node)
    except PfSenseError as exc:
        raise _bad_gateway(exc)
    return {"rules": rules}


@router.post("/rules")
async def create_rule(
    node_id: int,
    request: Request,
    apply: bool = Query(default=False),
    payload: dict[str, Any] = Body(...),
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    runtime = get_runtime(request)
    try:
        rule = await fw.create_rule(runtime, node, payload, apply=apply)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except PfSenseError as exc:
        raise _bad_gateway(exc)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="firewall.rule.create",
        node_id=node.id,
        details=f"id={rule.get('id')} descr={rule.get('descr')}",
        ip_address=client_ip(request),
    )
    await verification.record_local_rule(runtime, db, node, rule)
    await verification.try_verify_node(runtime, db, node)
    return {"rule": rule}


@router.patch("/rules/{rule_id}")
async def update_rule(
    node_id: int,
    rule_id: int,
    request: Request,
    apply: bool = Query(default=False),
    payload: dict[str, Any] = Body(...),
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    runtime = get_runtime(request)
    try:
        rule = await fw.update_rule(
            runtime, node, rule_id, payload, apply=apply
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except PfSenseError as exc:
        raise _bad_gateway(exc)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="firewall.rule.update",
        node_id=node.id,
        details=f"id={rule_id} fields={','.join(payload.keys())}",
        ip_address=client_ip(request),
    )
    await verification.record_local_rule(runtime, db, node, rule)
    await verification.try_verify_node(runtime, db, node)
    return {"rule": rule}


@router.delete("/rules/{rule_id}")
async def delete_rule(
    node_id: int,
    rule_id: int,
    request: Request,
    apply: bool = Query(default=False),
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    runtime = get_runtime(request)
    try:
        await fw.delete_rule(runtime, node, rule_id, apply=apply)
    except PfSenseError as exc:
        raise _bad_gateway(exc)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="firewall.rule.delete",
        node_id=node.id,
        details=f"id={rule_id}",
        ip_address=client_ip(request),
    )
    await verification.forget_local(
        runtime, db, node, verification.LOCAL_RULE, f"rule:{rule_id}"
    )
    return {"ok": True}


@router.get("/apply")
async def apply_status(
    node_id: int,
    request: Request,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    try:
        return await fw.get_apply_status(get_runtime(request), node)
    except PfSenseError as exc:
        raise _bad_gateway(exc)


@router.post("/apply")
async def apply_changes(
    node_id: int,
    request: Request,
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    runtime = get_runtime(request)
    try:
        result = await fw.apply_with_backup(runtime, db, node)
    except PfSenseError as exc:
        raise _bad_gateway(exc)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="firewall.apply",
        node_id=node.id,
        details=f"backup_id={result.get('backup_id')} backup_error={result.get('backup_error')}",
        ip_address=client_ip(request),
    )
    await verification.try_verify_node(runtime, db, node)
    return result


@router.get("/aliases")
async def list_aliases(
    node_id: int,
    request: Request,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    try:
        aliases = await fw.list_aliases(get_runtime(request), node)
    except PfSenseError as exc:
        raise _bad_gateway(exc)
    return {"aliases": aliases}


@router.post("/aliases")
async def create_alias(
    node_id: int,
    request: Request,
    apply: bool = Query(default=False),
    payload: dict[str, Any] = Body(...),
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    runtime = get_runtime(request)
    try:
        alias = await fw.create_alias(runtime, node, payload, apply=apply)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except PfSenseError as exc:
        raise _bad_gateway(exc)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="firewall.alias.create",
        node_id=node.id,
        details=f"id={alias.get('id')} name={alias.get('name')}",
        ip_address=client_ip(request),
    )
    await verification.record_local_alias(runtime, db, node, alias)
    await verification.try_verify_node(runtime, db, node)
    return {"alias": alias}


@router.patch("/aliases/{alias_id}")
async def update_alias(
    node_id: int,
    alias_id: str,
    request: Request,
    apply: bool = Query(default=False),
    payload: dict[str, Any] = Body(...),
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    runtime = get_runtime(request)
    try:
        alias = await fw.update_alias(
            runtime, node, alias_id, payload, apply=apply
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except PfSenseError as exc:
        raise _bad_gateway(exc)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="firewall.alias.update",
        node_id=node.id,
        details=f"id={alias_id}",
        ip_address=client_ip(request),
    )
    await verification.record_local_alias(runtime, db, node, alias)
    await verification.try_verify_node(runtime, db, node)
    return {"alias": alias}


@router.delete("/aliases/{alias_id}")
async def delete_alias(
    node_id: int,
    alias_id: str,
    request: Request,
    apply: bool = Query(default=False),
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    runtime = get_runtime(request)
    try:
        await fw.delete_alias(runtime, node, alias_id, apply=apply)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except PfSenseError as exc:
        raise _bad_gateway(exc)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="firewall.alias.delete",
        node_id=node.id,
        details=f"id={alias_id}",
        ip_address=client_ip(request),
    )
    await verification.forget_local(
        runtime, db, node, verification.LOCAL_ALIAS, f"alias:{alias_id}"
    )
    return {"ok": True}


# ------------------------------------------------------------------ NAT port forwarding


@router.get("/nat/port_forwards")
async def list_port_forwards(
    node_id: int,
    request: Request,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    try:
        items = await fw.list_port_forwards(get_runtime(request), node)
    except PfSenseError as exc:
        raise _bad_gateway(exc)
    return {"port_forwards": items}


@router.post("/nat/port_forwards")
async def create_port_forward(
    node_id: int,
    request: Request,
    apply: bool = Query(default=False),
    payload: dict[str, Any] = Body(...),
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    try:
        item = await fw.create_port_forward(
            get_runtime(request), node, payload, apply=apply
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except PfSenseError as exc:
        raise _bad_gateway(exc)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="firewall.nat.create",
        node_id=node.id,
        details=f"id={item.get('id')} descr={item.get('descr')}",
        ip_address=client_ip(request),
    )
    return {"port_forward": item}


@router.patch("/nat/port_forwards/{pf_id}")
async def update_port_forward(
    node_id: int,
    pf_id: int,
    request: Request,
    apply: bool = Query(default=False),
    payload: dict[str, Any] = Body(...),
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    try:
        item = await fw.update_port_forward(
            get_runtime(request), node, pf_id, payload, apply=apply
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except PfSenseError as exc:
        raise _bad_gateway(exc)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="firewall.nat.update",
        node_id=node.id,
        details=f"id={pf_id}",
        ip_address=client_ip(request),
    )
    return {"port_forward": item}


@router.delete("/nat/port_forwards/{pf_id}")
async def delete_port_forward(
    node_id: int,
    pf_id: int,
    request: Request,
    apply: bool = Query(default=False),
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await _get_node(db, node_id)
    try:
        await fw.delete_port_forward(get_runtime(request), node, pf_id, apply=apply)
    except PfSenseError as exc:
        raise _bad_gateway(exc)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="firewall.nat.delete",
        node_id=node.id,
        details=f"id={pf_id}",
        ip_address=client_ip(request),
    )
    return {"ok": True}
