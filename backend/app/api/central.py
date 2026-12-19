from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from ..models import (
    CentralAlias,
    CentralAliasTarget,
    CentralRule,
    CentralRuleTarget,
    Node,
    RuleStat,
    User,
)
from ..pfsense import PfSenseError
from ..services import central
from ..services import firewall as fw
from ..services import verification
from ..services.audit import log_audit
from ..services.rule_stats import serialize_rule_stat
from .deps import client_ip, get_current_user, get_db, get_runtime, require_roles

router = APIRouter(prefix="/central", tags=["central"])
stats_router = APIRouter(prefix="/stats", tags=["stats"])


class TargetBody(BaseModel):
    target_node_ids: list[int] | str | None = "all"


class RuleCreateBody(BaseModel):
    name: str | None = None
    spec: dict[str, Any] = Field(default_factory=dict)
    target_node_ids: list[int] | str | None = "all"
    dry_run: bool = False
    apply: bool = False


class RuleUpdateBody(BaseModel):
    name: str | None = None
    spec: dict[str, Any] | None = None
    target_node_ids: list[int] | str | None = None
    dry_run: bool = False
    apply: bool = False


class AliasCreateBody(BaseModel):
    name: str | None = None
    spec: dict[str, Any] = Field(default_factory=dict)
    target_node_ids: list[int] | str | None = "all"
    dry_run: bool = False
    apply: bool = False


class AliasUpdateBody(BaseModel):
    name: str | None = None
    spec: dict[str, Any] | None = None
    target_node_ids: list[int] | str | None = None
    dry_run: bool = False
    apply: bool = False


class SyncBody(BaseModel):
    target_node_ids: list[int] | str | None = None
    dry_run: bool = False
    apply: bool = False


class ApplyBody(BaseModel):
    node_ids: list[int] | str | None = "all"


async def _node_map(db: AsyncSession) -> dict[int, Node]:
    nodes = (await db.execute(select(Node))).scalars().all()
    return {n.id: n for n in nodes}


async def _load_rule(db: AsyncSession, rule_id: int) -> CentralRule:
    rule = (
        await db.execute(
            select(CentralRule)
            .options(selectinload(CentralRule.targets))
            .where(CentralRule.id == rule_id)
        )
    ).scalars().first()
    if rule is None:
        raise HTTPException(status_code=404, detail="Централизованное правило не найдено")
    return rule


async def _load_alias(db: AsyncSession, alias_id: int) -> CentralAlias:
    alias = (
        await db.execute(
            select(CentralAlias)
            .options(selectinload(CentralAlias.targets))
            .where(CentralAlias.id == alias_id)
        )
    ).scalars().first()
    if alias is None:
        raise HTTPException(status_code=404, detail="Централизованный алиас не найден")
    return alias


def _rule_out(rule: CentralRule, nodes: dict[int, Node], stats: dict[str, Any] | None = None) -> dict[str, Any]:
    targets = [(t, nodes[t.node_id]) for t in rule.targets if t.node_id in nodes]
    return central.serialize_rule(rule, targets, stats)


def _alias_out(alias: CentralAlias, nodes: dict[int, Node]) -> dict[str, Any]:
    targets = [(t, nodes[t.node_id]) for t in alias.targets if t.node_id in nodes]
    return central.serialize_alias(alias, targets)


def _results_brief(results: list[dict[str, Any]]) -> str:
    parts: list[str] = []
    for result in results:
        if result.get("ok"):
            action = result.get("action") or ("deleted" if result.get("deleted") else "ok")
            parts.append(f"{result.get('node_name')}: {action}")
        else:
            parts.append(
                f"{result.get('node_name')}: {result.get('action') or 'error'} "
                f"({result.get('error') or 'unknown error'})"
            )
    return "; ".join(parts)


@router.get("/rules")
async def list_rules(
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    rules = (
        await db.execute(
            select(CentralRule)
            .options(selectinload(CentralRule.targets))
            .order_by(CentralRule.id)
        )
    ).scalars().all()
    nodes = await _node_map(db)
    return [_rule_out(r, nodes) for r in rules]


@router.post("/rules")
async def create_rule(
    payload: RuleCreateBody,
    request: Request,
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    try:
        rule, results = await central.create_rule(
            get_runtime(request),
            db,
            name=payload.name or "",
            spec=payload.spec,
            target_node_ids=payload.target_node_ids,
            dry_run=payload.dry_run,
            apply=payload.apply,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if payload.dry_run:
        return {"dry_run": True, "rule": _rule_out(rule, {}), "results": results}
    rule = await _load_rule(db, rule.id)
    nodes = await _node_map(db)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="central.rule.create",
        details=f"{rule.uid} {rule.name}; nodes={[r['node_name'] for r in results]}",
        ip_address=client_ip(request),
    )
    runtime = get_runtime(request)
    for target in rule.targets:
        target_node = await db.get(Node, target.node_id)
        if target_node is not None:
            await verification.try_verify_node(runtime, db, target_node)
    return {"dry_run": False, "rule": _rule_out(rule, nodes), "results": results}


@router.get("/rules/{rule_id}")
async def get_rule(
    rule_id: int,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rule = await _load_rule(db, rule_id)
    nodes = await _node_map(db)
    return _rule_out(rule, nodes)


@router.patch("/rules/{rule_id}")
async def update_rule(
    rule_id: int,
    payload: RuleUpdateBody,
    request: Request,
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rule = await _load_rule(db, rule_id)
    try:
        results = await central.update_rule(
            get_runtime(request),
            db,
            rule,
            name=payload.name,
            spec=payload.spec,
            target_node_ids=payload.target_node_ids,
            dry_run=payload.dry_run,
            apply=payload.apply,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if payload.dry_run:
        nodes = await _node_map(db)
        return {"dry_run": True, "rule": _rule_out(rule, nodes), "results": results}
    await db.rollback()
    rule = await _load_rule(db, rule_id)
    nodes = await _node_map(db)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="central.rule.update",
        details=f"{rule.uid} rev={rule.revision}; nodes={[r['node_name'] for r in results]}",
        ip_address=client_ip(request),
    )
    runtime = get_runtime(request)
    affected_ids = {r["node_id"] for r in results if r.get("node_id") is not None}
    for affected_id in sorted(affected_ids):
        affected_node = await db.get(Node, affected_id)
        if affected_node is not None:
            await verification.try_verify_node(runtime, db, affected_node)
    return {"dry_run": False, "rule": _rule_out(rule, nodes), "results": results}


@router.delete("/rules/{rule_id}")
async def delete_rule(
    rule_id: int,
    request: Request,
    apply: bool = Query(default=False),
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rule = await _load_rule(db, rule_id)
    results = await central.delete_rule_from_targets(
        get_runtime(request), db, rule, apply=apply
    )
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="central.rule.delete",
        details=f"{rule.uid}; {_results_brief(results)}",
        ip_address=client_ip(request),
    )
    if not all(r.get("ok") for r in results):
        # Keep the central record when at least one node could not be cleaned up
        # so the operator can retry instead of losing track of an orphaned rule.
        return {"ok": False, "results": results}
    uid = rule.uid
    runtime = get_runtime(request)
    target_nodes = [
        target_node
        for target in rule.targets
        if (target_node := await db.get(Node, target.node_id)) is not None
    ]
    await db.delete(rule)
    await db.commit()
    await verification.forget_object(
        runtime, db, verification.CENTRAL_RULE, uid, target_nodes
    )
    return {"ok": True, "results": results}


@router.post("/rules/{rule_id}/sync")
async def sync_rule(
    rule_id: int,
    request: Request,
    payload: SyncBody | None = None,
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rule = await _load_rule(db, rule_id)
    body = payload or SyncBody()
    if body.target_node_ids is not None:
        try:
            nodes = await central._select_nodes(db, body.target_node_ids)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    else:
        nodes = [n for n in [await db.get(Node, t.node_id) for t in rule.targets] if n is not None]
    results = await central.sync_rule(
        get_runtime(request), db, rule, nodes, dry_run=body.dry_run, apply=body.apply
    )
    if not body.dry_run:
        await log_audit(
            db,
            username=current.username,
            user_id=current.id,
            action="central.rule.sync",
            details=f"{rule.uid}; nodes={[r['node_name'] for r in results]}",
            ip_address=client_ip(request),
        )
        runtime = get_runtime(request)
        for node_id in sorted({r["node_id"] for r in results if r.get("node_id") is not None}):
            result_node = await db.get(Node, node_id)
            if result_node is not None:
                await verification.try_verify_node(runtime, db, result_node)
    return {"dry_run": body.dry_run, "rule": _rule_out(rule, await _node_map(db)), "results": results}


@router.get("/rules/{rule_id}/drift")
async def rule_drift(
    rule_id: int,
    request: Request,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rule = await _load_rule(db, rule_id)
    drift = await central.check_rule_drift(get_runtime(request), db, rule)
    return {"rule": _rule_out(rule, await _node_map(db)), "drift": drift}


@router.get("/rules/{rule_id}/stats")
async def rule_stats(
    rule_id: int,
    request: Request,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rule = await _load_rule(db, rule_id)
    stats = await central.rule_stats_for(get_runtime(request), db, rule)
    return {"rule": _rule_out(rule, await _node_map(db)), "stats": stats}


# ------------------------------------------------------------------ aliases


@router.get("/aliases")
async def list_aliases(
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    aliases = (
        await db.execute(
            select(CentralAlias)
            .options(selectinload(CentralAlias.targets))
            .order_by(CentralAlias.id)
        )
    ).scalars().all()
    nodes = await _node_map(db)
    return [_alias_out(a, nodes) for a in aliases]


@router.post("/aliases")
async def create_alias(
    payload: AliasCreateBody,
    request: Request,
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    try:
        alias, results = await central.create_alias(
            get_runtime(request),
            db,
            name=payload.name or "",
            spec=payload.spec,
            target_node_ids=payload.target_node_ids,
            dry_run=payload.dry_run,
            apply=payload.apply,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if payload.dry_run:
        return {"dry_run": True, "alias": _alias_out(alias, {}), "results": results}
    alias = await _load_alias(db, alias.id)
    nodes = await _node_map(db)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="central.alias.create",
        details=f"{alias.uid} {alias.name}; nodes={[r['node_name'] for r in results]}",
        ip_address=client_ip(request),
    )
    runtime = get_runtime(request)
    for target in alias.targets:
        target_node = await db.get(Node, target.node_id)
        if target_node is not None:
            await verification.try_verify_node(runtime, db, target_node)
    return {"dry_run": False, "alias": _alias_out(alias, nodes), "results": results}


@router.patch("/aliases/{alias_id}")
async def update_alias(
    alias_id: int,
    payload: AliasUpdateBody,
    request: Request,
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    alias = await _load_alias(db, alias_id)
    try:
        results = await central.update_alias(
            get_runtime(request),
            db,
            alias,
            name=payload.name,
            spec=payload.spec,
            target_node_ids=payload.target_node_ids,
            dry_run=payload.dry_run,
            apply=payload.apply,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if payload.dry_run:
        return {"dry_run": True, "alias": _alias_out(alias, await _node_map(db)), "results": results}
    await db.rollback()
    alias = await _load_alias(db, alias_id)
    nodes = await _node_map(db)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="central.alias.update",
        details=f"{alias.uid} {alias.name} rev={alias.revision}; nodes={[r['node_name'] for r in results]}",
        ip_address=client_ip(request),
    )
    runtime = get_runtime(request)
    affected_ids = {r["node_id"] for r in results if r.get("node_id") is not None}
    for affected_id in sorted(affected_ids):
        affected_node = await db.get(Node, affected_id)
        if affected_node is not None:
            await verification.try_verify_node(runtime, db, affected_node)
    return {"dry_run": False, "alias": _alias_out(alias, nodes), "results": results}


@router.delete("/aliases/{alias_id}")
async def delete_alias(
    alias_id: int,
    request: Request,
    apply: bool = Query(default=False),
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    alias = await _load_alias(db, alias_id)
    results = await central.delete_alias_from_targets(
        get_runtime(request), db, alias, apply=apply
    )
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="central.alias.delete",
        details=f"{alias.uid} {alias.name}; {_results_brief(results)}",
        ip_address=client_ip(request),
    )
    if not all(r.get("ok") for r in results):
        return {"ok": False, "results": results}
    uid = alias.uid
    runtime = get_runtime(request)
    target_nodes = [
        target_node
        for target in alias.targets
        if (target_node := await db.get(Node, target.node_id)) is not None
    ]
    await db.delete(alias)
    await db.commit()
    await verification.forget_object(
        runtime, db, verification.CENTRAL_ALIAS, uid, target_nodes
    )
    return {"ok": True, "results": results}


@router.post("/aliases/{alias_id}/sync")
async def sync_alias(
    alias_id: int,
    request: Request,
    payload: SyncBody | None = None,
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    alias = await _load_alias(db, alias_id)
    body = payload or SyncBody()
    if body.target_node_ids is not None:
        try:
            nodes = await central._select_nodes(db, body.target_node_ids)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    else:
        nodes = [n for n in [await db.get(Node, t.node_id) for t in alias.targets] if n is not None]
    prior_node_ids = {t.node_id for t in alias.targets}
    results = await central.sync_alias(
        get_runtime(request),
        db,
        alias,
        nodes,
        dry_run=body.dry_run,
        apply=body.apply,
        prior_node_ids=prior_node_ids,
    )
    if not body.dry_run:
        await log_audit(
            db,
            username=current.username,
            user_id=current.id,
            action="central.alias.sync",
            details=f"{alias.uid} {alias.name}; nodes={[r['node_name'] for r in results]}",
            ip_address=client_ip(request),
        )
        runtime = get_runtime(request)
        for node_id in sorted({r["node_id"] for r in results if r.get("node_id") is not None}):
            result_node = await db.get(Node, node_id)
            if result_node is not None:
                await verification.try_verify_node(runtime, db, result_node)
    return {"dry_run": body.dry_run, "alias": _alias_out(alias, await _node_map(db)), "results": results}


@router.get("/aliases/{alias_id}/drift")
async def alias_drift(
    alias_id: int,
    request: Request,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    alias = await _load_alias(db, alias_id)
    drift = await central.check_alias_drift(get_runtime(request), db, alias)
    return {"alias": _alias_out(alias, await _node_map(db)), "drift": drift}


# ------------------------------------------------------------------ central apply


@router.post("/firewall/apply")
async def apply_all(
    request: Request,
    payload: ApplyBody | None = None,
    current: User = Depends(require_roles("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    body = payload or ApplyBody()
    try:
        nodes = await central._select_nodes(db, body.node_ids)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    runtime = get_runtime(request)
    semaphore = asyncio.Semaphore(5)

    async def one(node: Node) -> dict[str, Any]:
        async with semaphore:
            try:
                async with runtime.session() as session:
                    local_node = await session.get(Node, node.id)
                    if local_node is None:
                        raise ValueError("Узел удалён")
                    result = await fw.apply_with_backup(runtime, session, local_node)
                return {
                    "node_id": node.id,
                    "node_name": node.name,
                    "ok": True,
                    "error": None,
                    **result,
                }
            except Exception as exc:  # noqa: BLE001 - one node must not fail the batch
                return {
                    "node_id": node.id,
                    "node_name": node.name,
                    "ok": False,
                    "error": str(exc),
                }

    results = list(await asyncio.gather(*(one(n) for n in nodes)))
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="central.firewall.apply",
        details=", ".join(
            f"{r['node_name']}:{'ok' if r['ok'] else 'error'}" for r in results
        ),
        ip_address=client_ip(request),
    )
    for item in results:
        if item.get("ok"):
            result_node = await db.get(Node, item["node_id"])
            if result_node is not None:
                await verification.try_verify_node(runtime, db, result_node)
    return {"results": results}


# ------------------------------------------------------------------ statistics


@stats_router.get("/rules")
async def all_rule_stats(
    request: Request,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rules = (
        await db.execute(
            select(CentralRule)
            .options(selectinload(CentralRule.targets))
            .order_by(CentralRule.id)
        )
    ).scalars().all()
    nodes_map = await _node_map(db)
    central_items: list[dict[str, Any]] = []
    for rule in rules:
        stats = await central.rule_stats_for(get_runtime(request), db, rule)
        central_items.append(_rule_out(rule, nodes_map, stats))
    stat_rows = (
        await db.execute(
            select(RuleStat, Node.name)
            .join(Node, Node.id == RuleStat.node_id)
            .order_by(RuleStat.node_id, RuleStat.hits.desc())
        )
    ).all()
    nodes_payload: dict[int, dict[str, Any]] = {}
    for stat, node_name in stat_rows:
        entry = nodes_payload.setdefault(
            stat.node_id,
            {"node_id": stat.node_id, "node_name": node_name, "rules": []},
        )
        entry["rules"].append(serialize_rule_stat(stat))
    return {
        "central_rules": central_items,
        "nodes": sorted(nodes_payload.values(), key=lambda x: x["node_name"].lower()),
    }
