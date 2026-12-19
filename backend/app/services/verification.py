"""Post-installation verification of managed firewall rules and aliases.

Verification is intentionally separate from ``dry_run`` (which predicts what
would happen before a change).  After a change or on a schedule we read the
objects back from the node, compare the normalized fields with what Pfleet
expects, check whether the firewall has pending changes, and record the result.
The stored results power a compact "verification centre" dashboard without
repeated live calls on every page view.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from datetime import timedelta
from typing import Any

from sqlalchemy import case, delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from ..models import (
    CentralAlias,
    CentralRule,
    Node,
    RuleStat,
    VerificationResult,
    VerificationRun,
    utcnow,
)
from ..pfsense import pfsense_client
from ..pfsense.client import URL_ALIAS_TYPES
from . import central
from .alerts import raise_alert, resolve_alert

logger = logging.getLogger("pfleet.verification")

LOCAL_RULE = "local_rule"
LOCAL_ALIAS = "local_alias"
CENTRAL_RULE = "central_rule"
CENTRAL_ALIAS = "central_alias"
LOCAL_TYPES = (LOCAL_RULE, LOCAL_ALIAS)
CENTRAL_TYPES = (CENTRAL_RULE, CENTRAL_ALIAS)
STATUSES = (
    "verified",
    "pending_apply",
    "drifted",
    "missing",
    "still_present",
    "error",
    "stale",
)
PROBLEM_STATUSES = {"drifted", "missing", "still_present", "error"}
DRIFT_STATUSES = ("drifted", "missing", "still_present")


def _spec_hash(spec: Any) -> str:
    return hashlib.sha256(
        json.dumps(spec, sort_keys=True, default=str, ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def _expected_alert_key(node_id: int, object_type: str, object_key: str) -> str:
    return f"policy_verification:{node_id}:{object_type}:{object_key}"


async def _capture(coro: Any) -> tuple[Any, str | None]:
    try:
        return await coro, None
    except Exception as exc:  # noqa: BLE001 - one endpoint must not abort verification
        return None, str(exc)[:1000]


async def _get_or_create_result(
    db: AsyncSession,
    node_id: int,
    object_type: str,
    object_key: str,
    name: str,
) -> VerificationResult:
    result = (
        await db.execute(
            select(VerificationResult).where(
                VerificationResult.node_id == node_id,
                VerificationResult.object_type == object_type,
                VerificationResult.object_key == object_key,
            )
        )
    ).scalars().first()
    if result is None:
        result = VerificationResult(
            node_id=node_id,
            object_type=object_type,
            object_key=object_key,
            name=name,
        )
        db.add(result)
    elif name and result.name != name:
        result.name = name
    return result


async def record_local_rule(
    runtime: Any, db: AsyncSession, node: Node, rule: dict[str, Any]
) -> VerificationResult:
    """Remember the expected state of a local rule just written through Pfleet."""
    rule_id = rule.get("id")
    key = f"rule:{rule_id}"
    name = str(rule.get("descr") or key)
    result = await _get_or_create_result(db, node.id, LOCAL_RULE, key, name)
    result.expected_spec = dict(rule)
    result.expected_hash = _spec_hash(result.expected_spec)
    result.expected_at = utcnow()
    result.status = "stale"
    result.checked_at = None
    result.last_error = None
    result.diff = {}
    await db.commit()
    return result


async def record_local_alias(
    runtime: Any, db: AsyncSession, node: Node, alias: dict[str, Any]
) -> VerificationResult:
    """Remember the expected state of a local alias just written through Pfleet."""
    alias_id = alias.get("id")
    key = f"alias:{alias_id}"
    name = str(alias.get("name") or key)
    result = await _get_or_create_result(db, node.id, LOCAL_ALIAS, key, name)
    result.expected_spec = dict(alias)
    result.expected_hash = _spec_hash(result.expected_spec)
    result.expected_at = utcnow()
    result.status = "stale"
    result.checked_at = None
    result.last_error = None
    result.diff = {}
    await db.commit()
    return result


async def forget_local(
    runtime: Any,
    db: AsyncSession,
    node: Node,
    object_type: str,
    object_key: str,
) -> None:
    await db.execute(
        delete(VerificationResult).where(
            VerificationResult.node_id == node.id,
            VerificationResult.object_type == object_type,
            VerificationResult.object_key == object_key,
        )
    )
    await db.commit()
    await resolve_alert(
        runtime,
        db,
        node=node,
        dedup_key=_expected_alert_key(node.id, object_type, object_key),
    )


async def forget_object(
    runtime: Any,
    db: AsyncSession,
    object_type: str,
    object_key: str,
    nodes: list[Node] | None = None,
) -> None:
    node_ids = [n.id for n in nodes] if nodes is not None else None
    stmt = delete(VerificationResult).where(
        VerificationResult.object_type == object_type,
        VerificationResult.object_key == object_key,
    )
    if node_ids is not None:
        stmt = stmt.where(VerificationResult.node_id.in_(node_ids))
    await db.execute(stmt)
    await db.commit()
    for node in nodes or []:
        await resolve_alert(
            runtime,
            db,
            node=node,
            dedup_key=_expected_alert_key(node.id, object_type, object_key),
        )


async def verify_node(
    runtime: Any,
    db: AsyncSession,
    node: Node,
    *,
    manual: bool = False,
) -> list[VerificationResult]:
    """Read back expected objects from one node and persist verification results."""
    started = time.monotonic()
    now = utcnow()
    expected: list[dict[str, Any]] = []

    rules = (
        await db.execute(
            select(CentralRule)
            .options(selectinload(CentralRule.targets))
            .order_by(CentralRule.id)
        )
    ).scalars().all()
    for rule in rules:
        target = next((t for t in rule.targets if t.node_id == node.id), None)
        if target is None:
            continue
        expected.append(
            {
                "object_type": CENTRAL_RULE,
                "object_key": rule.uid,
                "name": rule.name,
                "spec": central.rule_node_payload(rule, for_create=False),
                "central": rule,
                "expected_at": target.last_synced_at or rule.updated_at or now,
            }
        )
    aliases = (
        await db.execute(
            select(CentralAlias)
            .options(selectinload(CentralAlias.targets))
            .order_by(CentralAlias.id)
        )
    ).scalars().all()
    for alias in aliases:
        target = next((t for t in alias.targets if t.node_id == node.id), None)
        if target is None:
            continue
        expected.append(
            {
                "object_type": CENTRAL_ALIAS,
                "object_key": alias.uid,
                "name": alias.name,
                "spec": central.alias_node_payload(alias),
                "central": alias,
                "expected_at": target.last_synced_at or alias.updated_at or now,
            }
        )
    local_rows = list(
        (
            await db.execute(
                select(VerificationResult).where(
                    VerificationResult.node_id == node.id,
                    VerificationResult.object_type.in_(LOCAL_TYPES),
                )
            )
        ).scalars().all()
    )
    for row in local_rows:
        if row.expected_spec is None:
            continue
        expected.append(
            {
                "object_type": row.object_type,
                "object_key": row.object_key,
                "name": row.name,
                "spec": row.expected_spec,
                "central": None,
                "expected_at": row.expected_at or row.created_at or now,
                "existing": row,
            }
        )

    rules_list: list[dict[str, Any]] | None = None
    aliases_list: list[dict[str, Any]] | None = None
    url_aliases_list: list[dict[str, Any]] | None = None
    apply_info: Any = None
    rules_error = aliases_error = url_error = apply_error = None
    try:
        async with pfsense_client(runtime, node) as client:
            rules_list, rules_error = await _capture(client.get_rules())
            aliases_list, aliases_error = await _capture(client.get_aliases())
            url_aliases_list, url_error = await _capture(client.get_url_aliases())
            apply_info, apply_error = await _capture(client.get_firewall_apply_status())
    except Exception as exc:  # noqa: BLE001 - connection/decrypt errors are verification errors
        err = str(exc)[:1000]
        rules_list = aliases_list = url_aliases_list = None
        rules_error = aliases_error = url_error = apply_error = err

    if not isinstance(rules_list, list):
        rules_list = None
    if not isinstance(aliases_list, list):
        aliases_list = None
    if not isinstance(url_aliases_list, list):
        url_aliases_list = None
    applied_known = isinstance(apply_info, dict) and "applied" in apply_info
    applied = bool(apply_info.get("applied")) if applied_known else None
    applied_error = apply_error or (None if applied_known else "Ответ pfREST не содержит поля applied")

    results: list[VerificationResult] = []
    alert_actions: list[tuple[VerificationResult, str, str | None, dict[str, Any]]] = []
    for item in expected:
        object_type = item["object_type"]
        object_key = item["object_key"]
        name = item["name"]
        spec = item["spec"]
        actual: dict[str, Any] | None = None
        error: str | None = None
        fields: list[str]
        if object_type in (CENTRAL_RULE, LOCAL_RULE):
            fields = central.RULE_COMPARE_FIELDS
            if rules_list is None:
                error = f"Не удалось получить правила узла: {rules_error or 'нет данных'}"
            else:
                if item["central"] is not None:
                    try:
                        actual = central._find_rule(item["central"], rules_list)
                    except central.CentralConflictError as exc:
                        error = str(exc)
                        actual = None
                else:
                    try:
                        wanted_id = int(str(object_key).split(":", 1)[1])
                    except (ValueError, IndexError):
                        wanted_id = None
                    actual = next(
                        (r for r in rules_list if int(r.get("id", -1)) == wanted_id),
                        None,
                    )
        else:
            fields = central.ALIAS_COMPARE_FIELDS
            if item["central"] is not None:
                is_url = item["central"].spec.get("type") in URL_ALIAS_TYPES
            else:
                is_url = str(object_key).startswith("alias:url:")
            items_list = url_aliases_list if is_url else aliases_list
            list_error = url_error if is_url else aliases_error
            if items_list is None:
                error = f"Не удалось получить алиасы узла: {list_error or 'нет данных'}"
            elif item["central"] is not None:
                actual = next(
                    (a for a in items_list if central._alias_match(item["central"], a)),
                    None,
                )
            else:
                alias_part = str(object_key).split(":", 1)[1]
                if is_url:
                    wanted_name = alias_part[4:].lower()
                    actual = next(
                        (
                            a
                            for a in items_list
                            if str(a.get("name") or "").lower() == wanted_name
                        ),
                        None,
                    )
                else:
                    try:
                        wanted_id = int(alias_part)
                    except ValueError:
                        wanted_id = None
                    actual = next(
                        (a for a in items_list if int(a.get("id", -1)) == wanted_id),
                        None,
                    )

        diff: dict[str, Any] = {}
        observed_hash: str | None = None
        if error is None:
            if actual is None:
                status = "missing"
                error = "Объект отсутствует на узле"
            else:
                observed_hash = _spec_hash(actual)
                left, right = central._normalize_for_compare(fields, spec, actual)
                diff = {
                    key: {"expected": left[key], "actual": right[key]}
                    for key in fields
                    if left.get(key) != right.get(key)
                }
                if diff:
                    status = "drifted"
                elif not applied_known:
                    status = "error"
                    error = f"Не удалось определить статус применения: {applied_error}"
                elif not applied:
                    status = "pending_apply"
                else:
                    status = "verified"
        else:
            status = "error"

        existing = item.get("existing")
        result = existing or await _get_or_create_result(
            db, node.id, object_type, object_key, name
        )
        if existing is None or object_type in CENTRAL_TYPES:
            result.expected_spec = spec
            result.expected_hash = _spec_hash(spec)
            result.expected_at = item["expected_at"]
        else:
            # Keep the local expected snapshot; only its metadata may change.
            result.expected_hash = result.expected_hash or _spec_hash(spec)
        result.name = name
        result.observed_hash = observed_hash
        result.status = status
        result.applied = applied
        result.diff = diff
        result.last_error = error
        result.checked_at = now
        result.attempts = int(result.attempts or 0) + 1
        result.duration_ms = int((time.monotonic() - started) * 1000)
        if status == "verified":
            result.last_success_at = now
        latency_ms = None
        if status == "verified" and result.expected_at is not None:
            latency_ms = max(0, int((now - result.expected_at).total_seconds() * 1000))
        db.add(
            VerificationRun(
                node_id=node.id,
                object_type=object_type,
                object_key=object_key,
                name=name,
                status=status,
                applied=applied,
                manual=manual,
                latency_ms=latency_ms,
                duration_ms=result.duration_ms,
                error=error,
            )
        )
        results.append(result)
        alert_actions.append((result, status, error, diff))

    # Remove stale central results for targets that no longer belong to this node.
    expected_central = {
        (item["object_type"], item["object_key"])
        for item in expected
        if item["object_type"] in CENTRAL_TYPES
    }
    stale_rows = list(
        (
            await db.execute(
                select(VerificationResult).where(
                    VerificationResult.node_id == node.id,
                    VerificationResult.object_type.in_(CENTRAL_TYPES),
                )
            )
        ).scalars().all()
    )
    for row in stale_rows:
        if (row.object_type, row.object_key) not in expected_central:
            await db.delete(row)

    await db.commit()

    # Alerts are raised after the result transaction is safely stored.
    for result, status, error, diff in alert_actions:
        dedup = _expected_alert_key(node.id, result.object_type, result.object_key)
        if status in PROBLEM_STATUSES:
            detail = error or (
                "расхождения: "
                + ", ".join(f"{k}: {v['expected']!r} → {v['actual']!r}" for k, v in diff.items())
            )
            await raise_alert(
                runtime,
                db,
                node=node,
                type="policy_verification",
                severity="warning",
                title=f"Проверка политики: {status} — {result.name}",
                message=f"{node.name} / {result.name}: {detail}"[:1000],
                dedup_key=dedup,
            )
        elif status in ("verified", "pending_apply"):
            await resolve_alert(runtime, db, node=node, dedup_key=dedup)
    return results


async def try_verify_node(
    runtime: Any, db: AsyncSession, node: Node, *, manual: bool = False
) -> list[VerificationResult]:
    """Best-effort hook for mutation endpoints: never fail the primary change."""
    try:
        return await verify_node(runtime, db, node, manual=manual)
    except Exception:  # noqa: BLE001
        logger.exception("Verification failed for node %s", getattr(node, "id", node))
        return []


async def verify_all(runtime: Any, *, manual: bool = False) -> dict[str, int]:
    """Periodic verification across enabled nodes with bounded concurrency."""
    async with runtime.session() as db:
        node_ids = list(
            (
                await db.execute(select(Node.id).where(Node.enabled.is_(True)))
            ).scalars().all()
        )
    semaphore = asyncio.Semaphore(5)
    checked = 0
    errors = 0

    async def one(node_id: int) -> None:
        nonlocal checked, errors
        async with semaphore:
            async with runtime.node_lock(node_id):
                async with runtime.session() as db:
                    node = await db.get(Node, node_id)
                    if node is None or not node.enabled:
                        return
                    try:
                        results = await verify_node(runtime, db, node, manual=manual)
                        checked += len(results)
                        errors += sum(1 for item in results if item.status == "error")
                    except Exception:  # noqa: BLE001
                        errors += 1
                        logger.exception("Periodic verification failed for node %s", node_id)
                        await db.rollback()

    await asyncio.gather(*(one(node_id) for node_id in node_ids))
    # Keep history bounded; current results are kept indefinitely until object removal.
    cutoff = utcnow() - timedelta(days=max(1, int(runtime.settings.verification_history_days)))
    async with runtime.session() as db:
        await db.execute(delete(VerificationRun).where(VerificationRun.created_at < cutoff))
        await db.commit()
    return {"checked": checked, "errors": errors}


def _effective_status(result: VerificationResult, now: Any, stale_after: int) -> str:
    if result.checked_at is None:
        return "stale"
    if (now - result.checked_at).total_seconds() > stale_after:
        return "stale"
    return result.status if result.status in STATUSES else "error"


def _percentile(values: list[int], fraction: float) -> int | None:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * fraction))))
    return int(ordered[index])


async def summary(runtime: Any, db: AsyncSession) -> dict[str, Any]:
    """Verification coverage, status distribution and runtime evidence."""
    settings = runtime.settings
    now = utcnow()
    stale_after = int(settings.verification_stale_seconds)
    counts = {status: 0 for status in STATUSES}
    nodes = list(
        (await db.execute(select(Node).order_by(Node.name))).scalars().all()
    )
    per_node: dict[int, dict[str, Any]] = {}
    for node in nodes:
        per_node[node.id] = {
            "node_id": node.id,
            "node_name": node.name,
            "total": 0,
            **{status: 0 for status in STATUSES},
            "last_checked_at": None,
        }
    rows = (
        await db.execute(
            select(VerificationResult, Node.name)
            .join(Node, VerificationResult.node_id == Node.id)
            .order_by(Node.name, VerificationResult.object_type, VerificationResult.name)
        )
    ).all()
    for result, node_name in rows:
        effective = _effective_status(result, now, stale_after)
        counts[effective] = counts.get(effective, 0) + 1
        entry = per_node.setdefault(
            result.node_id,
            {
                "node_id": result.node_id,
                "node_name": node_name,
                "total": 0,
                **{status: 0 for status in STATUSES},
                "last_checked_at": None,
            },
        )
        entry["total"] += 1
        entry[effective] = entry.get(effective, 0) + 1
        if result.checked_at is not None:
            last = entry["last_checked_at"]
            if last is None or result.checked_at > last:
                entry["last_checked_at"] = result.checked_at

    total = len(rows)
    fresh = total - counts["stale"]
    verified = counts["verified"]
    recent_cutoff = now - timedelta(days=7)
    runs = (
        await db.execute(
            select(VerificationRun).where(VerificationRun.created_at >= recent_cutoff)
        )
    ).scalars().all()
    latencies = [
        int(run.latency_ms)
        for run in runs
        if run.status == "verified" and run.latency_ms is not None
    ]
    drift_24h = sum(
        1
        for run in runs
        if run.status in DRIFT_STATUSES and run.created_at >= now - timedelta(hours=24)
    )
    manual_24h = sum(
        1
        for run in runs
        if run.manual and run.created_at >= now - timedelta(hours=24)
    )

    rule_stats = (
        await db.execute(
            select(
                func.count(RuleStat.id),
                func.coalesce(
                    func.sum(case((RuleStat.hits > 0, 1), else_=0)), 0
                ),
                func.coalesce(func.sum(RuleStat.hits), 0),
                func.coalesce(func.sum(RuleStat.bytes_total), 0),
                func.max(RuleStat.last_seen),
            )
        )
    ).one()
    runtime_stats = {
        "logged_trackers": int(rule_stats[0] or 0),
        "with_hits": int(rule_stats[1] or 0),
        "total_hits": int(rule_stats[2] or 0),
        "total_bytes": int(rule_stats[3] or 0),
        "last_seen": rule_stats[4].isoformat() if rule_stats[4] is not None else None,
    }
    node_payload = []
    for entry in sorted(per_node.values(), key=lambda x: x["node_name"].lower()):
        last = entry["last_checked_at"]
        node_payload.append(
            {
                **entry,
                "last_checked_at": last.isoformat() if last is not None else None,
                "verified_percent": (
                    round(100.0 * entry["verified"] / entry["total"], 1)
                    if entry["total"]
                    else 0.0
                ),
            }
        )
    return {
        "generated_at": now.isoformat(),
        "stale_after_seconds": stale_after,
        "total": total,
        "fresh_checked": fresh,
        "statuses": counts,
        "checked_coverage_percent": round(100.0 * fresh / total, 1) if total else 0.0,
        "verified_percent": round(100.0 * verified / total, 1) if total else 0.0,
        "success_rate_percent": round(100.0 * verified / fresh, 1) if fresh else 0.0,
        "drift_events_24h": drift_24h,
        "manual_runs_24h": manual_24h,
        "sync_to_verified_ms": {
            "p50": _percentile(latencies, 0.50),
            "p95": _percentile(latencies, 0.95),
            "samples": len(latencies),
        },
        "runtime": runtime_stats,
        "nodes": node_payload,
    }


async def list_results(
    runtime: Any,
    db: AsyncSession,
    *,
    node_id: int | None = None,
    object_type: str | None = None,
    status: str | None = None,
    limit: int = 500,
) -> list[dict[str, Any]]:
    stmt = (
        select(VerificationResult, Node.name)
        .join(Node, VerificationResult.node_id == Node.id)
        .order_by(Node.name, VerificationResult.object_type, VerificationResult.name)
    )
    if node_id is not None:
        stmt = stmt.where(VerificationResult.node_id == node_id)
    if object_type:
        stmt = stmt.where(VerificationResult.object_type == object_type)
    rows = (await db.execute(stmt)).all()
    now = utcnow()
    stale_after = int(runtime.settings.verification_stale_seconds)
    items: list[dict[str, Any]] = []
    for result, node_name in rows:
        effective = _effective_status(result, now, stale_after)
        if status and effective != status:
            continue
        items.append(
            {
                "id": result.id,
                "node_id": result.node_id,
                "node_name": node_name,
                "object_type": result.object_type,
                "object_key": result.object_key,
                "name": result.name,
                "status": effective,
                "stored_status": result.status,
                "applied": result.applied,
                "diff": result.diff or {},
                "error": result.last_error,
                "expected_hash": result.expected_hash,
                "observed_hash": result.observed_hash,
                "expected_at": result.expected_at.isoformat() if result.expected_at else None,
                "checked_at": result.checked_at.isoformat() if result.checked_at else None,
                "last_success_at": (
                    result.last_success_at.isoformat() if result.last_success_at else None
                ),
                "duration_ms": result.duration_ms,
                "attempts": result.attempts,
            }
        )
        if len(items) >= limit:
            break
    return items


async def list_history(
    db: AsyncSession,
    *,
    node_id: int | None = None,
    object_type: str | None = None,
    object_key: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    stmt = select(VerificationRun).order_by(VerificationRun.id.desc()).limit(limit)
    if node_id is not None:
        stmt = stmt.where(VerificationRun.node_id == node_id)
    if object_type:
        stmt = stmt.where(VerificationRun.object_type == object_type)
    if object_key:
        stmt = stmt.where(VerificationRun.object_key == object_key)
    runs = (await db.execute(stmt)).scalars().all()
    return [
        {
            "id": run.id,
            "node_id": run.node_id,
            "object_type": run.object_type,
            "object_key": run.object_key,
            "name": run.name,
            "status": run.status,
            "applied": run.applied,
            "manual": run.manual,
            "latency_ms": run.latency_ms,
            "duration_ms": run.duration_ms,
            "error": run.error,
            "created_at": run.created_at.isoformat() if run.created_at else None,
        }
        for run in runs
    ]
