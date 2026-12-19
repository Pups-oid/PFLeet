"""Centralized rules and aliases distributed to multiple pfSense nodes.

Each central rule gets a human-readable UID (``CR-000001``), a numeric tracker
that is reused on every node (so logs/statistics can be correlated across the
fleet) and a description prefixed with ``[CR-000001]``.  Aliases are matched by
their (per-node unique) name.  All operations are previewable via ``dry_run``
and never apply firewall changes unless explicitly requested.
"""

from __future__ import annotations

import hashlib
import json
import logging
import secrets
import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import (
    CentralAlias,
    CentralAliasTarget,
    CentralRule,
    CentralRuleTarget,
    Node,
    RuleStat,
    utcnow,
)
from ..pfsense import PfSenseError, pfsense_client
from ..pfsense.client import URL_ALIAS_TYPES
from . import firewall as fw

logger = logging.getLogger("pfleet.central")


class CentralConflictError(ValueError):
    """Ambiguous or foreign object on a node; the operation must not proceed there."""

RULE_COMPARE_FIELDS = [
    "type", "interface", "ipprotocol", "protocol", "source", "source_port",
    "destination", "destination_port", "descr", "disabled", "log", "floating",
]
ALIAS_COMPARE_FIELDS = [
    "name", "type", "descr", "address", "detail", "url", "updatefreq",
]


def _hash(data: Any) -> str:
    return hashlib.sha256(
        json.dumps(data, sort_keys=True, default=str, ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def _new_tracker(existing: set[int]) -> int:
    for _ in range(100):
        tracker = secrets.randbelow(900_000_000) + 100_000_000
        if tracker not in existing:
            return tracker
    raise RuntimeError("Не удалось сгенерировать уникальный tracker")


async def _select_nodes(db: AsyncSession, target_node_ids: list[int] | str | None) -> list[Node]:
    if target_node_ids in (None, "", "all"):
        nodes = (
            await db.execute(select(Node).where(Node.enabled.is_(True)).order_by(Node.id))
        ).scalars().all()
        if not nodes:
            raise ValueError("Нет включённых узлов для применения политики")
        return list(nodes)
    if isinstance(target_node_ids, list):
        ids = sorted({int(i) for i in target_node_ids})
        if not ids:
            raise ValueError("Не выбрано ни одного узла")
        nodes = (await db.execute(select(Node).where(Node.id.in_(ids)))).scalars().all()
        found = {n.id for n in nodes}
        missing = [i for i in ids if i not in found]
        if missing:
            raise ValueError(f"Узлы не найдены: {missing}")
        by_id = {n.id: n for n in nodes}
        return [by_id[i] for i in ids]
    raise ValueError("target_node_ids должен быть списком ID или 'all'")


def rule_descr(rule: CentralRule) -> str:
    base = str(rule.spec.get("descr") or rule.name or "").strip()
    prefix = f"[{rule.uid}]"
    if not base.startswith(prefix):
        base = f"{prefix} {base}".strip()
    return base[:1000]


def rule_node_payload(rule: CentralRule, *, for_create: bool) -> dict[str, Any]:
    spec = dict(rule.spec or {})
    spec["descr"] = rule_descr(rule)
    payload = fw.sanitize_rule_payload(spec, for_create=True)
    payload.pop("tracker", None)
    if for_create:
        payload["tracker"] = rule.tracker
    return payload


def alias_node_payload(alias: CentralAlias) -> dict[str, Any]:
    spec = dict(alias.spec or {})
    spec["name"] = alias.name
    return fw.sanitize_alias_payload(spec, for_create=True)


async def next_uid(db: AsyncSession, model: Any, prefix: str) -> str:
    # Random, globally unique identifier; never reused after deletion and safe
    # under concurrent creation (unlike MAX(id)+1).
    return f"{prefix}-{uuid.uuid4().hex[:12].upper()}"


def _rule_match(rule: CentralRule, node_rule: dict[str, Any]) -> bool:
    try:
        if int(node_rule.get("tracker") or 0) == rule.tracker:
            return True
    except (TypeError, ValueError):
        pass
    return str(node_rule.get("descr") or "").startswith(f"[{rule.uid}]")


def _find_rule(rule: CentralRule, rules: list[dict[str, Any]]) -> dict[str, Any] | None:
    matched = [r for r in rules if _rule_match(rule, r)]
    if len(matched) > 1:
        details = ", ".join(
            f"id={r.get('id')} tracker={r.get('tracker')} descr={r.get('descr')!r}"
            for r in matched
        )
        raise CentralConflictError(
            f"Конфликт правила [{rule.uid}]: на узле несколько правил соответствуют "
            f"политике (tracker={rule.tracker} или префикс описания): {details}. "
            "Устраните неоднозначность вручную."
        )
    return matched[0] if matched else None


def _alias_match(alias: CentralAlias, node_alias: dict[str, Any]) -> bool:
    return str(node_alias.get("name") or "").lower() == alias.name.lower()


def _normalize_for_compare(fields: list[str], spec: dict[str, Any], actual: dict[str, Any]) -> tuple[dict, dict]:
    def norm(field: str, value: Any) -> Any:
        if field == "protocol":
            text = "" if value is None else str(value).strip().lower()
            return "any" if text in ("", "any") else text
        if field in ("descr", "name", "source", "destination", "source_port", "destination_port", "ipprotocol", "type", "url", "updatefreq"):
            return "" if value is None else str(value)
        if field == "interface":
            if isinstance(value, list):
                return sorted(str(x).lower() for x in value)
            return sorted(x.strip().lower() for x in str(value or "").split(",") if x.strip())
        if field in ("address", "detail"):
            return [str(x) for x in (value or []) if str(x).strip()]
        if field == "disabled":
            return bool(value)
        if field == "log":
            return bool(value)
        if field == "floating":
            return bool(value)
        return value

    left = {field: norm(field, spec.get(field)) for field in fields}
    right = {field: norm(field, actual.get(field)) for field in fields}
    return left, right


def _target_dict(target: CentralRuleTarget | CentralAliasTarget, node: Node, actual_rule_id: int | None = None, actual_tracker: int | None = None) -> dict[str, Any]:
    return {
        "node_id": node.id,
        "node_name": node.name,
        "node_ref_id": actual_rule_id if actual_rule_id is not None else getattr(target, "node_rule_id", None),
        "node_alias_id": getattr(target, "node_alias_id", None),
        "tracker": actual_tracker if actual_tracker is not None else getattr(target, "tracker", None),
        "sync_status": target.sync_status,
        "last_action": target.last_action,
        "last_error": target.last_error,
        "last_synced_at": target.last_synced_at.isoformat() if target.last_synced_at else None,
    }


async def _rule_nodes(db: AsyncSession, rule: CentralRule) -> list[Node]:
    node_ids = [t.node_id for t in rule.targets]
    if not node_ids:
        return []
    nodes = (await db.execute(select(Node).where(Node.id.in_(node_ids)))).scalars().all()
    by_id = {n.id: n for n in nodes}
    return [by_id[i] for i in node_ids if i in by_id]


async def sync_rule(
    runtime: Any,
    db: AsyncSession,
    rule: CentralRule,
    nodes: list[Node],
    *,
    dry_run: bool = False,
    apply: bool = False,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    create_payload = rule_node_payload(rule, for_create=True)
    update_payload = rule_node_payload(rule, for_create=False)
    for node in nodes:
        created_target = False
        target = (
            await db.execute(
                select(CentralRuleTarget).where(
                    CentralRuleTarget.rule_id == rule.id,
                    CentralRuleTarget.node_id == node.id,
                )
            )
        ).scalars().first()
        if target is None:
            if not dry_run:
                target = CentralRuleTarget(rule_id=rule.id, node_id=node.id, sync_status="pending")
                db.add(target)
                created_target = True
        try:
            async with pfsense_client(runtime, node) as client:
                rules = await client.get_rules()
                existing = _find_rule(rule, rules)
                if dry_run:
                    action = "would_update" if existing else "would_create"
                    if existing:
                        left, right = _normalize_for_compare(
                            RULE_COMPARE_FIELDS, create_payload, existing
                        )
                        if left == right:
                            action = "unchanged"
                    results.append(
                        {
                            "node_id": node.id,
                            "node_name": node.name,
                            "ok": True,
                            "action": action,
                            "node_rule_id": existing.get("id") if existing else None,
                            "error": None,
                        }
                    )
                    continue
                if existing is not None:
                    node_rule_id = int(existing.get("id"))
                    await client.update_rule(node_rule_id, update_payload)
                    actual_tracker = int(existing.get("tracker") or rule.tracker)
                    action = "updated"
                else:
                    new_rule = await client.create_rule(create_payload)
                    node_rule_id = int(new_rule.get("id"))
                    actual_tracker = int(new_rule.get("tracker") or rule.tracker)
                    action = "created"
                apply_info = None
                if apply:
                    apply_info = await fw.apply_client_with_backup(runtime, db, node, client)
            target.node_rule_id = node_rule_id
            target.tracker = actual_tracker
            target.sync_status = "synced"
            target.last_action = action
            target.last_error = None
            target.spec_hash = _hash({"spec": rule.spec, "tracker": rule.tracker, "uid": rule.uid})
            target.last_synced_at = utcnow()
            await db.commit()
            results.append(
                {
                    "node_id": node.id,
                    "node_name": node.name,
                    "ok": True,
                    "action": action,
                    "node_rule_id": node_rule_id,
                    "tracker": actual_tracker,
                    "apply": apply_info,
                    "error": None,
                }
            )
        except (PfSenseError, ValueError) as exc:
            if not dry_run:
                target.sync_status = "error"
                target.last_error = str(exc)[:1000]
                await db.commit()
            results.append(
                {
                    "node_id": node.id,
                    "node_name": node.name,
                    "ok": False,
                    "action": "conflict" if isinstance(exc, CentralConflictError) else "error",
                    "node_rule_id": None,
                    "error": str(exc),
                }
            )
    return results


async def sync_alias(
    runtime: Any,
    db: AsyncSession,
    alias: CentralAlias,
    nodes: list[Node],
    *,
    dry_run: bool = False,
    apply: bool = False,
    old_name: str | None = None,
    old_is_url: bool | None = None,
    prior_node_ids: set[int] | None = None,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    payload = alias_node_payload(alias)
    is_url = alias.spec.get("type") in URL_ALIAS_TYPES
    renaming = bool(old_name and old_name.lower() != str(payload["name"]).lower())
    deleting_url = is_url if old_is_url is None else old_is_url
    for node in nodes:
        created_target = False
        target = (
            await db.execute(
                select(CentralAliasTarget).where(
                    CentralAliasTarget.alias_id == alias.id,
                    CentralAliasTarget.node_id == node.id,
                )
            )
        ).scalars().first()
        existing_target = target is not None
        was_managed = (
            node.id in prior_node_ids if prior_node_ids is not None else existing_target
        )
        if target is None:
            if not dry_run:
                target = CentralAliasTarget(alias_id=alias.id, node_id=node.id, sync_status="pending")
                db.add(target)
                created_target = True
        try:
            async with pfsense_client(runtime, node) as client:
                aliases = await (
                    client.get_url_aliases() if is_url else client.get_aliases()
                )
                existing = next((a for a in aliases if _alias_match(alias, a)), None)

                # The previous name is removed only on nodes where this central
                # alias was already managed, and only after verifying ownership
                # of the local object (never on a newly added node).
                previous = None
                if renaming and was_managed:
                    if deleting_url == is_url:
                        old_items = aliases
                    else:
                        old_items = await (
                            client.get_url_aliases() if deleting_url else client.get_aliases()
                        )
                    previous = next(
                        (
                            a
                            for a in old_items
                            if str(a.get("name") or "").lower() == old_name.lower()
                        ),
                        None,
                    )
                    if (
                        previous is not None
                        and not deleting_url
                        and target is not None
                        and target.node_alias_id is not None
                    ):
                        try:
                            owned = int(previous.get("id")) == int(target.node_alias_id)
                        except (TypeError, ValueError):
                            owned = False
                        if not owned:
                            raise CentralConflictError(
                                f"Конфликт: локальный алиас '{old_name}' на узле {node.name} "
                                f"не совпадает с привязанным к Pfleet объектом "
                                f"(id {previous.get('id')} != {target.node_alias_id}); "
                                "удаление старого имени отменено."
                            )

                # Do not silently take over an alias that already exists on a node
                # where this central alias was not managed before.
                if existing is not None:
                    if not was_managed and not existing_target:
                        raise CentralConflictError(
                            f"Конфликт: алиас '{alias.name}' уже существует на узле "
                            f"{node.name} и не управляется Pfleet; переименуйте локальный "
                            "алиас или выберите другое имя."
                        )
                    if renaming:
                        owned_retry = False
                        if not is_url and target is not None and target.node_alias_id is not None:
                            try:
                                owned_retry = int(existing.get("id")) == int(target.node_alias_id)
                            except (TypeError, ValueError):
                                owned_retry = False
                        if previous is not None:
                            raise CentralConflictError(
                                f"Конфликт переименования алиаса на узле {node.name}: "
                                f"одновременно существуют '{old_name}' и '{alias.name}'. "
                                "Устраните конфликт вручную."
                            )
                        if not is_url and not owned_retry:
                            raise CentralConflictError(
                                f"Конфликт: алиас '{alias.name}' уже существует на узле "
                                f"{node.name} и не принадлежит Pfleet."
                            )

                if dry_run:
                    if renaming and previous is not None:
                        action = "would_rename"
                    else:
                        action = "would_update" if existing else "would_create"
                    if existing and not renaming:
                        left, right = _normalize_for_compare(
                            ALIAS_COMPARE_FIELDS, payload, existing
                        )
                        if left == right:
                            action = "unchanged"
                    item = {
                        "node_id": node.id,
                        "node_name": node.name,
                        "ok": True,
                        "action": action,
                        "node_alias_id": existing.get("id") if existing else None,
                        "error": None,
                    }
                    if action == "would_rename":
                        item["renamed_from"] = old_name
                        item["would_delete"] = old_name
                    results.append(item)
                    continue
                if existing is not None:
                    if is_url:
                        node_alias_id = None
                        await client.apply_url_alias(payload, old_name=str(existing.get("name")))
                    else:
                        node_alias_id = int(existing.get("id"))
                        await client.update_alias(node_alias_id, payload)
                    action = "updated"
                else:
                    if is_url:
                        node_alias_id = None
                        await client.apply_url_alias(payload)
                    else:
                        created = await client.create_alias(payload)
                        node_alias_id = int(created.get("id"))
                    action = "created"
                # Rename: remove the old alias only after the new name has been
                # written, only on a previously managed node and only if the old
                # object was verified as owned by this central alias.
                if renaming and was_managed and previous is not None:
                    if deleting_url:
                        await client.delete_url_alias(str(previous.get("name")))
                    else:
                        await client.delete_alias(int(previous.get("id")))
                    action = "renamed"
                apply_info = None
                if apply:
                    apply_info = await fw.apply_client_with_backup(runtime, db, node, client)
            target.node_alias_id = node_alias_id
            target.sync_status = "synced"
            target.last_action = action
            target.last_error = None
            target.spec_hash = _hash({"spec": alias.spec, "name": alias.name, "uid": alias.uid})
            target.last_synced_at = utcnow()
            await db.commit()
            results.append(
                {
                    "node_id": node.id,
                    "node_name": node.name,
                    "ok": True,
                    "action": action,
                    "node_alias_id": node_alias_id,
                    "renamed_from": old_name if action == "renamed" else None,
                    "apply": apply_info,
                    "error": None,
                }
            )
        except (PfSenseError, ValueError) as exc:
            if not dry_run:
                target.sync_status = "error"
                target.last_error = str(exc)[:1000]
                await db.commit()
            results.append(
                {
                    "node_id": node.id,
                    "node_name": node.name,
                    "ok": False,
                    "action": "conflict" if isinstance(exc, CentralConflictError) else "error",
                    "node_alias_id": None,
                    "error": str(exc),
                }
            )
    return results


async def check_rule_drift(
    runtime: Any, db: AsyncSession, rule: CentralRule
) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    payload = rule_node_payload(rule, for_create=False)
    for target in rule.targets:
        node = await db.get(Node, target.node_id)
        if node is None:
            continue
        item: dict[str, Any] = {
            "node_id": node.id,
            "node_name": node.name,
            "state": "error",
            "error": None,
            "node_rule_id": target.node_rule_id,
            "diff": {},
        }
        try:
            async with pfsense_client(runtime, node) as client:
                rules = await client.get_rules()
            existing = _find_rule(rule, rules)
            if existing is None:
                item["state"] = "missing"
            else:
                left, right = _normalize_for_compare(RULE_COMPARE_FIELDS, payload, existing)
                diff = {
                    key: {"expected": left[key], "actual": right[key]}
                    for key in RULE_COMPARE_FIELDS
                    if left.get(key) != right.get(key)
                }
                item["state"] = "drifted" if diff else "in_sync"
                item["diff"] = diff
                item["node_rule_id"] = existing.get("id")
        except CentralConflictError as exc:
            item["state"] = "conflict"
            item["error"] = str(exc)
        except (PfSenseError, ValueError) as exc:
            item["error"] = str(exc)
        result.append(item)
    return result


async def check_alias_drift(
    runtime: Any, db: AsyncSession, alias: CentralAlias
) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    payload = alias_node_payload(alias)
    for target in alias.targets:
        node = await db.get(Node, target.node_id)
        if node is None:
            continue
        item: dict[str, Any] = {
            "node_id": node.id,
            "node_name": node.name,
            "state": "error",
            "error": None,
            "node_alias_id": target.node_alias_id,
            "diff": {},
        }
        try:
            async with pfsense_client(runtime, node) as client:
                if alias.spec.get("type") in URL_ALIAS_TYPES:
                    aliases = await client.get_url_aliases()
                else:
                    aliases = await client.get_aliases()
            existing = next((a for a in aliases if _alias_match(alias, a)), None)
            if existing is None:
                item["state"] = "missing"
            else:
                left, right = _normalize_for_compare(ALIAS_COMPARE_FIELDS, payload, existing)
                diff = {
                    key: {"expected": left[key], "actual": right[key]}
                    for key in ALIAS_COMPARE_FIELDS
                    if left.get(key) != right.get(key)
                }
                item["state"] = "drifted" if diff else "in_sync"
                item["diff"] = diff
                item["node_alias_id"] = existing.get("id")
        except (PfSenseError, ValueError) as exc:
            item["error"] = str(exc)
        result.append(item)
    return result


async def delete_rule_from_targets(
    runtime: Any, db: AsyncSession, rule: CentralRule, *, apply: bool = False
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for target in list(rule.targets):
        node = await db.get(Node, target.node_id)
        if node is None:
            continue
        try:
            async with pfsense_client(runtime, node) as client:
                rules = await client.get_rules()
                existing = _find_rule(rule, rules)
                if existing is not None:
                    await client.delete_rule(int(existing.get("id")))
                apply_info = None
                if apply:
                    # Also on retry when the object is already gone: pending
                    # firewall changes from the previous attempt still need apply.
                    apply_info = await fw.apply_client_with_backup(runtime, db, node, client)
            results.append(
                {
                    "node_id": node.id,
                    "node_name": node.name,
                    "ok": True,
                    "deleted": existing is not None,
                    "apply": apply_info,
                    "error": None,
                }
            )
        except (PfSenseError, ValueError) as exc:
            results.append(
                {
                    "node_id": node.id,
                    "node_name": node.name,
                    "ok": False,
                    "deleted": False,
                    "action": "conflict" if isinstance(exc, CentralConflictError) else "error",
                    "error": str(exc),
                }
            )
    return results


async def delete_alias_from_targets(
    runtime: Any, db: AsyncSession, alias: CentralAlias, *, apply: bool = False
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for target in list(alias.targets):
        node = await db.get(Node, target.node_id)
        if node is None:
            continue
        try:
            async with pfsense_client(runtime, node) as client:
                if alias.spec.get("type") in URL_ALIAS_TYPES:
                    aliases = await client.get_url_aliases()
                else:
                    aliases = await client.get_aliases()
                existing = next((a for a in aliases if _alias_match(alias, a)), None)
                if existing is not None:
                    if alias.spec.get("type") in URL_ALIAS_TYPES:
                        await client.delete_url_alias(str(existing.get("name")))
                    else:
                        await client.delete_alias(int(existing.get("id")))
                apply_info = None
                if apply:
                    apply_info = await fw.apply_client_with_backup(runtime, db, node, client)
            results.append(
                {
                    "node_id": node.id,
                    "node_name": node.name,
                    "ok": True,
                    "deleted": existing is not None,
                    "apply": apply_info,
                    "error": None,
                }
            )
        except (PfSenseError, ValueError) as exc:
            results.append(
                {"node_id": node.id, "node_name": node.name, "ok": False, "deleted": False, "error": str(exc)}
            )
    return results


async def detach_rule_targets(
    runtime: Any,
    db: AsyncSession,
    rule: CentralRule,
    targets: list[CentralRuleTarget],
    *,
    apply: bool = False,
    dry_run: bool = False,
) -> list[dict[str, Any]]:
    """Remove deployed copies from nodes that are no longer targets."""
    results: list[dict[str, Any]] = []
    for target in targets:
        node = await db.get(Node, target.node_id)
        if node is None:
            if not dry_run:
                await db.delete(target)
            continue
        if dry_run:
            results.append(
                {
                    "node_id": node.id,
                    "node_name": node.name,
                    "ok": True,
                    "action": "would_remove",
                    "node_rule_id": target.node_rule_id,
                    "error": None,
                }
            )
            continue
        try:
            async with pfsense_client(runtime, node) as client:
                rules = await client.get_rules()
                existing = _find_rule(rule, rules)
                if existing is not None:
                    await client.delete_rule(int(existing.get("id")))
                apply_info = None
                if apply:
                    apply_info = await fw.apply_client_with_backup(runtime, db, node, client)
            if target in rule.targets:
                rule.targets.remove(target)
            await db.delete(target)
            await db.commit()
            results.append(
                {
                    "node_id": node.id,
                    "node_name": node.name,
                    "ok": True,
                    "action": "removed",
                    "node_rule_id": existing.get("id") if existing else None,
                    "apply": apply_info,
                    "error": None,
                }
            )
        except (PfSenseError, ValueError) as exc:
            results.append(
                {
                    "node_id": node.id,
                    "node_name": node.name,
                    "ok": False,
                    "action": "error",
                    "node_rule_id": target.node_rule_id,
                    "error": str(exc),
                }
            )
    return results


async def detach_alias_targets(
    runtime: Any,
    db: AsyncSession,
    alias: CentralAlias,
    targets: list[CentralAliasTarget],
    *,
    old_name: str | None = None,
    old_is_url: bool | None = None,
    apply: bool = False,
    dry_run: bool = False,
) -> list[dict[str, Any]]:
    """Remove deployed copies from nodes that are no longer targets."""
    results: list[dict[str, Any]] = []
    lookup_name = old_name or alias.name
    is_url = bool(alias.spec.get("type") in URL_ALIAS_TYPES) if old_is_url is None else old_is_url
    for target in targets:
        node = await db.get(Node, target.node_id)
        if node is None:
            if not dry_run:
                await db.delete(target)
            continue
        if dry_run:
            results.append(
                {
                    "node_id": node.id,
                    "node_name": node.name,
                    "ok": True,
                    "action": "would_remove",
                    "node_alias_id": target.node_alias_id,
                    "error": None,
                }
            )
            continue
        try:
            async with pfsense_client(runtime, node) as client:
                items = await (client.get_url_aliases() if is_url else client.get_aliases())
                existing = next(
                    (
                        a
                        for a in items
                        if str(a.get("name") or "").lower() == lookup_name.lower()
                    ),
                    None,
                )
                if (
                    existing is not None
                    and not is_url
                    and target.node_alias_id is not None
                    and int(existing.get("id")) != int(target.node_alias_id)
                ):
                    raise CentralConflictError(
                        f"Конфликт: локальный алиас '{lookup_name}' на узле {node.name} "
                        f"не принадлежит Pfleet (id {existing.get('id')} != "
                        f"{target.node_alias_id}); удаление отменено."
                    )
                if existing is not None:
                    if is_url:
                        await client.delete_url_alias(str(existing.get("name")))
                    else:
                        await client.delete_alias(int(existing.get("id")))
                apply_info = None
                if apply:
                    apply_info = await fw.apply_client_with_backup(runtime, db, node, client)
            if target in alias.targets:
                alias.targets.remove(target)
            await db.delete(target)
            await db.commit()
            results.append(
                {
                    "node_id": node.id,
                    "node_name": node.name,
                    "ok": True,
                    "action": "removed",
                    "node_alias_id": existing.get("id") if existing else None,
                    "apply": apply_info,
                    "error": None,
                }
            )
        except (PfSenseError, ValueError) as exc:
            results.append(
                {
                    "node_id": node.id,
                    "node_name": node.name,
                    "ok": False,
                    "action": "conflict" if isinstance(exc, CentralConflictError) else "error",
                    "node_alias_id": target.node_alias_id,
                    "error": str(exc),
                }
            )
    return results


async def rule_stats_for(
    runtime: Any, db: AsyncSession, rule: CentralRule
) -> dict[str, Any]:
    by_node: list[dict[str, Any]] = []
    total_hits = 0
    total_bytes = 0
    for target in rule.targets:
        node = await db.get(Node, target.node_id)
        if node is None:
            continue
        tracker = target.tracker or rule.tracker
        stat = (
            await db.execute(
                select(RuleStat).where(
                    RuleStat.node_id == node.id, RuleStat.tracker == tracker
                )
            )
        ).scalars().first()
        hits = stat.hits if stat else 0
        bytes_total = stat.bytes_total if stat else 0
        total_hits += hits
        total_bytes += bytes_total
        by_node.append(
            {
                "node_id": node.id,
                "node_name": node.name,
                "tracker": tracker,
                "hits": hits,
                "bytes": bytes_total,
                "last_seen": stat.last_seen.isoformat() if stat and stat.last_seen else None,
            }
        )
    return {"total_hits": total_hits, "total_bytes": total_bytes, "by_node": by_node}


async def create_rule(
    runtime: Any,
    db: AsyncSession,
    *,
    name: str,
    spec: dict[str, Any],
    target_node_ids: list[int] | str | None = "all",
    dry_run: bool = False,
    apply: bool = False,
) -> tuple[CentralRule, list[dict[str, Any]]]:
    nodes = await _select_nodes(db, target_node_ids)
    clean_spec = fw.sanitize_rule_payload(spec, for_create=True)
    clean_spec.pop("tracker", None)
    clean_spec["descr"] = str(clean_spec.get("descr") or name)
    name = (name or clean_spec.get("descr") or "").strip() or "Central rule"
    existing_trackers = set((await db.execute(select(CentralRule.tracker))).scalars().all())
    uid = await next_uid(db, CentralRule, "CR")
    rule = CentralRule(
        uid=uid,
        name=name[:255],
        spec=clean_spec,
        tracker=_new_tracker(existing_trackers),
    )
    if not dry_run:
        db.add(rule)
        await db.flush()
    # For dry-run we still need a transient rule object for payload generation.
    results = await sync_rule(runtime, db, rule, nodes, dry_run=dry_run, apply=apply)
    if dry_run:
        await db.rollback()
        # Recreate transient id/uid for response
        rule.id = 0
        return rule, results
    await db.commit()
    await db.refresh(rule, attribute_names=["targets"])
    return rule, results


async def update_rule(
    runtime: Any,
    db: AsyncSession,
    rule: CentralRule,
    *,
    name: str | None,
    spec: dict[str, Any] | None,
    target_node_ids: list[int] | str | None = None,
    dry_run: bool = False,
    apply: bool = False,
) -> list[dict[str, Any]]:
    if name is not None:
        rule.name = name.strip()[:255] or rule.name
    if spec is not None:
        merged = dict(rule.spec or {})
        merged.update(spec)
        clean = fw.sanitize_rule_payload(merged, for_create=True)
        clean.pop("tracker", None)
        rule.spec = clean
        rule.revision = (rule.revision or 1) + 1
    removed_targets: list[CentralRuleTarget] = []
    if target_node_ids is not None:
        nodes = await _select_nodes(db, target_node_ids)
        wanted = {n.id for n in nodes}
        removed_targets = [t for t in list(rule.targets) if t.node_id not in wanted]
    else:
        nodes = await _rule_nodes(db, rule)
    if not nodes:
        raise ValueError("У правила нет целевых узлов")
    results = await sync_rule(runtime, db, rule, nodes, dry_run=dry_run, apply=apply)
    if removed_targets:
        results.extend(
            await detach_rule_targets(
                runtime, db, rule, removed_targets, apply=apply, dry_run=dry_run
            )
        )
    if not dry_run:
        await db.commit()
    return results


async def create_alias(
    runtime: Any,
    db: AsyncSession,
    *,
    name: str,
    spec: dict[str, Any],
    target_node_ids: list[int] | str | None = "all",
    dry_run: bool = False,
    apply: bool = False,
) -> tuple[CentralAlias, list[dict[str, Any]]]:
    nodes = await _select_nodes(db, target_node_ids)
    effective_name = (name or str((spec or {}).get("name") or "")).strip()
    clean = fw.sanitize_alias_payload({**(spec or {}), "name": effective_name}, for_create=True)
    clean["name"] = effective_name
    if not clean["name"]:
        raise ValueError("Не указано имя алиаса")
    clash = (
        await db.execute(
            select(CentralAlias).where(func.lower(CentralAlias.name) == clean["name"].lower())
        )
    ).scalars().first()
    if clash is not None:
        raise ValueError(f"Централизованный алиас '{clean['name']}' уже существует")
    uid = await next_uid(db, CentralAlias, "CA")
    alias = CentralAlias(uid=uid, name=clean["name"], spec=clean)
    if not dry_run:
        db.add(alias)
        await db.flush()
    results = await sync_alias(
        runtime, db, alias, nodes, dry_run=dry_run, apply=apply, prior_node_ids=set()
    )
    if dry_run:
        await db.rollback()
        alias.id = 0
        return alias, results
    await db.commit()
    await db.refresh(alias, attribute_names=["targets"])
    return alias, results


async def update_alias(
    runtime: Any,
    db: AsyncSession,
    alias: CentralAlias,
    *,
    name: str | None,
    spec: dict[str, Any] | None,
    target_node_ids: list[int] | str | None = None,
    dry_run: bool = False,
    apply: bool = False,
) -> list[dict[str, Any]]:
    old_name = alias.name
    old_type = str((alias.spec or {}).get("type") or "")
    # Nodes that were already targets before this update own the old alias name.
    # A node added by this very update must never have its local alias deleted.
    prior_node_ids = {t.node_id for t in alias.targets}
    if spec is not None:
        merged = dict(alias.spec or {})
        merged.update(spec)
        clean = fw.sanitize_alias_payload(merged, for_create=True)
        alias.spec = clean
    if name is not None and name.strip():
        new_name = name.strip()
        clash = (
            await db.execute(
                select(CentralAlias).where(
                    func.lower(CentralAlias.name) == new_name.lower(),
                    CentralAlias.id != alias.id,
                )
            )
        ).scalars().first()
        if clash is not None:
            raise ValueError(f"Централизованный алиас '{new_name}' уже существует")
        alias.name = new_name
    alias.revision = (alias.revision or 1) + 1
    removed_targets: list[CentralAliasTarget] = []
    if target_node_ids is not None:
        nodes = await _select_nodes(db, target_node_ids)
        wanted = {n.id for n in nodes}
        removed_targets = [t for t in list(alias.targets) if t.node_id not in wanted]
    else:
        node_ids = [t.node_id for t in alias.targets]
        nodes = list(
            (await db.execute(select(Node).where(Node.id.in_(node_ids)))).scalars().all()
        ) if node_ids else []
    if not nodes:
        raise ValueError("У алиаса нет целевых узлов")
    results = await sync_alias(
        runtime,
        db,
        alias,
        nodes,
        dry_run=dry_run,
        apply=apply,
        old_name=old_name if old_name.lower() != alias.name.lower() else None,
        old_is_url=old_type in URL_ALIAS_TYPES,
        prior_node_ids=prior_node_ids,
    )
    if removed_targets:
        results.extend(
            await detach_alias_targets(
                runtime,
                db,
                alias,
                removed_targets,
                old_name=old_name,
                old_is_url=old_type in URL_ALIAS_TYPES,
                apply=apply,
                dry_run=dry_run,
            )
        )
    if not dry_run:
        await db.commit()
    return results


def serialize_rule(rule: CentralRule, targets: list[tuple[CentralRuleTarget, Node]], stats: dict[str, Any] | None = None) -> dict[str, Any]:
    data = {
        "id": rule.id,
        "uid": rule.uid,
        "name": rule.name,
        "spec": rule.spec or {},
        "tracker": rule.tracker,
        "revision": rule.revision,
        "created_at": rule.created_at.isoformat() if rule.created_at else None,
        "updated_at": rule.updated_at.isoformat() if rule.updated_at else None,
        "targets": [_target_dict(t, n) for t, n in targets],
    }
    if stats is not None:
        data["stats"] = stats
    return data


def serialize_alias(alias: CentralAlias, targets: list[tuple[CentralAliasTarget, Node]]) -> dict[str, Any]:
    return {
        "id": alias.id,
        "uid": alias.uid,
        "name": alias.name,
        "spec": alias.spec or {},
        "revision": alias.revision,
        "created_at": alias.created_at.isoformat() if alias.created_at else None,
        "updated_at": alias.updated_at.isoformat() if alias.updated_at else None,
        "targets": [_target_dict(t, n) for t, n in targets],
    }
