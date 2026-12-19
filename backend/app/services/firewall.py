from __future__ import annotations

import logging
import time
from typing import Any

from ..pfsense import pfsense_client
from ..pfsense.client import URL_ALIAS_TYPES

logger = logging.getLogger("pfleet.firewall")

RULE_FIELDS = {
    "type",
    "interface",
    "ipprotocol",
    "protocol",
    "icmptype",
    "source",
    "source_port",
    "destination",
    "destination_port",
    "descr",
    "disabled",
    "log",
    "dscp",
    "tag",
    "statetype",
    "tcp_flags_any",
    "tcp_flags_out_of",
    "tcp_flags_set",
    "gateway",
    "sched",
    "dnpipe",
    "pdnpipe",
    "defaultqueue",
    "ackqueue",
    "floating",
    "quick",
    "direction",
}
RULE_READ_ONLY = {
    "id",
    "tracker",
    "created_time",
    "created_by",
    "updated_time",
    "updated_by",
    "associated_rule_id",
}
ALIAS_FIELDS = {"name", "type", "descr", "address", "detail", "url", "updatefreq"}
PORT_FORWARD_FIELDS = {
    "interface",
    "ipprotocol",
    "protocol",
    "source",
    "source_port",
    "destination",
    "destination_port",
    "target",
    "local_port",
    "disabled",
    "nordr",
    "nosync",
    "descr",
    "natreflection",
    "associated_rule_id",
}
PORT_FORWARD_READ_ONLY = {
    "id",
    "created_time",
    "created_by",
    "updated_time",
    "updated_by",
}

RULE_TYPES = {"pass", "block", "reject"}
IP_PROTOCOLS = {"inet", "inet6", "inet46"}
ALIAS_TYPES = {"host", "network", "port"} | URL_ALIAS_TYPES
# pfREST's FirewallRule.protocol enum. "any" is represented by omitting the
# field on create (or null on update); it is accepted here as a user-friendly alias.
RULE_PROTOCOLS = {
    "tcp", "udp", "tcp/udp", "icmp", "esp", "ah", "gre", "ipv6",
    "igmp", "pim", "ospf", "carp", "pfsync",
}


def _validate_rule_values(payload: dict[str, Any]) -> None:
    if "type" in payload and payload["type"] not in RULE_TYPES:
        raise ValueError("type должен быть pass, block или reject")
    if "interface" in payload:
        if not isinstance(payload["interface"], list) or not payload["interface"]:
            raise ValueError("interface должен быть непустым списком интерфейсов")
        payload["interface"] = [str(i) for i in payload["interface"]]
    if "ipprotocol" in payload and payload["ipprotocol"] not in IP_PROTOCOLS:
        raise ValueError("ipprotocol должен быть inet, inet6 или inet46")
    if payload.get("protocol") not in (None, "", "any") and payload["protocol"] not in RULE_PROTOCOLS:
        raise ValueError(
            "protocol должен быть any, tcp, udp, tcp/udp, icmp, ipv6, esp, ah, gre, "
            "igmp, pim, ospf, carp или pfsync"
        )
    for key in ("source", "destination"):
        if key in payload and not isinstance(payload[key], str):
            raise ValueError(f"{key} должен быть строкой")
    for key in ("source_port", "destination_port", "gateway", "sched"):
        if key in payload and payload[key] is not None:
            payload[key] = str(payload[key])


def sanitize_rule_payload(data: dict[str, Any], *, for_create: bool) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in (data or {}).items():
        if key in RULE_READ_ONLY:
            continue
        if key not in RULE_FIELDS:
            raise ValueError(f"Неизвестное поле правила: {key}")
        if for_create and value is None:
            continue
        out[key] = value
    if for_create:
        out.setdefault("type", "pass")
        out.setdefault("ipprotocol", "inet")
        out.setdefault("source", "any")
        out.setdefault("destination", "any")
        out.setdefault("disabled", False)
        out.setdefault("log", False)
        out.setdefault("floating", False)
        out.setdefault("statetype", "keep state")
        out.setdefault("tracker", int(time.time()))
        if "interface" not in out:
            raise ValueError("Необходимо указать interface")
    # pfREST validates protocol against an enum that has no "any": omit it on
    # create and send null on update to mean "any protocol".
    if "protocol" in out and out["protocol"] in (None, "", "any"):
        if for_create:
            out.pop("protocol", None)
        else:
            out["protocol"] = None
    _validate_rule_values(out)
    return out


def sanitize_alias_payload(data: dict[str, Any], *, for_create: bool) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in (data or {}).items():
        if key in ("id",):
            continue
        if key not in ALIAS_FIELDS:
            raise ValueError(f"Неизвестное поле алиаса: {key}")
        if for_create and value is None:
            continue
        if key in ("address", "detail"):
            if not isinstance(value, list):
                raise ValueError(f"{key} должен быть списком строк")
            value = [str(v).strip() for v in value if str(v).strip() != ""]
        if key == "type" and value not in ALIAS_TYPES:
            raise ValueError(
                "type алиаса должен быть host, network, port, urltable или urltable_ports"
            )
        if key == "updatefreq":
            try:
                value = int(value)
            except (TypeError, ValueError):
                raise ValueError("updatefreq должен быть числом (дни)")
            if value < 1 or value > 365:
                raise ValueError("updatefreq должен быть от 1 до 365 дней")
        out[key] = value
    if for_create:
        if not out.get("name"):
            raise ValueError("Необходимо указать имя алиаса (name)")
        if "type" not in out:
            raise ValueError("Необходимо указать тип алиаса (type)")
        out.setdefault("descr", "")
    alias_type = out.get("type")
    if alias_type in URL_ALIAS_TYPES:
        url = str(out.get("url") or ((out.get("address") or [""])[0]) or "").strip()
        if not (url.startswith("http://") or url.startswith("https://")):
            raise ValueError("Для URL-таблицы укажите http(s)-ссылку (url)")
        out["url"] = url
        try:
            updatefreq = int(out.get("updatefreq", 7))
        except (TypeError, ValueError):
            raise ValueError("updatefreq должен быть числом (дни)")
        if updatefreq < 1 or updatefreq > 365:
            raise ValueError("updatefreq должен быть от 1 до 365 дней")
        out["updatefreq"] = updatefreq
        out["address"] = [url]
        out["detail"] = []
    else:
        out.pop("url", None)
        out.pop("updatefreq", None)
        if for_create:
            out.setdefault("address", [])
            out.setdefault("detail", [])
    if "name" in out and not str(out["name"]).strip():
        raise ValueError("Имя алиаса не может быть пустым")
    return out


async def _apply(client: Any) -> dict[str, Any]:
    result = await client.apply_firewall()
    return result if isinstance(result, dict) else {}


async def list_rules(runtime: Any, node: Any) -> list[dict[str, Any]]:
    async with pfsense_client(runtime, node) as client:
        return await client.get_rules()


async def create_rule(
    runtime: Any, node: Any, data: dict[str, Any], *, apply: bool = True
) -> dict[str, Any]:
    payload = sanitize_rule_payload(data, for_create=True)
    async with pfsense_client(runtime, node) as client:
        rule = await client.create_rule(payload)
        if apply:
            await _apply(client)
        return rule


async def update_rule(
    runtime: Any, node: Any, rule_id: int, data: dict[str, Any], *, apply: bool = True
) -> dict[str, Any]:
    payload = sanitize_rule_payload(data, for_create=False)
    if not payload:
        raise ValueError("Нет полей для изменения")
    async with pfsense_client(runtime, node) as client:
        rule = await client.update_rule(rule_id, payload)
        if apply:
            await _apply(client)
        return rule


async def delete_rule(
    runtime: Any, node: Any, rule_id: int, *, apply: bool = True
) -> None:
    async with pfsense_client(runtime, node) as client:
        await client.delete_rule(rule_id)
        if apply:
            await _apply(client)


async def apply_firewall(runtime: Any, node: Any) -> dict[str, Any]:
    async with pfsense_client(runtime, node) as client:
        return await _apply(client)


async def _pre_change_backup(runtime: Any, db: Any, node: Any) -> tuple[int | None, bool, str | None]:
    backup_id: int | None = None
    backup_created = False
    backup_error: str | None = None
    try:
        from .backups import create_backup

        backup, backup_created = await create_backup(
            runtime,
            db,
            node,
            source="pre-change",
            note="Автоматический бэкап конфигурации перед применением изменений фаервола",
        )
        backup_id = backup.id
    except Exception as exc:  # noqa: BLE001 - backup must not block the change forever
        backup_error = str(exc)
        logger.warning("Pre-change backup failed for %s: %s", getattr(node, "name", node), exc)
    return backup_id, backup_created, backup_error


def _apply_result(result: Any, backup_id: int | None, backup_created: bool, backup_error: str | None) -> dict[str, Any]:
    return {
        "applied": result if isinstance(result, dict) else {},
        "backup_id": backup_id,
        "backup_created": backup_created,
        "backup_error": backup_error,
    }


async def apply_with_backup(runtime: Any, db: Any, node: Any) -> dict[str, Any]:
    """Create a best-effort pre-change config backup and apply firewall changes."""
    async with runtime.node_lock(node.id):
        backup_id, backup_created, backup_error = await _pre_change_backup(runtime, db, node)
        result = await apply_firewall(runtime, node)
    return _apply_result(result, backup_id, backup_created, backup_error)


async def apply_client_with_backup(
    runtime: Any, db: Any, node: Any, client: Any
) -> dict[str, Any]:
    """Same as apply_with_backup, but reuses an already-open pfSense client."""
    async with runtime.node_lock(node.id):
        backup_id, backup_created, backup_error = await _pre_change_backup(runtime, db, node)
        result = await _apply(client)
    return _apply_result(result, backup_id, backup_created, backup_error)


async def get_apply_status(runtime: Any, node: Any) -> dict[str, Any]:
    async with pfsense_client(runtime, node) as client:
        return await client.get_firewall_apply_status()


async def list_aliases(runtime: Any, node: Any) -> list[dict[str, Any]]:
    async with pfsense_client(runtime, node) as client:
        aliases = await client.get_aliases()
        try:
            aliases = aliases + await client.get_url_aliases()
        except Exception as exc:  # noqa: BLE001 - URL aliases need command-prompt privilege
            logger.info("URL aliases unavailable on %s: %s", getattr(node, "name", node), exc)
        return aliases


async def ensure_alias_name_available(
    client: Any, name: str, *, old_name: str | None = None
) -> None:
    """Reject creating/renaming an alias onto an existing alias of any type.

    pfREST only knows host/network/port aliases, while URL-table aliases live in
    config.xml. The PHP helper replaces an alias by name regardless of its type,
    so without this check a URL alias could silently overwrite a regular alias.
    """
    wanted = name.strip().lower()
    old = (old_name or "").strip().lower()
    for existing in await client.get_aliases():
        other = str(existing.get("name") or "").strip().lower()
        if other == wanted and other != old:
            raise ValueError(f"Алиас с именем '{name}' уже существует на узле")
    for existing in await client.get_url_aliases():
        other = str(existing.get("name") or "").strip().lower()
        if other == wanted and other != old:
            raise ValueError(f"Алиас с именем '{name}' уже существует на узле")


async def create_alias(
    runtime: Any, node: Any, data: dict[str, Any], *, apply: bool = True
) -> dict[str, Any]:
    payload = sanitize_alias_payload(data, for_create=True)
    async with pfsense_client(runtime, node) as client:
        if payload.get("type") in URL_ALIAS_TYPES:
            await ensure_alias_name_available(client, str(payload["name"]))
            alias = await client.apply_url_alias(payload)
        else:
            alias = await client.create_alias(payload)
        if apply:
            await _apply(client)
        return alias


async def update_alias(
    runtime: Any,
    node: Any,
    alias_id: int | str,
    data: dict[str, Any],
    *,
    apply: bool = True,
) -> dict[str, Any]:
    payload = sanitize_alias_payload(data, for_create=False)
    if not payload:
        raise ValueError("Нет полей для изменения")
    async with pfsense_client(runtime, node) as client:
        if isinstance(alias_id, str) and alias_id.startswith("url:"):
            old_name = alias_id[4:]
            existing = next(
                (a for a in await client.get_url_aliases() if a["name"] == old_name), None
            )
            if existing is None:
                raise ValueError("URL-алиас не найден на узле")
            merged = {**existing, **payload, "name": payload.get("name") or old_name}
            spec = sanitize_alias_payload(merged, for_create=True)
            if spec.get("type") not in URL_ALIAS_TYPES:
                raise ValueError(
                    "Смена типа URL-алиаса на host/network/port не поддерживается — удалите и создайте заново"
                )
            await ensure_alias_name_available(
                client, str(spec["name"]), old_name=old_name
            )
            alias = await client.apply_url_alias(spec, old_name=old_name)
        else:
            if payload.get("type") in URL_ALIAS_TYPES:
                raise ValueError(
                    "Смена обычного алиаса на URL-таблицу не поддерживается — удалите и создайте заново"
                )
            alias = await client.update_alias(int(alias_id), payload)
        if apply:
            await _apply(client)
        return alias


async def delete_alias(
    runtime: Any, node: Any, alias_id: int | str, *, apply: bool = True
) -> None:
    async with pfsense_client(runtime, node) as client:
        if isinstance(alias_id, str) and alias_id.startswith("url:"):
            await client.delete_url_alias(alias_id[4:])
        else:
            await client.delete_alias(int(alias_id))
        if apply:
            await _apply(client)


# ------------------------------------------------------------------ NAT port forwarding


def sanitize_port_forward_payload(
    data: dict[str, Any], *, for_create: bool
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in (data or {}).items():
        if key in PORT_FORWARD_READ_ONLY:
            continue
        if key not in PORT_FORWARD_FIELDS:
            raise ValueError(f"Неизвестное поле NAT-правила: {key}")
        if for_create and value is None:
            continue
        if isinstance(value, str):
            value = value.strip()
        out[key] = value
    if for_create:
        out.setdefault("ipprotocol", "inet")
        out.setdefault("protocol", "tcp")
        out.setdefault("source", "any")
        out.setdefault("disabled", False)
        out.setdefault("nordr", False)
        out.setdefault("nosync", False)
        for required in ("interface", "destination", "target", "local_port"):
            if not out.get(required):
                raise ValueError(f"Необходимо указать {required}")
    if "interface" in out and (
        not isinstance(out["interface"], str) or not out["interface"].strip()
    ):
        raise ValueError("interface должен быть непустой строкой")
    if "protocol" in out and out["protocol"] not in ("tcp", "udp", "tcp/udp"):
        raise ValueError("protocol должен быть tcp, udp или tcp/udp")
    if "ipprotocol" in out and out["ipprotocol"] not in IP_PROTOCOLS:
        raise ValueError("ipprotocol должен быть inet, inet6 или inet46")
    if "natreflection" in out and out["natreflection"] not in (None, "enable", "disable", "purenat"):
        raise ValueError("natreflection должен быть enable, disable, purenat или null")
    for key in ("source", "source_port", "destination", "destination_port", "target", "local_port"):
        if key in out and out[key] is not None:
            if not isinstance(out[key], str):
                out[key] = str(out[key])
            elif key in ("destination", "target", "local_port") and not out[key]:
                raise ValueError(f"{key} не может быть пустым")
    for key in ("source_port", "destination_port"):
        if key in out and out[key] == "":
            out[key] = None
    return out


async def list_port_forwards(runtime: Any, node: Any) -> list[dict[str, Any]]:
    async with pfsense_client(runtime, node) as client:
        return await client.get_port_forwards()


async def create_port_forward(
    runtime: Any, node: Any, data: dict[str, Any], *, apply: bool = False
) -> dict[str, Any]:
    payload = sanitize_port_forward_payload(data, for_create=True)
    async with pfsense_client(runtime, node) as client:
        pf = await client.create_port_forward(payload)
        if apply:
            await _apply(client)
        return pf


async def update_port_forward(
    runtime: Any, node: Any, pf_id: int, data: dict[str, Any], *, apply: bool = False
) -> dict[str, Any]:
    payload = sanitize_port_forward_payload(data, for_create=False)
    if not payload:
        raise ValueError("Нет полей для изменения")
    async with pfsense_client(runtime, node) as client:
        pf = await client.update_port_forward(pf_id, payload)
        if apply:
            await _apply(client)
        return pf


async def delete_port_forward(
    runtime: Any, node: Any, pf_id: int, *, apply: bool = False
) -> None:
    async with pfsense_client(runtime, node) as client:
        await client.delete_port_forward(pf_id)
        if apply:
            await _apply(client)
