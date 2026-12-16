"""Centralized remote syslog forwarding configuration for pfSense nodes."""

from __future__ import annotations

import asyncio
import re
from typing import Any

from ..models import Node
from ..pfsense import PfSenseError, pfsense_client

REMOTE_BOOL_FIELDS = [
    "logall",
    "filter",
    "dhcp",
    "auth",
    "portalauth",
    "vpn",
    "dpinger",
    "hostapd",
    "system",
    "resolver",
    "ppp",
    "routing",
    "ntpd",
]
ALL_FIELDS = [
    "enabled",
    "remoteserver",
    "remoteserver2",
    "remoteserver3",
    "ipprotocol",
    "sourceip",
    "logconfigchanges",
    *REMOTE_BOOL_FIELDS,
]

_SERVER_RE = re.compile(r"^[A-Za-z0-9._:\[\]-]+$")


def validate_remote_logging(config: dict[str, Any] | None) -> dict[str, Any]:
    incoming = config or {}
    out: dict[str, Any] = {}
    enabled = bool(incoming.get("enabled", True))
    if isinstance(incoming.get("enabled"), str):
        enabled = incoming["enabled"].strip().lower() in ("1", "true", "yes", "on")
    out["enabled"] = enabled
    for key in ("remoteserver", "remoteserver2", "remoteserver3"):
        value = str(incoming.get(key) or "").strip()
        if value and not _SERVER_RE.match(value):
            raise ValueError(f"{key}: недопустимый адрес сервера")
        out[key] = value
    if enabled and not out["remoteserver"]:
        raise ValueError("Укажите удалённый syslog-сервер (remoteserver)")
    ipprotocol = str(incoming.get("ipprotocol") or "ipv4")
    if ipprotocol not in ("ipv4", "ipv6"):
        raise ValueError("ipprotocol должен быть ipv4 или ipv6")
    out["ipprotocol"] = ipprotocol
    out["sourceip"] = str(incoming.get("sourceip") or "").strip()
    out["logconfigchanges"] = bool(incoming.get("logconfigchanges", True))
    for field in REMOTE_BOOL_FIELDS:
        value = incoming.get(field, field in ("filter", "auth", "vpn", "system") and field != "logall")
        if isinstance(value, str):
            value = value.strip().lower() in ("1", "true", "yes", "on")
        out[field] = bool(value)
    if enabled and not out["logall"] and not any(out[f] for f in REMOTE_BOOL_FIELDS if f != "logall"):
        raise ValueError("Выберите хотя бы одну категорию логов или включите logall")
    return out


def to_patch_payload(config: dict[str, Any]) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "enableremotelogging": config["enabled"],
        "logconfigchanges": config["logconfigchanges"],
    }
    if config["enabled"]:
        payload.update(
            {
                "ipprotocol": config["ipprotocol"],
                "remoteserver": config["remoteserver"],
                "remoteserver2": config.get("remoteserver2") or "",
                "remoteserver3": config.get("remoteserver3") or "",
                "sourceip": config.get("sourceip") or "",
            }
        )
        for field in REMOTE_BOOL_FIELDS:
            payload[field] = bool(config.get(field))
    return payload


def public_config_from_node(settings: dict[str, Any]) -> dict[str, Any]:
    cfg = {
        "enabled": bool(settings.get("enableremotelogging")),
        "remoteserver": settings.get("remoteserver") or "",
        "remoteserver2": settings.get("remoteserver2") or "",
        "remoteserver3": settings.get("remoteserver3") or "",
        "ipprotocol": settings.get("ipprotocol") or "ipv4",
        "sourceip": settings.get("sourceip") or "",
        "logconfigchanges": bool(settings.get("logconfigchanges")),
    }
    for field in REMOTE_BOOL_FIELDS:
        cfg[field] = bool(settings.get(field))
    return cfg


async def get_remote_logging(runtime: Any, nodes: list[Node]) -> list[dict[str, Any]]:
    async def one(node: Node) -> dict[str, Any]:
        try:
            async with pfsense_client(runtime, node) as client:
                settings = await client.get_log_settings()
            return {
                "node_id": node.id,
                "node_name": node.name,
                "ok": True,
                "config": public_config_from_node(settings if isinstance(settings, dict) else {}),
                "error": None,
            }
        except PfSenseError as exc:
            return {
                "node_id": node.id,
                "node_name": node.name,
                "ok": False,
                "config": None,
                "error": str(exc),
            }

    return list(await asyncio.gather(*(one(n) for n in nodes)))


async def apply_remote_logging(
    runtime: Any,
    nodes: list[Node],
    config: dict[str, Any] | None,
    *,
    dry_run: bool = False,
) -> list[dict[str, Any]]:
    normalized = validate_remote_logging(config)
    payload = to_patch_payload(normalized)

    async def one(node: Node) -> dict[str, Any]:
        try:
            async with pfsense_client(runtime, node) as client:
                await client.patch_log_settings(payload, dry_run=dry_run)
            return {
                "node_id": node.id,
                "node_name": node.name,
                "ok": True,
                "error": None,
            }
        except PfSenseError as exc:
            return {
                "node_id": node.id,
                "node_name": node.name,
                "ok": False,
                "error": str(exc),
            }

    return list(await asyncio.gather(*(one(n) for n in nodes)))
