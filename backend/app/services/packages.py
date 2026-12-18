"""Centralized package installation and configuration profiles.

Installation/removal uses pfREST package endpoints. Configuration is applied by
writing the package's config.xml section through a fixed PHP one-liner executed
via the pfREST command-prompt endpoint (requires the corresponding privilege).
Profiles define the supported fields and their mapping to pfSense package keys.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Node, PackageConfig, utcnow
from ..pfsense import PfSenseError, pfsense_client

logger = logging.getLogger("pfleet.packages")
PACKAGE_INSTALL_TIMEOUT_SECONDS = 120.0
PACKAGE_INSTALL_POLL_SECONDS = 2.0


def _f(key: str, type_: str, default: Any = None, *, required: bool = False,
       label_ru: str = "", label_en: str = "", placeholder: str = "",
       options: list[dict[str, str]] | None = None, min_: int | None = None,
       max_: int | None = None) -> dict[str, Any]:
    return {
        "key": key,
        "type": type_,
        "default": default,
        "required": required,
        "label_ru": label_ru or key,
        "label_en": label_en or label_ru or key,
        "placeholder": placeholder,
        "options": options or [],
        "min": min_,
        "max": max_,
    }


PROFILES: dict[str, dict[str, Any]] = {
    "zabbix-agent": {
        "id": "zabbix-agent",
        "title": "Zabbix Agent",
        "description": (
            "Установка и настройка Zabbix Agent на pfSense: пассивные и активные проверки, "
            "имя хоста и порт прослушивания."
        ),
        "package_patterns": ["*zabbix*agent*"],
        "config_key": "zabbixagent",
        "service": "zabbix_agentd",
        "fields": [
            _f("enabled", "boolean", True, label_ru="Включён", label_en="Enabled"),
            _f(
                "server", "string", "", required=True,
                label_ru="Zabbix server (пассивные проверки)",
                label_en="Zabbix server (passive checks)",
                placeholder="10.0.0.10",
            ),
            _f(
                "server_active", "string", "",
                label_ru="Zabbix server (активные проверки, необязательно)",
                label_en="Zabbix server (active checks, optional)",
                placeholder="10.0.0.10:10051",
            ),
            _f(
                "hostname", "string", "",
                label_ru="Hostname (по умолчанию — имя узла Pfleet)",
                label_en="Hostname (defaults to Pfleet node name)",
            ),
            _f(
                "listen_port", "number", 10050,
                label_ru="Порт агента", label_en="Agent port", min_=1, max_=65535,
            ),
        ],
    },
    "zabbix-proxy": {
        "id": "zabbix-proxy",
        "title": "Zabbix Proxy",
        "description": (
            "Установка и настройка Zabbix Proxy на pfSense: адрес Zabbix server, "
            "имя прокси, режим и порт."
        ),
        "package_patterns": ["*zabbix*proxy*"],
        "config_key": "zabbixproxy",
        "service": "zabbix_proxy",
        "fields": [
            _f("enabled", "boolean", True, label_ru="Включён", label_en="Enabled"),
            _f(
                "server", "string", "", required=True,
                label_ru="Zabbix server", label_en="Zabbix server",
                placeholder="10.0.0.10",
            ),
            _f(
                "hostname", "string", "",
                label_ru="Hostname прокси (по умолчанию — имя узла Pfleet)",
                label_en="Proxy hostname (defaults to Pfleet node name)",
            ),
            _f(
                "listen_port", "number", 10051,
                label_ru="Порт прокси", label_en="Proxy port", min_=1, max_=65535,
            ),
            _f(
                "proxy_mode", "select", "0",
                label_ru="Режим прокси", label_en="Proxy mode",
                options=[
                    {"value": "0", "label_ru": "Активный (0)", "label_en": "Active (0)"},
                    {"value": "1", "label_ru": "Пассивный (1)", "label_en": "Passive (1)"},
                ],
            ),
        ],
    },
}


def public_profiles() -> list[dict[str, Any]]:
    return [
        {
            "id": profile["id"],
            "title": profile["title"],
            "description": profile["description"],
            "fields": profile["fields"],
            "package_patterns": profile["package_patterns"],
        }
        for profile in PROFILES.values()
    ]


def validate_profile_config(
    profile_id: str, config: dict[str, Any] | None, node: Node
) -> dict[str, Any]:
    profile = PROFILES.get(profile_id)
    if profile is None:
        raise ValueError(f"Неизвестный профиль пакета: {profile_id}")
    incoming = config or {}
    result: dict[str, Any] = {}
    for field in profile["fields"]:
        key = field["key"]
        value = incoming.get(key, field.get("default"))
        if field["type"] == "boolean":
            if isinstance(value, str):
                value = value.strip().lower() in ("1", "true", "yes", "on", "вкл")
            value = bool(value)
        elif field["type"] == "number":
            try:
                value = int(value)
            except (TypeError, ValueError):
                raise ValueError(f"Поле {key} должно быть числом")
            if field.get("min") is not None and value < field["min"]:
                raise ValueError(f"Поле {key} меньше допустимого")
            if field.get("max") is not None and value > field["max"]:
                raise ValueError(f"Поле {key} больше допустимого")
        elif field["type"] == "select":
            allowed = [opt["value"] for opt in field.get("options") or []]
            value = str(value)
            if allowed and value not in allowed:
                raise ValueError(f"Недопустимое значение поля {key}")
        else:
            value = str(value).strip() if value is not None else ""
        if field.get("required") and (value is None or value == ""):
            raise ValueError(f"Обязательное поле: {field['label_ru']}")
        result[key] = value
    if not result.get("hostname"):
        result["hostname"] = node.name
    return result


def profile_values(profile_id: str, config: dict[str, Any], node: Node) -> dict[str, str]:
    """Map normalized profile config to pfSense package config.xml keys."""
    if profile_id == "zabbix-agent":
        active = config.get("server_active") or config["server"]
        return {
            "enable": "enabled" if config.get("enabled") else "disabled",
            "server": str(config["server"]),
            "serveractive": str(active),
            "hostname": str(config.get("hostname") or node.name),
            "listenport": str(config.get("listen_port") or 10050),
            "logtype": "file",
            "debuglevel": "3",
        }
    if profile_id == "zabbix-proxy":
        return {
            "enable": "enabled" if config.get("enabled") else "disabled",
            "server": str(config["server"]),
            "hostname": str(config.get("hostname") or node.name),
            "listenport": str(config.get("listen_port") or 10051),
            "mode": str(config.get("proxy_mode") or "0"),
        }
    raise ValueError(f"Неизвестный профиль пакета: {profile_id}")


def find_installed_package(profile_id: str, packages: list[dict[str, Any]]) -> dict[str, Any] | None:
    profile = PROFILES.get(profile_id)
    if profile is None:
        return None
    for pkg in packages or []:
        hay = f"{pkg.get('name', '')} {pkg.get('shortname', '')}".lower()
        if any(_match(pattern, hay) for pattern in profile["package_patterns"]):
            return pkg
    return None


def _match(pattern: str, haystack: str) -> bool:
    import fnmatch

    return fnmatch.fnmatch(haystack, pattern.lower())


def resolve_available_package(
    profile_id: str, available: list[dict[str, Any]]
) -> str | None:
    profile = PROFILES.get(profile_id)
    if profile is None:
        return None
    candidates = []
    for pkg in available or []:
        hay = f"{pkg.get('name', '')} {pkg.get('shortname', '')}".lower()
        if any(_match(pattern, hay) for pattern in profile["package_patterns"]):
            candidates.append(pkg)
    if not candidates:
        return None
    # Compare versions numerically ("10.0" must win over "9.1"), not as strings.
    def version_key(pkg: dict[str, Any]) -> tuple[int, ...]:
        return tuple(int(part) for part in re.findall(r"\d+", str(pkg.get("version") or ""))) or (0,)

    candidates.sort(key=version_key, reverse=True)
    return str(candidates[0].get("name"))


async def _wait_until_installed(client: Any, profile_id: str) -> str:
    """Wait until the freshly installed package is visible in the package list."""
    deadline = time.monotonic() + PACKAGE_INSTALL_TIMEOUT_SECONDS
    while True:
        found = find_installed_package(profile_id, await client.get_packages())
        if found is not None:
            return str(found.get("name"))
        if time.monotonic() >= deadline:
            raise PfSenseError(
                f"Пакет профиля {profile_id} не появился в списке установленных за "
                f"{int(PACKAGE_INSTALL_TIMEOUT_SECONDS)} с"
            )
        await asyncio.sleep(PACKAGE_INSTALL_POLL_SECONDS)


async def _node_package_data(
    runtime: Any, node: Node
) -> dict[str, Any]:
    try:
        async with pfsense_client(runtime, node) as client:
            installed, available = await asyncio.gather(
                client.get_packages(),
                client.get_available_packages(),
                return_exceptions=True,
            )
        return {
            "node_id": node.id,
            "node_name": node.name,
            "installed": [] if isinstance(installed, Exception) else installed or [],
            "available": [] if isinstance(available, Exception) else available or [],
            "error": str(installed) if isinstance(installed, Exception) else None,
        }
    except PfSenseError as exc:
        return {
            "node_id": node.id,
            "node_name": node.name,
            "installed": [],
            "available": [],
            "error": str(exc),
        }


async def build_catalog(runtime: Any, nodes: list[Node]) -> dict[str, Any]:
    data = await asyncio.gather(*(_node_package_data(runtime, node) for node in nodes))
    by_node = {item["node_id"]: item for item in data}
    packages: dict[str, dict[str, Any]] = {}
    for node_id, item in by_node.items():
        installed_by_name = {
            str(p.get("name")): p for p in item["installed"] if isinstance(p, dict)
        }
        for pkg in item["available"]:
            if not isinstance(pkg, dict):
                continue
            name = str(pkg.get("name") or "")
            if not name:
                continue
            entry = packages.setdefault(
                name,
                {
                    "name": name,
                    "shortname": pkg.get("shortname"),
                    "descr": pkg.get("descr"),
                    "version": pkg.get("version"),
                    "nodes": {},
                },
            )
            installed = installed_by_name.get(name)
            entry["nodes"][str(node_id)] = {
                "available": True,
                "installed": installed is not None,
                "installed_version": installed.get("installed_version") if installed else None,
                "latest_version": (
                    installed.get("latest_version") if installed else pkg.get("version")
                ),
                "update_available": bool(installed.get("update_available")) if installed else False,
            }
        # Installed packages that are missing from the available catalog
        for name, installed in installed_by_name.items():
            if name in packages:
                continue
            packages[name] = {
                "name": name,
                "shortname": installed.get("shortname"),
                "descr": installed.get("descr"),
                "version": installed.get("latest_version"),
                "nodes": {
                    str(node_id): {
                        "available": False,
                        "installed": True,
                        "installed_version": installed.get("installed_version"),
                        "latest_version": installed.get("latest_version"),
                        "update_available": bool(installed.get("update_available")),
                    }
                },
            }
    return {
        "nodes": [{"node_id": item["node_id"], "node_name": item["node_name"], "error": item["error"]}
                  for item in data],
        "packages": sorted(packages.values(), key=lambda p: p["name"].lower()),
    }


async def change_package(
    runtime: Any,
    nodes: list[Node],
    *,
    package_name: str | None = None,
    profile_id: str | None = None,
    remove: bool = False,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []

    async def one(node: Node) -> dict[str, Any]:
        package = (package_name or "").strip() or None
        try:
            async with pfsense_client(runtime, node) as client:
                if not package and profile_id:
                    if profile_id not in PROFILES:
                        raise ValueError(f"Неизвестный профиль: {profile_id}")
                    if remove:
                        installed = await client.get_packages()
                        found = find_installed_package(profile_id, installed)
                        if not found:
                            raise ValueError("Пакет профиля не установлен на узле")
                        package = str(found.get("name"))
                    else:
                        available = await client.get_available_packages()
                        package = resolve_available_package(profile_id, available)
                        if not package:
                            raise ValueError(
                                "Пакет для профиля не найден в репозитории pfSense этого узла"
                            )
                if not package:
                    raise ValueError("Не указан пакет")
                if remove:
                    await client.remove_package(package)
                else:
                    await client.install_package(package)
            return {
                "node_id": node.id,
                "node_name": node.name,
                "package": package,
                "ok": True,
                "error": None,
            }
        except (PfSenseError, ValueError) as exc:
            return {
                "node_id": node.id,
                "node_name": node.name,
                "package": package or "",
                "ok": False,
                "error": str(exc),
            }

    results = await asyncio.gather(*(one(node) for node in nodes))
    return list(results)


async def configure_profile(
    runtime: Any,
    db: AsyncSession,
    nodes: list[Node],
    *,
    profile_id: str,
    config: dict[str, Any] | None,
    ensure_installed: bool = True,
) -> list[dict[str, Any]]:
    profile = PROFILES.get(profile_id)
    if profile is None:
        raise ValueError(f"Неизвестный профиль пакета: {profile_id}")
    # Validate using the first node (hostname fallback differs per node, so re-validate in loop)
    if not nodes:
        raise ValueError("Не выбраны узлы")
    validate_profile_config(profile_id, config, nodes[0])
    results: list[dict[str, Any]] = []

    for node in nodes:
        normalized = validate_profile_config(profile_id, config, node)
        package_name = ""
        try:
            async with pfsense_client(runtime, node) as client:
                installed = await client.get_packages()
                found = find_installed_package(profile_id, installed)
                if found is None:
                    if not ensure_installed:
                        raise ValueError("Пакет не установлен на узле")
                    available = await client.get_available_packages()
                    candidate = resolve_available_package(profile_id, available)
                    if not candidate:
                        raise ValueError(
                            "Пакет профиля не найден в репозитории pfSense этого узла"
                        )
                    await client.install_package(candidate)
                    package_name = await _wait_until_installed(client, profile_id)
                else:
                    package_name = str(found.get("name"))
                values = profile_values(profile_id, normalized, node)
                await client.apply_package_config(
                    profile["config_key"],
                    values,
                    service=profile["service"],
                    message=f"configure {profile_id}",
                )
            status = "applied"
            error = None
        except (PfSenseError, ValueError) as exc:
            status = "error"
            error = str(exc)
            if not package_name:
                package_name = (
                    str(
                        (
                            await _lookup_installed_name(runtime, node, profile_id)
                        )
                        or ""
                    )
                )
        existing = (
            await db.execute(
                select(PackageConfig).where(
                    PackageConfig.node_id == node.id,
                    PackageConfig.profile_id == profile_id,
                )
            )
        ).scalars().first()
        if existing is None:
            existing = PackageConfig(node_id=node.id, profile_id=profile_id, package_name=package_name)
            db.add(existing)
        existing.package_name = package_name or existing.package_name or ""
        existing.config_enc = runtime.box.encrypt(json.dumps(normalized, ensure_ascii=False))
        existing.status = status
        existing.last_error = error
        existing.applied_at = utcnow() if status == "applied" else existing.applied_at
        await db.commit()
        results.append(
            {
                "node_id": node.id,
                "node_name": node.name,
                "package": package_name,
                "ok": status == "applied",
                "error": error,
                "config": normalized,
            }
        )
    return results


async def _lookup_installed_name(runtime: Any, node: Node, profile_id: str) -> str | None:
    try:
        async with pfsense_client(runtime, node) as client:
            found = find_installed_package(profile_id, await client.get_packages())
        return str(found.get("name")) if found else None
    except Exception:  # noqa: BLE001
        return None


async def list_deployments(runtime: Any, db: AsyncSession) -> list[dict[str, Any]]:
    rows = (
        await db.execute(
            select(PackageConfig, Node.name)
            .join(Node, Node.id == PackageConfig.node_id)
            .order_by(PackageConfig.node_id, PackageConfig.profile_id)
        )
    ).all()
    result = []
    for cfg, node_name in rows:
        try:
            config = json.loads(runtime.box.decrypt(cfg.config_enc))
        except Exception:  # noqa: BLE001
            config = {}
        result.append(
            {
                "id": cfg.id,
                "node_id": cfg.node_id,
                "node_name": node_name,
                "profile_id": cfg.profile_id,
                "package_name": cfg.package_name,
                "config": config,
                "status": cfg.status,
                "last_error": cfg.last_error,
                "applied_at": cfg.applied_at.isoformat() if cfg.applied_at else None,
                "updated_at": cfg.updated_at.isoformat() if cfg.updated_at else None,
            }
        )
    return result
