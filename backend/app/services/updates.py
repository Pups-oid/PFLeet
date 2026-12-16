from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Node, utcnow
from ..pfsense import PfSenseError, pfsense_client
from .alerts import raise_alert, resolve_alert


async def fetch_updates(runtime: Any, node: Node) -> dict[str, Any]:
    async with pfsense_client(runtime, node) as client:
        version = await client.get_version()
        packages = await client.get_packages()
        try:
            available = await client.get_available_packages()
        except PfSenseError:
            available = []
    return {
        "version": version or {},
        "packages": packages or [],
        "available_packages": available or [],
    }


async def refresh_updates(runtime: Any, db: AsyncSession, node: Node) -> dict[str, Any]:
    data = await fetch_updates(runtime, node)
    version = data["version"]
    node.version_info = version
    node.pfsense_version = version.get("version") or node.pfsense_version
    node.packages = data["packages"]
    node.last_packages_at = utcnow()
    await db.commit()

    updatable = [
        str(p.get("name"))
        for p in node.packages
        if isinstance(p, dict) and p.get("update_available")
    ]
    if updatable:
        await raise_alert(
            runtime,
            db,
            node=node,
            type="updates_available",
            severity="info",
            title=f"Доступны обновления пакетов на {node.name}",
            message="Пакеты: " + ", ".join(updatable),
            dedup_key=f"updates_available:{node.id}",
        )
    else:
        await resolve_alert(runtime, db, node=node, dedup_key=f"updates_available:{node.id}")
    return data


async def install_package(runtime: Any, node: Node, name: str) -> Any:
    name = (name or "").strip()
    if not name:
        raise ValueError("Не указано имя пакета")
    async with pfsense_client(runtime, node) as client:
        return await client.install_package(name)


async def remove_package(runtime: Any, node: Node, name: str) -> Any:
    name = (name or "").strip()
    if not name:
        raise ValueError("Не указано имя пакета")
    async with pfsense_client(runtime, node) as client:
        return await client.remove_package(name)


async def trigger_system_update(runtime: Any, node: Node) -> Any:
    async with pfsense_client(runtime, node) as client:
        return await client.system_update()
