from __future__ import annotations

import difflib
import hashlib
import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Backup, Node
from ..pfsense import PfSenseError, pfsense_client
from .alerts import raise_alert, resolve_alert

logger = logging.getLogger("pfleet.backups")


def diff_texts(old: str, new: str, from_label: str, to_label: str) -> dict[str, Any]:
    old_lines = old.splitlines()
    new_lines = new.splitlines()
    diff_lines = list(
        difflib.unified_diff(
            old_lines, new_lines, fromfile=from_label, tofile=to_label, lineterm="", n=3
        )
    )
    added = sum(
        1 for line in diff_lines if line.startswith("+") and not line.startswith("+++")
    )
    removed = sum(
        1 for line in diff_lines if line.startswith("-") and not line.startswith("---")
    )
    return {
        "unified": "\n".join(diff_lines),
        "added": added,
        "removed": removed,
        "identical": old == new,
    }


def backup_xml(runtime: Any, backup: Backup) -> str:
    return runtime.box.decrypt(backup.content_enc)


async def fetch_config_xml(runtime: Any, node: Node) -> tuple[str, str]:
    """Fetch config.xml from a node. Returns (xml, method) where method is api|ssh."""
    transport = (node.backup_transport or "auto").lower()
    ssh_configured = bool(
        node.ssh_username and (node.ssh_password_enc or node.ssh_private_key_enc)
    )

    async def via_api() -> str:
        async with pfsense_client(runtime, node) as client:
            return await client.get_config_xml()

    async def via_ssh() -> str:
        from ..pfsense.ssh import fetch_config_xml_ssh

        return await fetch_config_xml_ssh(runtime, node)

    if transport == "ssh":
        return await via_ssh(), "ssh"
    if transport == "api":
        return await via_api(), "api"
    # auto: prefer the API, fall back to SSH when configured
    try:
        return await via_api(), "api"
    except PfSenseError as api_exc:
        if not ssh_configured:
            raise
        try:
            return await via_ssh(), "ssh"
        except PfSenseError as ssh_exc:
            raise PfSenseError(f"API: {api_exc}; SSH: {ssh_exc}") from ssh_exc


async def create_backup(
    runtime: Any,
    db: AsyncSession,
    node: Node,
    *,
    source: str = "manual",
    note: str | None = None,
) -> tuple[Backup, bool]:
    """Fetch config.xml from the node and store a new encrypted backup when changed."""
    try:
        xml, method = await fetch_config_xml(runtime, node)
        logger.info("Fetched config.xml for node %s via %s", node.name, method)
    except PfSenseError as exc:
        await raise_alert(
            runtime,
            db,
            node=node,
            type="backup_failed",
            severity="warning",
            title=f"Ошибка резервного копирования {node.name}",
            message=str(exc)[:1000],
            dedup_key=f"backup_failed:{node.id}",
        )
        raise

    xml_bytes = xml.encode("utf-8")
    sha = hashlib.sha256(xml_bytes).hexdigest()
    latest = (
        await db.execute(
            select(Backup)
            .where(Backup.node_id == node.id)
            .order_by(Backup.id.desc())
            .limit(1)
        )
    ).scalars().first()

    await resolve_alert(runtime, db, node=node, dedup_key=f"backup_failed:{node.id}")

    if latest is not None and latest.sha256 == sha:
        return latest, False

    backup = Backup(
        node_id=node.id,
        version=node.pfsense_version,
        size_bytes=len(xml_bytes),
        sha256=sha,
        content_enc=runtime.box.encrypt(xml),
        source=source,
        note=note,
    )
    db.add(backup)
    await db.commit()
    await db.refresh(backup)

    if latest is not None:
        try:
            old_xml = backup_xml(runtime, latest)
            diff = diff_texts(old_xml, xml, f"backup #{latest.id}", f"backup #{backup.id}")
            summary = f"Изменения относительно #{latest.id}: +{diff['added']} / -{diff['removed']} строк"
        except Exception:  # noqa: BLE001
            summary = f"Появилась новая версия конфигурации (#{backup.id})"
        await raise_alert(
            runtime,
            db,
            node=node,
            type="config_changed",
            severity="info",
            title=f"Конфигурация {node.name} изменилась",
            message=summary,
            dedup_key=f"config_changed:{node.id}:{backup.id}",
        )

    # Retention pruning
    retention = (
        node.backup_retention
        if node.backup_retention is not None
        else runtime.settings.backup_retention
    )
    if retention and retention > 0:
        old_ids = (
            await db.execute(
                select(Backup.id)
                .where(Backup.node_id == node.id)
                .order_by(Backup.id.desc())
                .offset(retention)
            )
        ).scalars().all()
        if old_ids:
            for backup_id in old_ids:
                old = await db.get(Backup, backup_id)
                if old is not None:
                    await db.delete(old)
            await db.commit()

    return backup, True


async def get_previous_backup_id(db: AsyncSession, backup: Backup) -> int | None:
    return (
        await db.execute(
            select(Backup.id)
            .where(Backup.node_id == backup.node_id, Backup.id < backup.id)
            .order_by(Backup.id.desc())
            .limit(1)
        )
    ).scalar_one_or_none()


async def compute_backup_diff(
    runtime: Any, db: AsyncSession, backup: Backup, against_id: int | None
) -> dict[str, Any]:
    base: Backup | None = None
    if against_id is not None:
        base = await db.get(Backup, against_id)
        if base is None or base.node_id != backup.node_id:
            raise ValueError("Базовая резервная копия не найдена для этого узла")
    else:
        base_id = await get_previous_backup_id(db, backup)
        if base_id is not None:
            base = await db.get(Backup, base_id)

    new_xml = backup_xml(runtime, backup)
    old_xml = backup_xml(runtime, base) if base is not None else ""
    result = diff_texts(
        old_xml,
        new_xml,
        from_label=f"backup #{base.id}" if base else "(нет предыдущей копии)",
        to_label=f"backup #{backup.id}",
    )
    result["base_id"] = base.id if base is not None else None
    return result
