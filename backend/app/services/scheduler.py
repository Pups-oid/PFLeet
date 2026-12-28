from __future__ import annotations

import asyncio
import logging
import time
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select

from ..models import Backup, Node, utcnow
from ..pfsense import PfSenseError
from .backups import create_backup
from .monitor import refresh_all_nodes
from . import provisioning, verification

logger = logging.getLogger("pfleet.scheduler")


async def run_due_backups(runtime: Any) -> None:
    settings = runtime.settings
    async with runtime.session() as db:
        ids = (
            await db.execute(select(Node.id).where(Node.enabled.is_(True)))
        ).scalars().all()
    for node_id in ids:
        async with runtime.session() as db:
            node = await db.get(Node, node_id)
            if node is None or not node.enabled:
                continue
            interval = (
                node.backup_interval_hours
                if node.backup_interval_hours is not None
                else settings.backup_interval_hours
            )
            if not interval or interval <= 0:
                continue
            last = (
                await db.execute(
                    select(func.max(Backup.created_at)).where(Backup.node_id == node_id)
                )
            ).scalar_one_or_none()
            if last is not None and utcnow() - last < timedelta(hours=interval):
                continue
            try:
                async with runtime.node_lock(node_id):
                    await create_backup(runtime, db, node, source="scheduled")
            except PfSenseError as exc:
                logger.warning("Scheduled backup failed for %s: %s", node.name, exc)
            except Exception:  # noqa: BLE001
                logger.exception("Scheduled backup crashed for %s", node.name)


async def scheduler_loop(runtime: Any) -> None:
    settings = runtime.settings
    last_verification = 0.0
    while True:
        try:
            await refresh_all_nodes(runtime)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            logger.exception("Monitoring cycle failed")
        try:
            await run_due_backups(runtime)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            logger.exception("Backup cycle failed")
        try:
            await provisioning.expire_overdue_sessions(runtime)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            logger.exception("Provisioning rollback timer cycle failed")
        if time.monotonic() - last_verification >= max(30, settings.verification_interval_seconds):
            try:
                outcome = await verification.verify_all(runtime)
                logger.info(
                    "Verification cycle finished: checked=%s errors=%s",
                    outcome["checked"],
                    outcome["errors"],
                )
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                logger.exception("Verification cycle failed")
            last_verification = time.monotonic()
        await asyncio.sleep(max(5, settings.poll_interval_seconds))


def start_scheduler(runtime: Any) -> asyncio.Task:
    return asyncio.create_task(scheduler_loop(runtime), name="pfleet-scheduler")


async def stop_scheduler(task: asyncio.Task) -> None:
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
