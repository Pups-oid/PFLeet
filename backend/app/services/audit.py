from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from ..models import AuditLog


async def log_audit(
    db: AsyncSession,
    *,
    username: str,
    action: str,
    node_id: int | None = None,
    details: Any = None,
    ip_address: str | None = None,
    user_id: int | None = None,
) -> None:
    db.add(
        AuditLog(
            user_id=user_id,
            username=username,
            action=action,
            node_id=node_id,
            details=str(details)[:4000] if details is not None else None,
            ip_address=ip_address,
        )
    )
    await db.commit()
