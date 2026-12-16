from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import func, select

from ..models import Node, User
from ..security import hash_password

logger = logging.getLogger("pfleet.seed")


async def seed_initial_data(runtime: Any) -> None:
    settings = runtime.settings
    async with runtime.session() as db:
        admin = (
            await db.execute(select(User).where(User.username == settings.admin_username))
        ).scalars().first()
        if admin is None:
            db.add(
                User(
                    username=settings.admin_username,
                    password_hash=hash_password(settings.admin_password),
                    role="admin",
                    is_active=True,
                )
            )
            await db.commit()
            logger.info("Created initial administrator '%s'", settings.admin_username)
            if settings.admin_password in ("admin", "change-me"):
                logger.warning(
                    "Initial administrator uses the default password. "
                    "Set ADMIN_PASSWORD in production!"
                )

    if not settings.demo_mode:
        return

    async with runtime.session() as db:
        demo_users = [
            ("operator", "operator", "operator"),
            ("viewer", "viewer", "viewer"),
        ]
        for username, password, role in demo_users:
            existing = (
                await db.execute(select(User).where(User.username == username))
            ).scalars().first()
            if existing is None:
                db.add(
                    User(
                        username=username,
                        password_hash=hash_password(password),
                        role=role,
                        is_active=True,
                    )
                )
        await db.commit()

        node_count = (await db.execute(select(func.count(Node.id)))).scalar_one()
        if node_count == 0:
            db.add_all(
                [
                    Node(
                        name="DC1 Core Firewall",
                        base_url=settings.mock_pfsense_url,
                        description="Демонстрационный узел: центральный фаервол",
                        location="DC1, стойка A2",
                        tags=["datacenter", "core"],
                        api_key_enc=runtime.box.encrypt("mock-core-key"),
                        verify_tls=False,
                        enabled=True,
                    ),
                    Node(
                        name="Office Branch Firewall",
                        base_url=settings.mock_pfsense_url,
                        description="Демонстрационный узел: офисный филиал",
                        location="Офис, Москва",
                        tags=["branch", "office"],
                        api_key_enc=runtime.box.encrypt("mock-edge-key"),
                        verify_tls=False,
                        enabled=True,
                    ),
                ]
            )
            await db.commit()
            logger.info("Seeded demo nodes pointing to %s", settings.mock_pfsense_url)
