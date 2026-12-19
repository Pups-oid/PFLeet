from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import func, select

from ..models import Node, User
from ..security import hash_password, verify_password

logger = logging.getLogger("pfleet.seed")

_WEAK_PASSWORDS = ("admin", "change-me", "change_me", "password", "123456")
_DEMO_USERS = (("operator", "operator", "operator"), ("viewer", "viewer", "viewer"))


def _is_weak_password(password: str | None) -> bool:
    return not password or password.lower() in _WEAK_PASSWORDS


def _has_weak_hash(admin: User) -> bool:
    return any(verify_password(value, admin.password_hash) for value in _WEAK_PASSWORDS)


async def seed_initial_data(runtime: Any) -> None:
    settings = runtime.settings
    async with runtime.session() as db:
        admin = (
            await db.execute(select(User).where(User.username == settings.admin_username))
        ).scalars().first()
        if admin is None:
            if not settings.admin_password:
                raise RuntimeError("ADMIN_PASSWORD is empty; set a strong password in the environment")
            admin = User(
                username=settings.admin_username,
                password_hash=hash_password(settings.admin_password),
                role="admin",
                is_active=True,
            )
            db.add(admin)
            await db.commit()
            await db.refresh(admin)
            logger.info("Created initial administrator '%s'", settings.admin_username)
            if _is_weak_password(settings.admin_password):
                logger.warning(
                    "Initial administrator uses a weak/default password. "
                    "Set ADMIN_PASSWORD in production!"
                )
        else:
            changed = False
            if settings.admin_password_force_reset:
                if not settings.admin_password:
                    raise RuntimeError(
                        "ADMIN_PASSWORD_FORCE_RESET is set, but ADMIN_PASSWORD is empty"
                    )
                if not verify_password(settings.admin_password, admin.password_hash):
                    admin.password_hash = hash_password(settings.admin_password)
                    changed = True
                    logger.warning(
                        "Administrator password was reset from ADMIN_PASSWORD "
                        "(ADMIN_PASSWORD_FORCE_RESET=true)"
                    )
            elif _has_weak_hash(admin) and not _is_weak_password(settings.admin_password):
                # One-time migration: the database still has a built-in default
                # password, while the operator has now supplied a strong
                # ADMIN_PASSWORD. Never overwrite a password changed via the UI.
                admin.password_hash = hash_password(settings.admin_password)
                changed = True
                logger.warning(
                    "Administrator still had a default password; applied ADMIN_PASSWORD "
                    "from the environment"
                )
            if changed:
                await db.commit()
                await db.refresh(admin)

        is_production = settings.environment.lower() in ("production", "prod")
        if not settings.demo_mode and is_production and _has_weak_hash(admin):
            raise RuntimeError(
                "Refusing to start in production with a default administrator password. "
                "Set a strong ADMIN_PASSWORD in .env before the first start, or set "
                "ADMIN_PASSWORD (and ADMIN_PASSWORD_FORCE_RESET=true once) to rotate an "
                "existing database, or run the demo with DEMO_MODE=true."
            )

        if not settings.demo_mode:
            deactivated: list[str] = []
            for username, default_password, _role in _DEMO_USERS:
                demo_user = (
                    await db.execute(select(User).where(User.username == username))
                ).scalars().first()
                if (
                    demo_user is not None
                    and demo_user.is_active
                    and verify_password(default_password, demo_user.password_hash)
                ):
                    demo_user.is_active = False
                    deactivated.append(username)
            if deactivated:
                await db.commit()
                logger.warning(
                    "Deactivated built-in demo accounts with default passwords: %s",
                    ", ".join(deactivated),
                )
            return

    async with runtime.session() as db:
        for username, password, role in _DEMO_USERS:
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
