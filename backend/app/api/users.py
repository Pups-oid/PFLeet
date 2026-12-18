from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import User
from ..security import hash_password
from ..services.audit import log_audit
from ..services.serializers import serialize_user
from .deps import client_ip, get_db, require_roles

router = APIRouter(prefix="/users", tags=["users"])
ROLES = {"admin", "operator", "viewer"}


class UserCreate(BaseModel):
    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=8)
    email: str | None = None
    role: str = "viewer"
    is_active: bool = True


class UserUpdate(BaseModel):
    password: str | None = Field(default=None, min_length=8)
    email: str | None = None
    role: str | None = None
    is_active: bool | None = None


async def _active_admin_count(db: AsyncSession) -> int:
    return int(
        (
            await db.execute(
                select(func.count(User.id)).where(
                    User.role == "admin", User.is_active.is_(True)
                )
            )
        ).scalar_one()
    )


@router.get("")
async def list_users(
    _: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    users = (await db.execute(select(User).order_by(User.username))).scalars().all()
    return [serialize_user(u) for u in users]


@router.post("")
async def create_user(
    payload: UserCreate,
    request: Request,
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    if payload.role not in ROLES:
        raise HTTPException(status_code=400, detail="Недопустимая роль")
    exists = (
        await db.execute(select(User).where(User.username == payload.username))
    ).scalars().first()
    if exists is not None:
        raise HTTPException(status_code=409, detail="Пользователь с таким именем уже существует")
    user = User(
        username=payload.username,
        email=payload.email,
        password_hash=await asyncio.to_thread(hash_password, payload.password),
        role=payload.role,
        is_active=payload.is_active,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="user.create",
        details=f"{user.username} ({user.role})",
        ip_address=client_ip(request),
    )
    return serialize_user(user)


@router.patch("/{user_id}")
async def update_user(
    user_id: int,
    payload: UserUpdate,
    request: Request,
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    data = payload.model_dump(exclude_unset=True)
    if "role" in data:
        if data["role"] not in ROLES:
            raise HTTPException(status_code=400, detail="Недопустимая роль")
        if user.role == "admin" and data["role"] != "admin" and await _active_admin_count(db) <= 1:
            raise HTTPException(status_code=400, detail="Нельзя лишить прав последнего администратора")
        user.role = data["role"]
    if "is_active" in data:
        if current.id == user.id and data["is_active"] is False:
            raise HTTPException(status_code=400, detail="Нельзя отключить собственную учётную запись")
        if (
            user.role == "admin"
            and user.is_active
            and data["is_active"] is False
            and await _active_admin_count(db) <= 1
        ):
            raise HTTPException(status_code=400, detail="Нельзя отключить последнего администратора")
        user.is_active = data["is_active"]
    if "email" in data:
        user.email = data["email"]
    if data.get("password"):
        user.password_hash = await asyncio.to_thread(hash_password, data["password"])
    await db.commit()
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="user.update",
        details=f"{user.username}: {', '.join(k for k in data if k != 'password') or 'password'}",
        ip_address=client_ip(request),
    )
    return serialize_user(user)


@router.delete("/{user_id}")
async def delete_user(
    user_id: int,
    request: Request,
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    if user.id == current.id:
        raise HTTPException(status_code=400, detail="Нельзя удалить собственную учётную запись")
    if user.role == "admin" and user.is_active and await _active_admin_count(db) <= 1:
        raise HTTPException(status_code=400, detail="Нельзя удалить последнего администратора")
    username = user.username
    await db.delete(user)
    await db.commit()
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="user.delete",
        details=username,
        ip_address=client_ip(request),
    )
    return {"ok": True}
