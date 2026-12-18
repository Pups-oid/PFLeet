from __future__ import annotations

import asyncio
import time

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import User
from ..security import (
    create_access_token,
    hash_password,
    verify_password,
)
from ..services.audit import log_audit
from ..services.serializers import serialize_user
from .deps import client_ip, get_current_user, get_db, get_runtime

router = APIRouter(prefix="/auth", tags=["auth"])

LOGIN_MAX_FAILED = 5
LOGIN_IP_MAX_FAILED = 50
LOGIN_WINDOW_SECONDS = 300
_failed_attempts: dict[str, list[float]] = {}
_failed_ip_attempts: dict[str, list[float]] = {}
_failed_lock = asyncio.Lock()
_last_rate_prune = 0.0


def _rate_key(request: Request, username: str) -> str:
    ip = client_ip(request) or "unknown"
    return f"{ip}:{username.lower()}"


def _rate_ip(request: Request) -> str:
    return client_ip(request) or "unknown"


def _prune_attempts(store: dict[str, list[float]], now: float) -> None:
    stale = [
        key
        for key, attempts in store.items()
        if not attempts or now - attempts[-1] >= LOGIN_WINDOW_SECONDS
    ]
    for key in stale:
        store.pop(key, None)


async def _check_rate_limit(request: Request, username: str) -> None:
    global _last_rate_prune
    key = _rate_key(request, username)
    ip = _rate_ip(request)
    now = time.monotonic()
    async with _failed_lock:
        if now - _last_rate_prune >= 60 or len(_failed_attempts) > 1000:
            _prune_attempts(_failed_attempts, now)
            _prune_attempts(_failed_ip_attempts, now)
            _last_rate_prune = now
        attempts = [
            ts for ts in _failed_attempts.get(key, []) if now - ts < LOGIN_WINDOW_SECONDS
        ]
        _failed_attempts[key] = attempts
        ip_attempts = [
            ts for ts in _failed_ip_attempts.get(ip, []) if now - ts < LOGIN_WINDOW_SECONDS
        ]
        _failed_ip_attempts[ip] = ip_attempts
        if len(attempts) >= LOGIN_MAX_FAILED or len(ip_attempts) >= LOGIN_IP_MAX_FAILED:
            raise HTTPException(
                status_code=429,
                detail="Слишком много неудачных попыток входа. Повторите позже.",
            )


async def _register_failed(request: Request, username: str) -> None:
    key = _rate_key(request, username)
    ip = _rate_ip(request)
    now = time.monotonic()
    async with _failed_lock:
        attempts = _failed_attempts.get(key, [])
        attempts.append(now)
        _failed_attempts[key] = attempts[-LOGIN_MAX_FAILED * 2 :]
        ip_attempts = _failed_ip_attempts.get(ip, [])
        ip_attempts.append(now)
        _failed_ip_attempts[ip] = ip_attempts[-LOGIN_IP_MAX_FAILED * 2 :]


async def _clear_failed(request: Request, username: str) -> None:
    key = _rate_key(request, username)
    async with _failed_lock:
        _failed_attempts.pop(key, None)


class LoginRequest(BaseModel):
    username: str
    password: str


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(min_length=8)


@router.post("/login")
async def login(
    payload: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> dict:
    runtime = get_runtime(request)
    await _check_rate_limit(request, payload.username)
    user = (
        await db.execute(select(User).where(User.username == payload.username))
    ).scalars().first()
    password_ok = False
    if user is not None and user.is_active:
        password_ok = await asyncio.to_thread(
            verify_password, payload.password, user.password_hash
        )
    if user is None or not user.is_active or not password_ok:
        await _register_failed(request, payload.username)
        await log_audit(
            db,
            username=payload.username[:64],
            action="auth.login_failed",
            ip_address=client_ip(request),
        )
        raise HTTPException(status_code=401, detail="Неверное имя пользователя или пароль")
    await _clear_failed(request, payload.username)
    token = create_access_token(
        user.id, user.username, user.role, user.password_hash, runtime.settings
    )
    await log_audit(
        db,
        username=user.username,
        action="auth.login",
        user_id=user.id,
        ip_address=client_ip(request),
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": serialize_user(user),
    }


@router.get("/me")
async def me(user: User = Depends(get_current_user)) -> dict:
    return serialize_user(user)


@router.post("/change-password")
async def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    if not await asyncio.to_thread(
        verify_password, payload.current_password, user.password_hash
    ):
        raise HTTPException(status_code=400, detail="Текущий пароль указан неверно")
    user.password_hash = await asyncio.to_thread(hash_password, payload.new_password)
    await db.commit()
    await log_audit(
        db,
        username=user.username,
        action="auth.change_password",
        user_id=user.id,
        ip_address=client_ip(request),
    )
    return {"ok": True}
