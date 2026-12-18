from __future__ import annotations

import hmac
import ipaddress
from typing import Any, AsyncIterator, Callable

import jwt as pyjwt
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from ..database import Runtime
from ..models import User
from ..security import decode_access_token, password_version

bearer_scheme = HTTPBearer(auto_error=False)


def get_runtime(request: Request) -> Runtime:
    return request.app.state.runtime


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    runtime = get_runtime(request)
    async with runtime.session() as session:
        yield session


async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> User:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Требуется авторизация")
    try:
        payload = decode_access_token(credentials.credentials, get_runtime(request).settings)
        user_id = int(payload["sub"])
    except (pyjwt.PyJWTError, KeyError, TypeError, ValueError):
        raise HTTPException(status_code=401, detail="Недействительный или просроченный токен")
    user = await db.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(status_code=401, detail="Пользователь не найден или отключён")
    if not isinstance(payload.get("pv"), str) or not hmac.compare_digest(
        payload["pv"], password_version(user.password_hash)
    ):
        raise HTTPException(status_code=401, detail="Сессия устарела, войдите заново")
    return user


def require_roles(*roles: str) -> Callable[..., User]:
    async def dependency(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(status_code=403, detail="Недостаточно прав")
        return user

    return dependency


def client_ip(request: Request) -> str | None:
    # Only honour X-Forwarded-For when the immediate peer is a trusted proxy
    # (loopback/private networks by default: Caddy container, preview gateway).
    peer = request.client.host if request.client else None
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded and peer:
        try:
            peer_ip = ipaddress.ip_address(peer)
        except ValueError:
            peer_ip = None
        try:
            raw_proxies = get_runtime(request).settings.trusted_proxies
        except Exception:  # pragma: no cover - defensive for unusual request scopes
            raw_proxies = "127.0.0.1/32,::1/128"
        trusted = _trusted_proxy_networks(raw_proxies)
        if peer_ip is not None and any(peer_ip in net for net in trusted):
            first = forwarded.split(",")[0].strip()
            try:
                return str(ipaddress.ip_address(first))[:64]
            except ValueError:
                pass
    return peer[:64] if peer else None


_TRUSTED_PROXIES_CACHE: tuple[str, list[Any]] | None = None


def _trusted_proxy_networks(raw: str) -> list[Any]:
    global _TRUSTED_PROXIES_CACHE
    if not raw.strip():
        return []
    if _TRUSTED_PROXIES_CACHE is not None and _TRUSTED_PROXIES_CACHE[0] == raw:
        return _TRUSTED_PROXIES_CACHE[1]
    nets: list[Any] = []
    for item in raw.split(","):
        try:
            nets.append(ipaddress.ip_network(item.strip(), strict=False))
        except ValueError:
            continue
    _TRUSTED_PROXIES_CACHE = (raw, nets)
    return nets
