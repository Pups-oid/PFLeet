from __future__ import annotations

import json
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import NotificationChannel, User
from ..services.alerts import channel_response, test_channel
from ..services.audit import log_audit
from ..services.serializers import merge_channel_config
from .deps import client_ip, get_db, get_runtime, require_roles

router = APIRouter(prefix="/channels", tags=["channels"])

ChannelType = Literal["webhook", "telegram", "email"]
ALLOWED_EVENTS = {"alert.created", "alert.resolved"}
DEFAULT_EVENTS = ["alert.created", "alert.resolved"]


class ChannelCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    type: ChannelType
    config: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True
    events: list[str] = Field(default_factory=lambda: list(DEFAULT_EVENTS))


class ChannelUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    type: ChannelType | None = None
    config: dict[str, Any] | None = None
    enabled: bool | None = None
    events: list[str] | None = None


def _validate_events(events: list[str] | None) -> list[str]:
    events = events or []
    invalid = [e for e in events if e not in ALLOWED_EVENTS]
    if invalid:
        raise HTTPException(
            status_code=400, detail=f"Недопустимые события: {', '.join(invalid)}"
        )
    return events


def _validate_config(channel_type: str, config: dict[str, Any]) -> None:
    if channel_type == "webhook":
        url = str(config.get("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            raise HTTPException(status_code=400, detail="Webhook: укажите URL (http/https)")
        headers = config.get("headers")
        if headers is not None and not isinstance(headers, dict):
            raise HTTPException(status_code=400, detail="Webhook: headers должен быть объектом")
    elif channel_type == "telegram":
        if not str(config.get("bot_token") or "").strip():
            raise HTTPException(status_code=400, detail="Telegram: не задан bot_token")
        if not str(config.get("chat_id") or "").strip():
            raise HTTPException(status_code=400, detail="Telegram: не задан chat_id")
    elif channel_type == "email":
        if not str(config.get("host") or "").strip():
            raise HTTPException(status_code=400, detail="Email: не задан SMTP host")
        to = config.get("to_addrs")
        if not to:
            raise HTTPException(status_code=400, detail="Email: не заданы получатели (to_addrs)")
    else:
        raise HTTPException(status_code=400, detail="Неизвестный тип канала")


@router.get("")
async def list_channels(
    request: Request,
    _: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    runtime = get_runtime(request)
    channels = (
        await db.execute(select(NotificationChannel).order_by(NotificationChannel.name))
    ).scalars().all()
    return [channel_response(channel, runtime) for channel in channels]


@router.post("")
async def create_channel(
    payload: ChannelCreate,
    request: Request,
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    runtime = get_runtime(request)
    _validate_config(payload.type, payload.config)
    events = _validate_events(payload.events)
    name = payload.name.strip()
    exists = (
        await db.execute(select(NotificationChannel).where(NotificationChannel.name == name))
    ).scalars().first()
    if exists is not None:
        raise HTTPException(status_code=409, detail="Канал с таким именем уже существует")
    channel = NotificationChannel(
        name=name,
        type=payload.type,
        config_enc=runtime.box.encrypt(json.dumps(payload.config, ensure_ascii=False)),
        enabled=payload.enabled,
        events=events,
    )
    db.add(channel)
    await db.commit()
    await db.refresh(channel)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="channel.create",
        details=f"{channel.name} ({channel.type})",
        ip_address=client_ip(request),
    )
    return channel_response(channel, runtime)


@router.patch("/{channel_id}")
async def update_channel(
    channel_id: int,
    payload: ChannelUpdate,
    request: Request,
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    runtime = get_runtime(request)
    channel = await db.get(NotificationChannel, channel_id)
    if channel is None:
        raise HTTPException(status_code=404, detail="Канал не найден")
    data = payload.model_dump(exclude_unset=True)
    if "name" in data and data["name"] is not None:
        name = data["name"].strip()
        clash = (
            await db.execute(
                select(NotificationChannel).where(
                    NotificationChannel.name == name, NotificationChannel.id != channel.id
                )
            )
        ).scalars().first()
        if clash is not None:
            raise HTTPException(status_code=409, detail="Канал с таким именем уже существует")
        channel.name = name
    new_type = data.get("type") or channel.type
    if data.get("config") is not None or new_type != channel.type:
        try:
            old_config = json.loads(runtime.box.decrypt(channel.config_enc))
        except Exception:  # noqa: BLE001
            old_config = {}
        if data.get("config") is None:
            if new_type != channel.type:
                raise HTTPException(
                    status_code=400, detail="При смене типа канала укажите новый config"
                )
            merged = old_config
        else:
            merged = merge_channel_config(new_type, old_config, data["config"] or {})
        _validate_config(new_type, merged)
        channel.type = new_type
        channel.config_enc = runtime.box.encrypt(json.dumps(merged, ensure_ascii=False))
    if "enabled" in data and data["enabled"] is not None:
        channel.enabled = data["enabled"]
    if "events" in data and data["events"] is not None:
        channel.events = _validate_events(data["events"])
    await db.commit()
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="channel.update",
        details=channel.name,
        ip_address=client_ip(request),
    )
    return channel_response(channel, runtime)


@router.delete("/{channel_id}")
async def delete_channel(
    channel_id: int,
    request: Request,
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    channel = await db.get(NotificationChannel, channel_id)
    if channel is None:
        raise HTTPException(status_code=404, detail="Канал не найден")
    name = channel.name
    await db.delete(channel)
    await db.commit()
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="channel.delete",
        details=name,
        ip_address=client_ip(request),
    )
    return {"ok": True}


@router.post("/{channel_id}/test")
async def test_channel_endpoint(
    channel_id: int,
    request: Request,
    current: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    runtime = get_runtime(request)
    channel = await db.get(NotificationChannel, channel_id)
    if channel is None:
        raise HTTPException(status_code=404, detail="Канал не найден")
    ok, error = await test_channel(runtime, channel)
    await log_audit(
        db,
        username=current.username,
        user_id=current.id,
        action="channel.test",
        details=f"{channel.name}: {'ok' if ok else error}",
        ip_address=client_ip(request),
    )
    return {"ok": ok, "error": error}
