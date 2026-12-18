from __future__ import annotations

import asyncio
import json
import logging
import smtplib
import ssl
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Alert, Node, NotificationChannel, utcnow
from .serializers import iso, merge_channel_config, public_channel_config, serialize_channel

logger = logging.getLogger("pfleet.alerts")

SEVERITY_ICONS = {"critical": "🔴", "warning": "🟠", "info": "🔵"}


def _alert_payload(event: str, alert: Alert | None, node: Node | None, title: str, message: str, severity: str) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "event": event,
        "sent_at": datetime.now(timezone.utc).isoformat(),
        "alert": None,
        "node": None,
    }
    if alert is not None:
        payload["alert"] = {
            "id": alert.id,
            "type": alert.type,
            "severity": alert.severity,
            "status": alert.status,
            "title": alert.title,
            "message": alert.message,
            "created_at": iso(alert.created_at),
            "resolved_at": iso(alert.resolved_at),
        }
    else:
        payload["alert"] = {
            "id": None,
            "type": "test",
            "severity": severity,
            "status": "test",
            "title": title,
            "message": message,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "resolved_at": None,
        }
    if node is not None:
        payload["node"] = {"id": node.id, "name": node.name, "base_url": node.base_url}
    return payload


def _text_from_payload(payload: dict[str, Any]) -> str:
    alert = payload.get("alert") or {}
    icon = SEVERITY_ICONS.get(str(alert.get("severity")), "•")
    node = payload.get("node") or {}
    lines = [
        f"{icon} Pfleet: {alert.get('title', '')}",
        str(alert.get("message") or ""),
    ]
    if node.get("name"):
        lines.append(f"Узел: {node['name']}")
    lines.append(f"Событие: {payload.get('event')} · {payload.get('sent_at')}")
    return "\n".join(line for line in lines if line)


def _send_email(config: dict[str, Any], subject: str, body: str) -> None:
    host = str(config.get("host") or "").strip()
    if not host:
        raise ValueError("Не указан SMTP-хост")
    port = int(config.get("port") or 25)
    username = str(config.get("username") or "")
    password = str(config.get("password") or "")
    from_addr = str(config.get("from_addr") or username or "pfleet@localhost")
    to_addrs = config.get("to_addrs") or []
    if isinstance(to_addrs, str):
        to_addrs = [a.strip() for a in to_addrs.split(",") if a.strip()]
    if not to_addrs:
        raise ValueError("Не указаны получатели (to_addrs)")
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = ", ".join(str(a) for a in to_addrs)
    msg.set_content(body)
    use_ssl = bool(config.get("use_ssl", False))
    use_tls = bool(config.get("use_tls", True)) and not use_ssl
    timeout = 10
    context = ssl.create_default_context()
    ca_file = str(config.get("tls_ca_file") or "").strip()
    if ca_file:
        context.load_verify_locations(cafile=ca_file)
    if config.get("tls_verify") is False:
        # Explicit opt-out for legacy self-signed SMTP relays.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    if use_ssl:
        with smtplib.SMTP_SSL(host, port, timeout=timeout, context=context) as smtp:
            if username:
                smtp.login(username, password)
            smtp.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=timeout) as smtp:
            if use_tls:
                smtp.starttls(context=context)
            if username:
                smtp.login(username, password)
            smtp.send_message(msg)


async def send_channel_message(
    channel_type: str, config: dict[str, Any], payload: dict[str, Any]
) -> tuple[bool, str | None]:
    """Deliver a notification payload via the given channel. Never raises."""
    try:
        if channel_type == "webhook":
            url = str(config.get("url") or "").strip()
            if not url.startswith(("http://", "https://")):
                return False, "Webhook: неверный URL"
            headers = config.get("headers") or {}
            if not isinstance(headers, dict):
                return False, "Webhook: headers должны быть объектом"
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(url, json=payload, headers={str(k): str(v) for k, v in headers.items()})
            if resp.status_code >= 400:
                return False, f"Webhook ответил HTTP {resp.status_code}"
            return True, None
        if channel_type == "telegram":
            token = str(config.get("bot_token") or "").strip()
            chat_id = str(config.get("chat_id") or "").strip()
            if not token or not chat_id:
                return False, "Telegram: не заданы bot_token или chat_id"
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    f"https://api.telegram.org/bot{token}/sendMessage",
                    json={"chat_id": chat_id, "text": _text_from_payload(payload), "disable_web_page_preview": True},
                )
            if resp.status_code >= 400:
                return False, f"Telegram ответил HTTP {resp.status_code}"
            return True, None
        if channel_type == "email":
            alert = payload.get("alert") or {}
            subject = f"[Pfleet] {alert.get('title', 'Уведомление')}"
            await asyncio.to_thread(_send_email, config, subject, _text_from_payload(payload))
            return True, None
        return False, f"Неизвестный тип канала: {channel_type}"
    except Exception as exc:  # noqa: BLE001 - notification must never crash the caller
        logger.warning("Notification delivery failed (%s): %s", channel_type, exc)
        return False, str(exc)


async def notify_alert(runtime: Any, db: AsyncSession, alert: Alert, event: str, node: Node | None) -> None:
    channels = (
        await db.execute(select(NotificationChannel).where(NotificationChannel.enabled.is_(True)))
    ).scalars().all()
    if not channels:
        return
    payload = _alert_payload(event, alert, node, alert.title, alert.message, alert.severity)
    errors: list[str] = []
    delivered = False
    for channel in channels:
        if event not in (channel.events or []):
            continue
        try:
            config = json.loads(runtime.box.decrypt(channel.config_enc))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{channel.name}: {exc}")
            continue
        ok, error = await send_channel_message(channel.type, config, payload)
        if ok:
            delivered = True
        else:
            errors.append(f"{channel.name}: {error}")
    if delivered:
        alert.notified_at = utcnow()
    alert.notification_error = "; ".join(errors)[:2000] if errors else None
    await db.commit()


async def raise_alert(
    runtime: Any,
    db: AsyncSession,
    *,
    node: Node,
    type: str,
    severity: str,
    title: str,
    message: str,
    dedup_key: str,
) -> Alert:
    existing = (
        await db.execute(
            select(Alert).where(
                Alert.dedup_key == dedup_key, Alert.status == "active"
            )
        )
    ).scalars().first()
    if existing is not None:
        changed = False
        if existing.message != message:
            existing.message = message
            changed = True
        if existing.title != title:
            existing.title = title
            changed = True
        if existing.severity != severity:
            existing.severity = severity
            changed = True
        if changed:
            await db.commit()
        return existing
    alert = Alert(
        node_id=node.id,
        type=type,
        severity=severity,
        title=title,
        message=message,
        dedup_key=dedup_key,
        status="active",
    )
    db.add(alert)
    await db.commit()
    await db.refresh(alert)
    await notify_alert(runtime, db, alert, "alert.created", node)
    return alert


async def resolve_alert(
    runtime: Any,
    db: AsyncSession,
    *,
    node: Node,
    dedup_key: str,
) -> int:
    alerts = (
        await db.execute(
            select(Alert).where(
                Alert.node_id == node.id,
                Alert.dedup_key == dedup_key,
                Alert.status == "active",
            )
        )
    ).scalars().all()
    if not alerts:
        return 0
    now = utcnow()
    for alert in alerts:
        alert.status = "resolved"
        alert.resolved_at = now
    await db.commit()
    for alert in alerts:
        await notify_alert(runtime, db, alert, "alert.resolved", node)
    return len(alerts)


async def resolve_alert_by_id(runtime: Any, db: AsyncSession, alert: Alert, node: Node | None) -> None:
    alert.status = "resolved"
    alert.resolved_at = utcnow()
    await db.commit()
    await notify_alert(runtime, db, alert, "alert.resolved", node)


async def test_channel(runtime: Any, channel: NotificationChannel) -> tuple[bool, str | None]:
    config = json.loads(runtime.box.decrypt(channel.config_enc))
    payload = _alert_payload(
        "channel.test",
        None,
        None,
        "Тестовое уведомление Pfleet",
        f"Канал «{channel.name}» настроен корректно.",
        "info",
    )
    return await send_channel_message(channel.type, config, payload)


def channel_response(channel: NotificationChannel, runtime: Any) -> dict[str, Any]:
    try:
        config = json.loads(runtime.box.decrypt(channel.config_enc))
    except Exception:  # noqa: BLE001
        config = {}
    return serialize_channel(channel, config)


__all__ = [
    "channel_response",
    "merge_channel_config",
    "notify_alert",
    "public_channel_config",
    "raise_alert",
    "resolve_alert",
    "resolve_alert_by_id",
    "send_channel_message",
    "test_channel",
]
