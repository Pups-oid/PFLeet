from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from ..models import Alert, AuditLog, Backup, Node, NotificationChannel, User

SECRET_KEYS = {
    "webhook": ["headers"],
    "telegram": ["bot_token"],
    "email": ["password"],
}
# Fields returned by pfREST status endpoints that must never leave Pfleet.
SENSITIVE_VPN_KEYS = {
    "preshared_key",
    "presharedkey",
    "private_key",
    "privatekey",
    "mgmt",
}


def sanitize_vpn_data(value: Any) -> Any:
    """Recursively strip VPN secrets from pfREST status payloads."""
    if isinstance(value, dict):
        return {
            key: sanitize_vpn_data(item)
            for key, item in value.items()
            if str(key).lower() not in SENSITIVE_VPN_KEYS
        }
    if isinstance(value, list):
        return [sanitize_vpn_data(item) for item in value]
    return value


def iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt is not None else None


def serialize_user(user: User) -> dict[str, Any]:
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": iso(user.created_at),
        "updated_at": iso(user.updated_at),
    }


def package_updates_count(node: Node) -> int:
    count = 0
    for pkg in node.packages or []:
        if isinstance(pkg, dict) and pkg.get("update_available"):
            count += 1
    return count


def serialize_node(
    node: Node,
    *,
    last_backup_at: datetime | None = None,
    active_alerts: int = 0,
) -> dict[str, Any]:
    return {
        "id": node.id,
        "name": node.name,
        "base_url": node.base_url,
        "description": node.description,
        "location": node.location,
        "tags": node.tags or [],
        "enabled": node.enabled,
        "verify_tls": node.verify_tls,
        "has_api_key": bool(node.api_key_enc),
        "status": node.status,
        "last_seen": iso(node.last_seen),
        "last_error": node.last_error,
        "pfsense_version": node.pfsense_version,
        "platform": node.platform,
        "serial": node.serial,
        "uptime": node.uptime,
        "cpu_usage": node.cpu_usage,
        "mem_usage": node.mem_usage,
        "disk_usage": node.disk_usage,
        "mbuf_usage": node.mbuf_usage,
        "swap_usage": node.swap_usage,
        "temp_c": node.temp_c,
        "cpu_count": node.cpu_count,
        "cpu_load_avg": node.cpu_load_avg or [],
        "backup_interval_hours": node.backup_interval_hours,
        "backup_retention": node.backup_retention,
        "backup_transport": node.backup_transport or "auto",
        "ssh_host": node.ssh_host,
        "ssh_port": node.ssh_port or 22,
        "ssh_username": node.ssh_username,
        "ssh_configured": bool(
            node.ssh_username and (node.ssh_password_enc or node.ssh_private_key_enc)
        ),
        "last_backup_at": iso(last_backup_at),
        "active_alerts": active_alerts,
        "package_updates": package_updates_count(node),
        "created_at": iso(node.created_at),
        "updated_at": iso(node.updated_at),
    }


def serialize_node_detail(
    node: Node,
    *,
    last_backup_at: datetime | None = None,
    active_alerts: int = 0,
) -> dict[str, Any]:
    data = serialize_node(
        node, last_backup_at=last_backup_at, active_alerts=active_alerts
    )
    data.update(
        {
            "system_status": node.system_status or {},
            "version_info": node.version_info or {},
            "interfaces": node.interfaces or [],
            "gateways": node.gateways or [],
            "services": node.services or [],
            "carp": node.carp or {},
            "vpn": sanitize_vpn_data(node.vpn or {}),
            "packages": node.packages or [],
            "last_packages_at": iso(node.last_packages_at),
            "last_vpn_at": iso(node.last_vpn_at),
        }
    )
    return data


def serialize_backup(
    backup: Backup,
    *,
    node_name: str | None = None,
    previous_id: int | None = None,
) -> dict[str, Any]:
    return {
        "id": backup.id,
        "node_id": backup.node_id,
        "node_name": node_name,
        "created_at": iso(backup.created_at),
        "version": backup.version,
        "size_bytes": backup.size_bytes,
        "sha256": backup.sha256,
        "source": backup.source,
        "note": backup.note,
        "previous_id": previous_id,
    }


def serialize_alert(alert: Alert, *, node_name: str | None = None) -> dict[str, Any]:
    return {
        "id": alert.id,
        "node_id": alert.node_id,
        "node_name": node_name,
        "type": alert.type,
        "severity": alert.severity,
        "title": alert.title,
        "message": alert.message,
        "status": alert.status,
        "created_at": iso(alert.created_at),
        "resolved_at": iso(alert.resolved_at),
        "notified_at": iso(alert.notified_at),
        "notification_error": alert.notification_error,
    }


def serialize_audit(entry: AuditLog) -> dict[str, Any]:
    return {
        "id": entry.id,
        "created_at": iso(entry.created_at),
        "username": entry.username,
        "action": entry.action,
        "node_id": entry.node_id,
        "details": entry.details,
        "ip_address": entry.ip_address,
    }


def channel_secret_keys(channel_type: str) -> list[str]:
    return SECRET_KEYS.get(channel_type, [])


def public_channel_config(channel_type: str, config: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in (config or {}).items():
        if key in channel_secret_keys(channel_type):
            continue
        result[key] = value
    return result


def serialize_channel(channel: NotificationChannel, config: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": channel.id,
        "name": channel.name,
        "type": channel.type,
        "enabled": channel.enabled,
        "events": channel.events or [],
        "config": public_channel_config(channel.type, config),
        "secrets_configured": [
            key for key in channel_secret_keys(channel.type) if (config or {}).get(key)
        ],
        "created_at": iso(channel.created_at),
        "updated_at": iso(channel.updated_at),
    }


def merge_channel_config(
    channel_type: str, old: dict[str, Any], new: dict[str, Any]
) -> dict[str, Any]:
    """Merge updated config while preserving secrets that were left blank."""
    merged = dict(new)
    for key in channel_secret_keys(channel_type):
        value = merged.get(key)
        if value in (None, "", {}, []):
            if key in (old or {}):
                merged[key] = old[key]
            else:
                merged.pop(key, None)
    return merged


def loads_or_empty(text: str) -> dict[str, Any]:
    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else {}
    except (ValueError, TypeError):
        return {}
