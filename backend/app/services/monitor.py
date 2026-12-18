from __future__ import annotations

import asyncio
import logging
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Alert, MetricSample, Node, utcnow
from ..pfsense import PfSenseError, pfsense_client
from .alerts import raise_alert, resolve_alert
from .auth_logs import collect_auth_logs
from .rule_stats import collect_rule_stats
from .serializers import sanitize_vpn_data

logger = logging.getLogger("pfleet.monitor")

_VPN_KEYS = [
    "ipsec_sas",
    "openvpn_servers",
    "openvpn_clients",
    "wireguard_tunnels",
    "wireguard_peers",
]


def _num(value: Any) -> float | None:
    try:
        return float(value) if value is not None else None
    except (TypeError, ValueError):
        return None


async def _mark_offline(runtime: Any, db: AsyncSession, node: Node, error: str) -> None:
    node.status = "offline"
    node.last_error = error[:1000]
    await db.commit()
    await raise_alert(
        runtime,
        db,
        node=node,
        type="node_offline",
        severity="critical",
        title=f"Узел {node.name} недоступен",
        message=error[:1000],
        dedup_key=f"node_offline:{node.id}",
    )


async def refresh_node(runtime: Any, db: AsyncSession, node: Node) -> bool:
    """Poll a single pfSense node and update its snapshot, metrics and alerts."""
    prev_version = node.pfsense_version
    try:
        async with pfsense_client(runtime, node) as client:
            status = await client.get_system_status()
            version = await client.get_version()
            interfaces = await client.get_interfaces()
            optional = await asyncio.gather(
                client.get_gateways(),
                client.get_services(),
                client.get_carp(),
                client.get_packages(),
                client.get_ipsec_sas(),
                client.get_openvpn_servers(),
                client.get_openvpn_clients(),
                client.get_wireguard_tunnels(),
                client.get_wireguard_peers(),
                client.get_rules(),
                client.get_firewall_logs(500),
                client.get_auth_logs(500),
                return_exceptions=True,
            )
    except PfSenseError as exc:
        await _mark_offline(runtime, db, node, str(exc))
        return False
    except Exception as exc:  # noqa: BLE001
        logger.exception("Unexpected error while refreshing node %s", node.id)
        await _mark_offline(runtime, db, node, f"Внутренняя ошибка: {exc}")
        return False

    status = status if isinstance(status, dict) else {}
    version = version if isinstance(version, dict) else {}
    (
        gateways,
        services,
        carp,
        packages,
        ipsec_sas,
        ovpn_servers,
        ovpn_clients,
        wg_tunnels,
        wg_peers,
        rules_res,
        logs_res,
        auth_res,
    ) = optional

    if not isinstance(gateways, Exception):
        node.gateways = gateways or []
    if not isinstance(services, Exception):
        node.services = services or []
    if not isinstance(carp, Exception):
        node.carp = carp or {}
    if not isinstance(packages, Exception):
        node.packages = packages or []
        node.last_packages_at = utcnow()

    vpn_results = [ipsec_sas, ovpn_servers, ovpn_clients, wg_tunnels, wg_peers]
    prev_vpn = sanitize_vpn_data(node.vpn or {})
    vpn_data: dict[str, Any] = {}
    any_vpn_ok = False
    for key, result in zip(_VPN_KEYS, vpn_results):
        if isinstance(result, Exception):
            vpn_data[key] = prev_vpn.get(key, [])
        else:
            vpn_data[key] = sanitize_vpn_data(result or [])
            any_vpn_ok = True
    if any_vpn_ok:
        node.vpn = vpn_data
        node.last_vpn_at = utcnow()

    node.status = "online"
    node.last_seen = utcnow()
    node.last_error = None
    node.pfsense_version = version.get("version") or prev_version
    node.version_info = version
    node.system_status = status
    node.platform = status.get("platform")
    node.serial = status.get("serial")
    node.uptime = status.get("uptime")
    node.cpu_usage = _num(status.get("cpu_usage"))
    node.mem_usage = _num(status.get("mem_usage"))
    node.disk_usage = _num(status.get("disk_usage"))
    node.mbuf_usage = _num(status.get("mbuf_usage"))
    node.swap_usage = _num(status.get("swap_usage"))
    node.temp_c = _num(status.get("temp_c"))
    cpu_count = status.get("cpu_count")
    node.cpu_count = int(cpu_count) if isinstance(cpu_count, (int, float)) else None
    node.cpu_load_avg = status.get("cpu_load_avg") or []
    node.interfaces = interfaces if isinstance(interfaces, list) else []

    db.add(
        MetricSample(
            node_id=node.id,
            cpu_usage=node.cpu_usage,
            mem_usage=node.mem_usage,
            disk_usage=node.disk_usage,
            temp_c=node.temp_c,
        )
    )
    await db.commit()

    try:
        rules = None if isinstance(rules_res, Exception) else (rules_res or [])
        logs = (
            []
            if isinstance(logs_res, Exception)
            else [
                str(item.get("text") or "")
                for item in (logs_res or [])
                if isinstance(item, dict)
            ]
        )
        if rules is not None or logs:
            await collect_rule_stats(runtime, db, node, logs, rules)
    except Exception:  # noqa: BLE001
        logger.exception("Rule stats collection failed for node %s", node.id)

    try:
        auth_entries = [] if isinstance(auth_res, Exception) else (auth_res or [])
        auth_lines = [
            str(item.get("text") or "")
            for item in auth_entries
            if isinstance(item, dict)
        ]
        if auth_lines:
            await collect_auth_logs(runtime, db, node, auth_lines)
    except Exception:  # noqa: BLE001
        logger.exception("Auth log collection failed for node %s", node.id)

    await _evaluate_alerts(runtime, db, node, prev_version)
    return True


async def _evaluate_alerts(
    runtime: Any, db: AsyncSession, node: Node, prev_version: str | None
) -> None:
    # Node recovered from an outage
    await resolve_alert(runtime, db, node=node, dedup_key=f"node_offline:{node.id}")

    # Gateways
    online_gateways: set[str] = set()
    for gw in node.gateways or []:
        if not isinstance(gw, dict):
            continue
        name = str(gw.get("name") or "").strip()
        if not name:
            continue
        status = str(gw.get("status") or "").strip().lower()
        dedup = f"gateway_down:{node.id}:{name}"
        if status and status != "online":
            await raise_alert(
                runtime,
                db,
                node=node,
                type="gateway_down",
                severity="warning",
                title=f"Шлюз {name} недоступен на {node.name}",
                message=(
                    f"Статус: {status}; потери: {gw.get('loss')}%; "
                    f"задержка: {gw.get('delay')} мс"
                ),
                dedup_key=dedup,
            )
        else:
            online_gateways.add(name)
            await resolve_alert(runtime, db, node=node, dedup_key=dedup)
    # Resolve alerts for gateways that disappeared from the status output
    active_gw_alerts = (
        await db.execute(
            select(Alert).where(
                Alert.node_id == node.id,
                Alert.type == "gateway_down",
                Alert.status == "active",
            )
        )
    ).scalars().all()
    for alert in active_gw_alerts:
        parts = alert.dedup_key.split(":", 2)
        gw_name = parts[2] if len(parts) == 3 else ""
        if gw_name and gw_name not in online_gateways:
            await resolve_alert(runtime, db, node=node, dedup_key=alert.dedup_key)

    # Package updates
    updatable = [
        str(p.get("name"))
        for p in (node.packages or [])
        if isinstance(p, dict) and p.get("update_available")
    ]
    if updatable:
        await raise_alert(
            runtime,
            db,
            node=node,
            type="updates_available",
            severity="info",
            title=f"Доступны обновления пакетов на {node.name}",
            message="Пакеты: " + ", ".join(updatable),
            dedup_key=f"updates_available:{node.id}",
        )
    else:
        await resolve_alert(runtime, db, node=node, dedup_key=f"updates_available:{node.id}")

    # pfSense version change
    if prev_version and node.pfsense_version and prev_version != node.pfsense_version:
        await raise_alert(
            runtime,
            db,
            node=node,
            type="version_changed",
            severity="info",
            title=f"Версия pfSense изменена на {node.name}",
            message=f"{prev_version} → {node.pfsense_version}",
            dedup_key=f"version_changed:{node.id}:{node.pfsense_version}",
        )


async def refresh_all_nodes(runtime: Any) -> None:
    async with runtime.session() as db:
        ids = (
            await db.execute(select(Node.id).where(Node.enabled.is_(True)))
        ).scalars().all()
    semaphore = asyncio.Semaphore(5)

    async def one(node_id: int) -> None:
        async with semaphore:
            async with runtime.node_lock(node_id):
                async with runtime.session() as db:
                    node = await db.get(Node, node_id)
                    if node is None or not node.enabled:
                        return
                    try:
                        await refresh_node(runtime, db, node)
                    except Exception:  # noqa: BLE001
                        logger.exception("Refresh failed for node %s", node_id)

    await asyncio.gather(*(one(nid) for nid in ids))
    await prune_metrics(runtime)


async def prune_metrics(runtime: Any) -> None:
    cutoff = utcnow() - timedelta(days=max(1, runtime.settings.metrics_retention_days))
    async with runtime.session() as db:
        await db.execute(delete(MetricSample).where(MetricSample.timestamp < cutoff))
        await db.commit()
