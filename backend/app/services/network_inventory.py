"""Read-only VLAN and static-route inventory with drift/conflict detection."""

from __future__ import annotations

import asyncio
import ipaddress
from collections import Counter
from typing import Any

from ..models import Node
from ..pfsense import PfSenseError, pfsense_client

SEVERITY_RANK = {"critical": 0, "warning": 1, "info": 2}


def _issue(
    code: str,
    severity: str,
    message: str,
    *,
    node: Node | None = None,
    **extra: Any,
) -> dict[str, Any]:
    return {
        "code": code,
        "severity": severity,
        "message": message,
        "node_id": node.id if node else None,
        "node_name": node.name if node else None,
        **extra,
    }


def _canonical(values: list[str]) -> str:
    cleaned = [v.strip() for v in values if v and v.strip()]
    if not cleaned:
        return ""
    counts = Counter(v.casefold() for v in cleaned)
    best = counts.most_common(1)[0][0]
    for value in cleaned:
        if value.casefold() == best:
            return value
    return cleaned[0]


async def _fetch_vlans(runtime: Any, node: Node) -> dict[str, Any]:
    try:
        async with pfsense_client(runtime, node) as client:
            vlans, interfaces = await asyncio.gather(
                client.get_vlans(), client.get_interfaces(), return_exceptions=True
            )
        if isinstance(vlans, Exception):
            raise PfSenseError(str(vlans))
        return {
            "node": node,
            "ok": True,
            "error": None,
            "vlans": [v for v in (vlans or []) if isinstance(v, dict)],
            "interfaces": [] if isinstance(interfaces, Exception) else interfaces or [],
        }
    except PfSenseError as exc:
        return {
            "node": node,
            "ok": False,
            "error": str(exc),
            "vlans": [],
            "interfaces": [],
        }


async def vlan_inventory(runtime: Any, nodes: list[Node]) -> dict[str, Any]:
    raw = await asyncio.gather(*(_fetch_vlans(runtime, n) for n in nodes))
    node_reports: list[dict[str, Any]] = []
    all_issues: list[dict[str, Any]] = []
    by_tag: dict[int, list[dict[str, Any]]] = {}
    ok_nodes: list[Node] = []

    for item in raw:
        node: Node = item["node"]
        node_issues: list[dict[str, Any]] = []
        vlans = item["vlans"]
        if not item["ok"]:
            node_issues.append(
                _issue("vlan_data_unavailable", "warning", f"Не удалось получить VLAN: {item['error']}", node=node)
            )
        else:
            ok_nodes.append(node)
            parents = {
                str(iface.get("hwif") or "") for iface in item["interfaces"]
            } | {str(iface.get("name") or "") for iface in item["interfaces"]}
            pair_counts = Counter(
                (str(v.get("if") or ""), v.get("tag")) for v in vlans
            )
            reported_dups: set[tuple[str, Any]] = set()
            for vlan in vlans:
                parent = str(vlan.get("if") or "")
                tag = vlan.get("tag")
                descr = str(vlan.get("descr") or "").strip()
                try:
                    tag_int = int(tag)
                except (TypeError, ValueError):
                    tag_int = -1
                if tag_int < 1 or tag_int > 4094:
                    node_issues.append(
                        _issue(
                            "vlan_tag_invalid", "warning",
                            f"VLAN {descr or parent} имеет некорректный tag {tag!r} (допустимо 1–4094).",
                            node=node, tag=tag,
                        )
                    )
                if parent and parents and parent not in parents:
                    node_issues.append(
                        _issue(
                            "vlan_parent_missing", "warning",
                            f"VLAN {tag} использует отсутствующий родительский интерфейс {parent}.",
                            node=node, tag=tag,
                        )
                    )
                if not descr:
                    node_issues.append(
                        _issue(
                            "vlan_no_descr", "info",
                            f"VLAN {tag} на {parent} без описания.",
                            node=node, tag=tag,
                        )
                    )
                pair = (parent, tag)
                if pair_counts[pair] > 1 and pair not in reported_dups:
                    reported_dups.add(pair)
                    node_issues.append(
                        _issue(
                            "vlan_duplicate", "warning",
                            f"Дублирующийся VLAN: tag {tag} на {parent} встречается {pair_counts[pair]} раз.",
                            node=node, tag=tag,
                        )
                    )
                if tag_int >= 1:
                    by_tag.setdefault(tag_int, []).append(
                        {"node": node, "vlan": vlan, "descr": descr}
                    )
        all_issues.extend(node_issues)
        node_reports.append(
            {
                "node_id": node.id,
                "node_name": node.name,
                "ok": item["ok"],
                "error": item["error"],
                "vlans": vlans,
                "issues": node_issues,
            }
        )

    tags_payload: list[dict[str, Any]] = []
    for tag in sorted(by_tag):
        entries = by_tag[tag]
        expected = _canonical([e["descr"] for e in entries if e["descr"]])
        present_ids = {e["node"].id for e in entries}
        per_node: list[dict[str, Any]] = []
        mismatched_names: list[str] = []
        missing_names: list[str] = []
        for node in ok_nodes:
            match = next((e for e in entries if e["node"].id == node.id), None)
            if match is None:
                missing_names.append(node.name)
                per_node.append(
                    {"node_id": node.id, "node_name": node.name, "present": False}
                )
                continue
            vlan = match["vlan"]
            actual_descr = match["descr"]
            mismatch = bool(expected and actual_descr.casefold() != expected.casefold())
            if mismatch:
                mismatched_names.append(node.name)
                issue = _issue(
                    "vlan_descr_mismatch", "warning",
                    f"VLAN {tag}: описание «{actual_descr or '—'}» на {node.name} "
                    f"отличается от эталонного «{expected}».",
                    node=node, tag=tag,
                )
                all_issues.append(issue)
            per_node.append(
                {
                    "node_id": node.id,
                    "node_name": node.name,
                    "present": True,
                    "if": vlan.get("if"),
                    "vlanif": vlan.get("vlanif"),
                    "descr": actual_descr,
                    "mismatch": mismatch,
                }
            )
        if missing_names and len(ok_nodes) > 1:
            all_issues.append(
                _issue(
                    "vlan_not_on_all_nodes", "info",
                    f"VLAN {tag} отсутствует на узлах: {', '.join(missing_names)}.",
                    tag=tag,
                )
            )
        status = "warning" if mismatched_names else ("info" if missing_names else "ok")
        tags_payload.append(
            {
                "tag": tag,
                "expected_descr": expected,
                "nodes": per_node,
                "present_node_ids": sorted(present_ids),
                "missing_nodes": missing_names,
                "mismatched_nodes": mismatched_names,
                "status": status,
            }
        )

    all_issues.sort(key=lambda i: (SEVERITY_RANK.get(i["severity"], 9), i["code"]))
    for report in node_reports:
        report["issues"].sort(key=lambda i: (SEVERITY_RANK.get(i["severity"], 9), i["code"]))
    return {"nodes": node_reports, "tags": tags_payload, "issues": all_issues}


def _parse_network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        return None


async def _fetch_routes(runtime: Any, node: Node) -> dict[str, Any]:
    try:
        async with pfsense_client(runtime, node) as client:
            routes, gateways = await asyncio.gather(
                client.get_static_routes(), client.get_gateways(), return_exceptions=True
            )
        if isinstance(routes, Exception):
            raise PfSenseError(str(routes))
        return {
            "node": node,
            "ok": True,
            "error": None,
            "routes": [r for r in (routes or []) if isinstance(r, dict)],
            "gateways": [] if isinstance(gateways, Exception) else gateways or [],
        }
    except PfSenseError as exc:
        return {
            "node": node,
            "ok": False,
            "error": str(exc),
            "routes": [],
            "gateways": [],
        }


async def route_inventory(runtime: Any, nodes: list[Node]) -> dict[str, Any]:
    raw = await asyncio.gather(*(_fetch_routes(runtime, n) for n in nodes))
    node_reports: list[dict[str, Any]] = []
    all_issues: list[dict[str, Any]] = []
    by_network: dict[str, list[dict[str, Any]]] = {}
    ok_nodes: list[Node] = []

    for item in raw:
        node: Node = item["node"]
        node_issues: list[dict[str, Any]] = []
        routes = item["routes"]
        if not item["ok"]:
            node_issues.append(
                _issue("route_data_unavailable", "warning", f"Не удалось получить маршруты: {item['error']}", node=node)
            )
        else:
            ok_nodes.append(node)
            gateway_names = {
                str(gw.get("name")) for gw in item["gateways"] if gw.get("name")
            }
            network_counts = Counter(str(r.get("network") or "") for r in routes)
            parsed: list[tuple[dict[str, Any], Any]] = []
            for route in routes:
                network = str(route.get("network") or "").strip()
                gateway = str(route.get("gateway") or "").strip()
                descr = str(route.get("descr") or "").strip()
                net = _parse_network(network)
                parsed.append((route, net))
                if net is None:
                    node_issues.append(
                        _issue(
                            "route_invalid_network", "warning",
                            f"Статический маршрут с некорректной сетью {network!r}.",
                            node=node, network=network,
                        )
                    )
                if not gateway:
                    node_issues.append(
                        _issue(
                            "route_gateway_missing", "warning",
                            f"Маршрут {network} не имеет шлюза.",
                            node=node, network=network,
                        )
                    )
                else:
                    is_ip = True
                    try:
                        ipaddress.ip_address(gateway)
                    except ValueError:
                        is_ip = False
                    if not is_ip and gateway_names and gateway not in gateway_names:
                        node_issues.append(
                            _issue(
                                "route_gateway_unknown", "warning",
                                f"Маршрут {network} ссылается на неизвестный шлюз {gateway}.",
                                node=node, network=network,
                            )
                        )
                if network_counts[network] > 1:
                    node_issues.append(
                        _issue(
                            "route_duplicate", "warning",
                            f"Дублирующийся статический маршрут {network}.",
                            node=node, network=network,
                        )
                    )
                if route.get("disabled"):
                    node_issues.append(
                        _issue(
                            "route_disabled", "info",
                            f"Статический маршрут {network} отключён.",
                            node=node, network=network,
                        )
                    )
                if not descr:
                    node_issues.append(
                        _issue(
                            "route_no_descr", "info",
                            f"Маршрут {network} без описания.",
                            node=node, network=network,
                        )
                    )
                by_network.setdefault(network, []).append(
                    {"node": node, "route": route, "gateway": gateway, "descr": descr}
                )
            # Overlapping routes with different next hops
            for i in range(len(parsed)):
                route_a, net_a = parsed[i]
                if net_a is None:
                    continue
                for j in range(i + 1, len(parsed)):
                    route_b, net_b = parsed[j]
                    if net_b is None:
                        continue
                    gw_a = str(route_a.get("gateway") or "")
                    gw_b = str(route_b.get("gateway") or "")
                    if str(route_a.get("network")) == str(route_b.get("network")):
                        continue
                    if gw_a != gw_b and net_a.overlaps(net_b):
                        node_issues.append(
                            _issue(
                                "route_overlap", "warning",
                                f"Перекрывающиеся маршруты {route_a.get('network')} и "
                                f"{route_b.get('network')} с разными шлюзами ({gw_a} / {gw_b}).",
                                node=node, network=str(route_b.get("network")),
                            )
                        )
        all_issues.extend(node_issues)
        node_reports.append(
            {
                "node_id": node.id,
                "node_name": node.name,
                "ok": item["ok"],
                "error": item["error"],
                "routes": routes,
                "issues": node_issues,
            }
        )

    networks_payload: list[dict[str, Any]] = []
    for network in sorted(by_network):
        entries = by_network[network]
        expected = _canonical([e["gateway"] for e in entries if e["gateway"]])
        per_node: list[dict[str, Any]] = []
        missing_names: list[str] = []
        mismatched_names: list[str] = []
        for node in ok_nodes:
            match = next((e for e in entries if e["node"].id == node.id), None)
            if match is None:
                missing_names.append(node.name)
                per_node.append(
                    {"node_id": node.id, "node_name": node.name, "present": False}
                )
                continue
            actual_gateway = match["gateway"]
            mismatch = bool(expected and actual_gateway.casefold() != expected.casefold())
            if mismatch:
                mismatched_names.append(node.name)
                all_issues.append(
                    _issue(
                        "route_gateway_mismatch", "warning",
                        f"Маршрут {network}: шлюз {actual_gateway or '—'} на {node.name} "
                        f"отличается от эталонного {expected}.",
                        node=node, network=network,
                    )
                )
            per_node.append(
                {
                    "node_id": node.id,
                    "node_name": node.name,
                    "present": True,
                    "gateway": actual_gateway,
                    "descr": match["descr"],
                    "disabled": bool(match["route"].get("disabled")),
                    "mismatch": mismatch,
                }
            )
        if missing_names and len(ok_nodes) > 1:
            all_issues.append(
                _issue(
                    "route_not_on_all_nodes", "info",
                    f"Маршрут {network} отсутствует на узлах: {', '.join(missing_names)}.",
                    network=network,
                )
            )
        status = "warning" if mismatched_names else ("info" if missing_names else "ok")
        networks_payload.append(
            {
                "network": network,
                "expected_gateway": expected,
                "nodes": per_node,
                "missing_nodes": missing_names,
                "mismatched_nodes": mismatched_names,
                "status": status,
            }
        )

    all_issues.sort(key=lambda i: (SEVERITY_RANK.get(i["severity"], 9), i["code"]))
    for report in node_reports:
        report["issues"].sort(key=lambda i: (SEVERITY_RANK.get(i["severity"], 9), i["code"]))
    return {"nodes": node_reports, "networks": networks_payload, "issues": all_issues}
