"""Firewall rule traffic statistics collected from pfSense filter logs.

pfREST exposes the raw ``/var/log/filter.log`` text (``/api/v2/status/logs/firewall``).
Each filterlog CSV record carries the rule tracker (field 4), action, interface,
protocol and packet length. We increment per-node/per-tracker counters from the
lines we have not processed yet (cursor = hash of the last consumed line).

Bytes are the sum of logged packet lengths, i.e. traffic of rules with logging
enabled. Rules with logging disabled have zero counts; the hygiene audit flags
such rules.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Node, RuleStat, utcnow
from ..pfsense import PfSenseError, pfsense_client
from .log_cursor import new_log_lines

logger = logging.getLogger("pfleet.rule_stats")

_CSV_RE = re.compile(r"filterlog\[\d+\]:\s*(.+)$")


def parse_filterlog_line(line: str) -> dict[str, Any] | None:
    """Parse one pfSense filterlog line. Returns None when the line is not rule traffic."""
    if not line:
        return None
    match = _CSV_RE.search(line)
    csv_part = match.group(1) if match else line.strip()
    if "," not in csv_part:
        return None
    fields = csv_part.split(",")
    ip_version = fields[8].strip()
    if ip_version == "6":
        # IPv6 records: ..., ipversion, class, flowlabel, hoplimit, protoid,
        # protoname, length, src, dst, [srcport, dstport]
        if len(fields) < 17:
            return None
        proto = fields[13]
        length_index = 14
        src_index, dst_index = 15, 16
        port_base = 17
    elif ip_version == "4":
        # IPv4 records: ..., ipversion, tos, ecn, ttl, id, offset, flags,
        # protoid, protoname, length, src, dst, [srcport, dstport]
        if len(fields) < 18:
            return None
        proto = fields[16]
        length_index = 17
        src_index, dst_index = 18, 19
        port_base = 20
    else:
        return None
    try:
        tracker = int(fields[3])
        length = int(float(fields[length_index] or 0))
    except (ValueError, TypeError, IndexError):
        return None
    if tracker <= 0:
        return None
    if proto in ("tcp", "udp", "tcp/udp"):
        sport = fields[port_base] if len(fields) > port_base else ""
        dport = fields[port_base + 1] if len(fields) > port_base + 1 else ""
    else:
        sport = dport = ""
    src = fields[src_index] if len(fields) > src_index else ""
    dst = fields[dst_index] if len(fields) > dst_index else ""
    return {
        "tracker": tracker,
        "action": fields[6],
        "interface": fields[4],
        "protocol": proto,
        "length": max(0, length),
        "src": src,
        "dst": dst,
        "src_port": sport,
        "dst_port": dport,
    }


async def _get_or_create_stat(
    db: AsyncSession, node_id: int, tracker: int, descr: str = ""
) -> RuleStat:
    stat = (
        await db.execute(
            select(RuleStat).where(
                RuleStat.node_id == node_id, RuleStat.tracker == tracker
            )
        )
    ).scalars().first()
    if stat is None:
        stat = RuleStat(node_id=node_id, tracker=tracker, descr=descr[:255])
        db.add(stat)
    elif descr and stat.descr != descr:
        stat.descr = descr[:255]
    return stat


async def collect_rule_stats(
    runtime: Any,
    db: AsyncSession,
    node: Node,
    logs: list[str],
    rules: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    labels: dict[int, str] = {}
    if rules:
        for rule in rules:
            try:
                tracker = int(rule.get("tracker"))
            except (TypeError, ValueError):
                continue
            labels[tracker] = str(rule.get("descr") or "")
            await _get_or_create_stat(db, node.id, tracker, labels[tracker])

    new_lines = await new_log_lines(db, node.id, "firewall", logs)

    processed = 0
    added_hits = 0
    added_bytes = 0
    for line in new_lines:
        parsed = parse_filterlog_line(line)
        if parsed is None:
            continue
        processed += 1
        tracker = parsed["tracker"]
        stat = await _get_or_create_stat(db, node.id, tracker, labels.get(tracker, ""))
        stat.hits += 1
        stat.bytes_total += parsed["length"]
        stat.last_seen = utcnow()
        added_hits += 1
        added_bytes += parsed["length"]

    await db.commit()
    return {
        "processed": processed,
        "added_hits": added_hits,
        "added_bytes": added_bytes,
    }


async def fetch_node_rule_stats(runtime: Any, db: AsyncSession, node: Node) -> dict[str, Any]:
    """Live rules of a node enriched with stored counters."""
    try:
        async with pfsense_client(runtime, node) as client:
            rules, logs_data = await _gather_rules_and_logs(client)
    except PfSenseError as exc:
        logger.warning("Rule stats fetch failed for %s: %s", node.name, exc)
        return {"rules": [], "error": str(exc)}

    logs = [str(item.get("text") or "") for item in logs_data if isinstance(item, dict)]
    await collect_rule_stats(runtime, db, node, logs, rules)
    stored = {
        stat.tracker: stat
        for stat in (
            await db.execute(select(RuleStat).where(RuleStat.node_id == node.id))
        ).scalars().all()
    }
    result: list[dict[str, Any]] = []
    for rule in rules:
        try:
            tracker = int(rule.get("tracker"))
        except (TypeError, ValueError):
            continue
        stat = stored.get(tracker)
        result.append(
            {
                "id": rule.get("id"),
                "tracker": tracker,
                "descr": rule.get("descr") or "",
                "type": rule.get("type"),
                "interface": rule.get("interface") or [],
                "protocol": rule.get("protocol"),
                "source": rule.get("source"),
                "destination": rule.get("destination"),
                "destination_port": rule.get("destination_port"),
                "disabled": bool(rule.get("disabled")),
                "log": bool(rule.get("log")),
                "hits": stat.hits if stat else 0,
                "bytes": stat.bytes_total if stat else 0,
                "last_seen": stat.last_seen.isoformat() if stat and stat.last_seen else None,
            }
        )
    return {"rules": result, "error": None}


async def _gather_rules_and_logs(client: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    import asyncio

    rules, logs = await asyncio.gather(
        client.get_rules(), client.get_firewall_logs(500), return_exceptions=True
    )
    if isinstance(rules, Exception):
        if isinstance(rules, PfSenseError):
            raise rules
        raise PfSenseError(str(rules))
    if isinstance(logs, Exception):
        logs = []
    return rules or [], logs or []


def serialize_rule_stat(stat: RuleStat) -> dict[str, Any]:
    return {
        "tracker": stat.tracker,
        "descr": stat.descr,
        "hits": stat.hits,
        "bytes": stat.bytes_total,
        "last_seen": stat.last_seen.isoformat() if stat.last_seen else None,
    }
