"""Best-practice checks for pfSense nodes and their firewall configurations."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Backup, Node, utcnow
from ..pfsense import PfSenseError, pfsense_client
from ..pfsense.client import URL_ALIAS_TYPES

SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}
SEVERITY_SCORE = {"critical": 10, "warning": 3, "info": 1}
MGMT_PORTS = {"22", "23", "3389", "5900", "5901"}
BROAD_NETS = {"0.0.0.0/0", "::/0"}


def _finding(
    code: str,
    severity: str,
    title: str,
    message: str,
    recommendation: str,
    *,
    object_type: str = "node",
    object_id: Any = None,
    object_name: str | None = None,
) -> dict[str, Any]:
    return {
        "code": code,
        "severity": severity,
        "title": title,
        "message": message,
        "recommendation": recommendation,
        "object_type": object_type,
        "object_id": object_id,
        "object_name": object_name,
    }


def _ports(value: Any) -> set[str]:
    if value is None:
        return set()
    return {p.strip() for p in str(value).split(",") if p.strip()}


def _rule_key(rule: dict[str, Any]) -> tuple[Any, ...]:
    return (
        rule.get("type"),
        tuple(sorted(str(i).lower() for i in (rule.get("interface") or []))),
        str(rule.get("ipprotocol") or ""),
        str(rule.get("protocol") or ""),
        str(rule.get("source") or ""),
        str(rule.get("source_port") or ""),
        str(rule.get("destination") or ""),
        str(rule.get("destination_port") or ""),
    )


def analyze_firewall(
    rules: list[dict[str, Any]],
    aliases: list[dict[str, Any]],
    port_forwards: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    used_tokens: set[str] = set()
    duplicate_keys: dict[tuple[Any, ...], list[dict[str, Any]]] = {}

    for rule in rules:
        rid = rule.get("id")
        descr = str(rule.get("descr") or "").strip()
        label = descr or f"rule #{rid}"
        interfaces = [str(i).lower() for i in (rule.get("interface") or [])]
        source = str(rule.get("source") or "any")
        destination = str(rule.get("destination") or "any")
        source_port = str(rule.get("source_port") or "")
        destination_port = str(rule.get("destination_port") or "")
        for token in (source, destination, source_port, destination_port):
            for part in str(token).replace(",", " ").split():
                used_tokens.add(part.upper())
        duplicate_keys.setdefault(_rule_key(rule), []).append(rule)

        if not descr:
            findings.append(
                _finding(
                    "rule_no_description", "info",
                    "Правило без описания",
                    f"Правило #{rid} не имеет описания — его назначение трудно понять при аудите.",
                    "Добавьте понятное описание, назначение и владельца правила.",
                    object_type="rule", object_id=rid, object_name=label,
                )
            )
        if rule.get("disabled"):
            findings.append(
                _finding(
                    "rule_disabled", "info",
                    "Отключённое правило",
                    f"Правило #{rid} ({label}) отключено.",
                    "Удалите неиспользуемые правила или задокументируйте причину отключения.",
                    object_type="rule", object_id=rid, object_name=label,
                )
            )
        is_pass = str(rule.get("type") or "").lower() == "pass"
        if is_pass and not rule.get("disabled"):
            any_source = source.lower() == "any"
            any_dest = destination.lower() == "any"
            any_dport = (not destination_port) or destination_port.lower() == "any"
            if any_source and any_dest and any_dport:
                critical = "wan" in interfaces
                findings.append(
                    _finding(
                        "rule_allow_any", "critical" if critical else "warning",
                        "Правило разрешает любой трафик",
                        f"Правило #{rid} ({label}) разрешает трафик any → any"
                        + (" на WAN-интерфейсе." if critical else "."),
                        "Следуйте принципу минимальных привилегий: ограничьте источник, "
                        "назначение и порты, либо отключите такое правило.",
                        object_type="rule", object_id=rid, object_name=label,
                    )
                )
            if "wan" in interfaces and any_source:
                exposed = _ports(destination_port) & MGMT_PORTS
                if exposed:
                    findings.append(
                        _finding(
                            "rule_wan_management_exposed", "critical",
                            "Административный порт открыт из интернета",
                            f"Правило #{rid} ({label}) разрешает доступ с any на WAN к порту(ам) "
                            f"{', '.join(sorted(exposed))}.",
                            "Ограничьте источник доверенными сетями/VPN и используйте "
                            "многофакторную аутентификацию и смену стандартных портов.",
                            object_type="rule", object_id=rid, object_name=label,
                        )
                    )
            if not rule.get("log"):
                findings.append(
                    _finding(
                        "rule_without_logging", "info",
                        "Разрешающее правило без логирования",
                        f"Правило #{rid} ({label}) не логирует трафик — статистика по нему недоступна.",
                        "Включите логирование для разрешающих правил, "
                        "чтобы получать статистику срабатываний и трафика.",
                        object_type="rule", object_id=rid, object_name=label,
                    )
                )

    for key, duplicates in duplicate_keys.items():
        if len(duplicates) > 1:
            ids = ", ".join(f"#{r.get('id')}" for r in duplicates)
            findings.append(
                _finding(
                    "rule_duplicates", "warning",
                    "Дублирующиеся правила",
                    f"Обнаружены правила с одинаковыми параметрами: {ids}.",
                    "Удалите дубликаты — они усложняют поддержку и скрывают ошибки порядка правил.",
                    object_type="rule", object_id=duplicates[0].get("id"),
                    object_name=str(duplicates[0].get("descr") or ""),
                )
            )

    for alias in aliases:
        aid = alias.get("id")
        name = str(alias.get("name") or "")
        alias_type = str(alias.get("type") or "")
        addresses = [str(a) for a in (alias.get("address") or [])]
        if alias_type in URL_ALIAS_TYPES:
            url = str(alias.get("url") or (addresses[0] if addresses else "")).strip()
            if not url:
                findings.append(
                    _finding(
                        "alias_url_missing", "warning",
                        "URL-таблица без ссылки",
                        f"Алиас {name} (URL-таблица) не содержит URL.",
                        "Укажите URL-файл со списком адресов/портов.",
                        object_type="alias", object_id=aid, object_name=name,
                    )
                )
            elif url.lower().startswith("http://"):
                findings.append(
                    _finding(
                        "alias_url_insecure", "warning",
                        "URL-таблица загружается по HTTP",
                        f"Алиас {name} использует незащищённую ссылку {url}.",
                        "Используйте HTTPS-ссылку, иначе содержимое алиаса можно подменить.",
                        object_type="alias", object_id=aid, object_name=name,
                    )
                )
        else:
            if not addresses:
                findings.append(
                    _finding(
                        "alias_empty", "warning",
                        "Пустой алиас",
                        f"Алиас {name} не содержит адресов/портов.",
                        "Заполните алиас или удалите его; пустые алиасы могут неожиданно "
                        "менять поведение правил.",
                        object_type="alias", object_id=aid, object_name=name,
                    )
                )
            if any(addr.strip() in BROAD_NETS for addr in addresses):
                findings.append(
                    _finding(
                        "alias_too_broad", "warning",
                        "Слишком широкий алиас",
                        f"Алиас {name} содержит сеть {', '.join(BROAD_NETS)}.",
                        "Используйте конкретные сети/хосты вместо /0.",
                        object_type="alias", object_id=aid, object_name=name,
                    )
                )
        if name and name.upper() not in used_tokens:
            findings.append(
                _finding(
                    "alias_unused", "info",
                    "Неиспользуемый алиас",
                    f"Алиас {name} не используется ни в одном правиле или NAT.",
                    "Удалите неиспользуемые алиасы, чтобы упростить конфигурацию.",
                    object_type="alias", object_id=aid, object_name=name,
                )
            )

    for pf in port_forwards:
        pid = pf.get("id")
        descr = str(pf.get("descr") or "").strip()
        label = descr or f"port forward #{pid}"
        if pf.get("disabled"):
            findings.append(
                _finding(
                    "nat_disabled", "info",
                    "Отключённое NAT-правило",
                    f"Проброс портов #{pid} ({label}) отключён.",
                    "Удалите неиспользуемые NAT-правила.",
                    object_type="nat", object_id=pid, object_name=label,
                )
            )
            continue
        source = str(pf.get("source") or "any")
        if source.lower() == "any" and pf.get("destination_port"):
            findings.append(
                _finding(
                    "nat_open_to_any", "warning",
                    "Проброс портов открыт для всех источников",
                    f"NAT-правило #{pid} ({label}) публикует порт "
                    f"{pf.get('destination_port')} → {pf.get('target')}:{pf.get('local_port')} "
                    "для любого источника.",
                    "Ограничьте источник (source), включите логирование и "
                    "проверяйте, нужен ли публичный доступ.",
                    object_type="nat", object_id=pid, object_name=label,
                )
            )
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["code"]))
    return findings


async def analyze_node(runtime: Any, db: AsyncSession, node: Node) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    error: str | None = None
    try:
        async with pfsense_client(runtime, node) as client:
            rules, aliases, url_aliases, port_forwards = await asyncio.gather(
                client.get_rules(),
                client.get_aliases(),
                client.get_url_aliases(),
                client.get_port_forwards(),
                return_exceptions=True,
            )
        if isinstance(rules, Exception):
            raise PfSenseError(str(rules))
        findings.extend(
            analyze_firewall(
                rules or [],
                ([] if isinstance(aliases, Exception) else aliases or [])
                + ([] if isinstance(url_aliases, Exception) else url_aliases or []),
                [] if isinstance(port_forwards, Exception) else port_forwards or [],
            )
        )
    except PfSenseError as exc:
        error = str(exc)

    if node.status != "online":
        findings.append(
            _finding(
                "node_unreachable", "critical" if node.status == "offline" else "warning",
                "Узел недоступен",
                f"Статус узла: {node.status}." + (f" Ошибка: {node.last_error}" if node.last_error else ""),
                "Проверьте сетевую доступность, API-ключ и настройки TLS.",
            )
        )
    if not node.verify_tls:
        findings.append(
            _finding(
                "tls_verification_disabled", "warning",
                "Проверка TLS-сертификата отключена",
                "Pfleet не проверяет сертификат pfSense REST API — соединение уязвимо к MITM.",
                "Установите доверенный сертификат на pfSense и включите проверку TLS.",
            )
        )
    if node.pfsense_version:
        base = str((node.version_info or {}).get("base") or node.pfsense_version)
        try:
            major_minor = tuple(int(x) for x in base.split("-")[0].split(".")[:2])
            if major_minor and major_minor < (2, 7):
                findings.append(
                    _finding(
                        "pfsense_version_old", "warning",
                        "Устаревшая версия pfSense",
                        f"Версия {node.pfsense_version} ниже 2.7 — проверьте поддержку и обновления безопасности.",
                        "Обновите pfSense до поддерживаемой версии (после резервного копирования).",
                    )
                )
        except ValueError:
            pass
    updatable = sum(
        1 for p in (node.packages or []) if isinstance(p, dict) and p.get("update_available")
    )
    if updatable:
        findings.append(
            _finding(
                "package_updates_available", "info",
                "Доступны обновления пакетов",
                f"На узле {updatable} пакет(ов) с доступными обновлениями.",
                "Обновите пакеты после проверки списка изменений и резервного копирования.",
            )
        )
    last_backup = (
        await db.execute(select(func.max(Backup.created_at)).where(Backup.node_id == node.id))
    ).scalar_one_or_none()
    interval = node.backup_interval_hours if node.backup_interval_hours is not None else runtime.settings.backup_interval_hours
    if last_backup is None:
        findings.append(
            _finding(
                "no_backup", "warning",
                "Нет резервных копий конфигурации",
                "Для узла не создано ни одного бэкапа config.xml.",
                "Создайте бэкап и настройте расписание резервного копирования.",
            )
        )
    elif interval and utcnow() - last_backup > timedelta(hours=max(interval * 2, 24)):
        findings.append(
            _finding(
                "backup_stale", "warning",
                "Устаревшая резервная копия",
                f"Последний бэкап был {last_backup.isoformat()}; интервал — {interval} ч.",
                "Проверьте планировщик и транспорт бэкапов (API/SSH).",
            )
        )
    if error:
        findings.append(
            _finding(
                "firewall_data_unavailable", "warning",
                "Не удалось получить конфигурацию фаервола",
                error[:500],
                "Проверьте доступность pfREST API и привилегии API-ключа.",
            )
        )
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["code"]))
    counts = {"critical": 0, "warning": 0, "info": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return {
        "node_id": node.id,
        "node_name": node.name,
        "status": node.status,
        "error": error,
        "counts": counts,
        "findings": findings,
    }


async def analyze_all(runtime: Any, db: AsyncSession) -> dict[str, Any]:
    nodes = (
        await db.execute(select(Node).where(Node.enabled.is_(True)).order_by(Node.name))
    ).scalars().all()
    semaphore = asyncio.Semaphore(5)

    async def one(node: Node) -> dict[str, Any]:
        async with semaphore:
            # Each concurrent task needs its own AsyncSession; sharing the
            # request-scoped session across asyncio.gather is unsafe.
            async with runtime.session() as session:
                return await analyze_node(runtime, session, node)

    reports = await asyncio.gather(*(one(n) for n in nodes))
    totals = {"critical": 0, "warning": 0, "info": 0}
    for report in reports:
        for sev, count in report["counts"].items():
            totals[sev] = totals.get(sev, 0) + count
    return {
        "totals": totals,
        "score": max(0, 100 - sum(SEVERITY_SCORE[s] * c for s, c in totals.items())),
        "nodes": reports,
    }
