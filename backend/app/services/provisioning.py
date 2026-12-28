"""Initial (bare) pfSense provisioning wizard.

The wizard brings a fresh pfSense install from bootstrap SSH access to a managed
Pfleet node: installs pfREST, creates an API key/automation user, rotates the
default admin password, configures node identity, interfaces, a management VLAN,
DHCP, selected baseline/central firewall rules, and runs an acceptance report.

Safety: before network/interface changes a rollback snapshot is stored encrypted.
After network changes are applied the session waits for an admin to confirm
connectivity; if confirmation does not arrive before the dead-man timer expires,
the snapshot is restored automatically (mock backend) and the created node is
removed. Real-pfSense rollback is best-effort and requires restoring config.xml.
"""

from __future__ import annotations

import base64
import copy
import ipaddress
import json
import logging
import re
import secrets
from datetime import timedelta
from typing import Any

import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import (
    CentralAlias,
    CentralRule,
    Node,
    ProvisioningSession,
    utcnow,
)
from ..pfsense.client import (
    PfSenseClient,
    PfSenseError,
    create_pfrest_api_key,
)
from . import central, firewall as fw
from . import verification

logger = logging.getLogger("pfleet.provisioning")

SERVICE_USERNAME = "pfleet-automation"
DEFAULT_BOOTSTRAP_PASSWORD = "pfsense"

STEP_DEFINITIONS: list[tuple[str, str]] = [
    ("preflight", "Подключение и обнаружение"),
    ("install_pfrest", "Установка pfREST"),
    ("api_access", "API-доступ и служебная учётная запись"),
    ("rotate_admin", "Смена пароля администратора"),
    ("identity", "Имя узла и hostname"),
    ("dns", "DNS самого pfSense (серверы и резолвер)"),
    ("interfaces", "Настройка IP на интерфейсах"),
    ("management_vlan", "Management VLAN"),
    ("dhcp", "Настройка DHCP-сервера"),
    ("firewall", "Раскатка правил и алиасов"),
    ("firewall_apply", "Применение фаервола"),
    ("acceptance", "Приёмка узла и отчёт"),
]

BUILTIN_RULES: list[dict[str, Any]] = [
    {
        "key": "allow_lan_icmp",
        "title": "Разрешить ICMP ping из LAN",
        "default": True,
        "spec": {
            "type": "pass",
            "interface": ["lan"],
            "ipprotocol": "inet",
            "protocol": "icmp",
            "source": "lan",
            "destination": "any",
            "descr": "Pfleet baseline: allow LAN ICMP",
            "log": False,
        },
    },
    {
        "key": "allow_lan_dns",
        "title": "Разрешить DNS из LAN (TCP/UDP 53)",
        "default": True,
        "spec": {
            "type": "pass",
            "interface": ["lan"],
            "ipprotocol": "inet",
            "protocol": "tcp/udp",
            "source": "lan",
            "destination": "any",
            "destination_port": "53",
            "descr": "Pfleet baseline: allow LAN DNS",
            "log": False,
        },
    },
    {
        "key": "block_wan_ssh",
        "title": "Заблокировать SSH (22) со стороны WAN",
        "default": False,
        "spec": {
            "type": "block",
            "interface": ["wan"],
            "ipprotocol": "inet",
            "protocol": "tcp",
            "source": "any",
            "destination": "any",
            "destination_port": "22",
            "descr": "Pfleet baseline: block WAN SSH",
            "log": True,
        },
    },
    {
        "key": "block_wan_web",
        "title": "Заблокировать WebGUI (443) со стороны WAN",
        "default": False,
        "spec": {
            "type": "block",
            "interface": ["wan"],
            "ipprotocol": "inet",
            "protocol": "tcp",
            "source": "any",
            "destination": "any",
            "destination_port": "443",
            "descr": "Pfleet baseline: block WAN WebGUI",
            "log": True,
        },
    },
]


# --------------------------------------------------------------------------- helpers


def _now() -> Any:
    return utcnow()


def _set_step(session: ProvisioningSession, key: str, status: str, message: str | None = None) -> None:
    steps = copy.deepcopy(session.steps or [])
    found = False
    now_iso = _now().isoformat()
    for step in steps:
        if step.get("key") == key:
            found = True
            step["status"] = status
            if message is not None:
                step["message"] = message[:1000]
            if status == "running":
                step["started_at"] = now_iso
            elif status in ("ok", "error", "skipped", "rolled_back"):
                step["finished_at"] = now_iso
    if not found:
        steps.append({"key": key, "status": status, "message": message or ""})
    session.steps = steps
    session.current_step = key
    session.updated_at = _now()


def _event(session: ProvisioningSession, message: str, level: str = "info") -> None:
    events = copy.deepcopy(session.events or [])
    events.append({"at": _now().isoformat(), "level": level, "message": message[:1000]})
    session.events = events[-300:]


def _init_steps() -> list[dict[str, Any]]:
    return [
        {"key": key, "title": title, "status": "pending", "message": "", "started_at": None, "finished_at": None}
        for key, title in STEP_DEFINITIONS
    ]


def _base_url(runtime: Any, session: ProvisioningSession) -> str:
    if session.mode == "mock":
        return str(runtime.settings.mock_pfsense_url).rstrip("/")
    if not session.pfrest_url:
        raise ValueError("Не указан URL pfREST (pfrest_url)")
    return session.pfrest_url.rstrip("/")


def _transport(runtime: Any, session: ProvisioningSession) -> httpx.AsyncBaseTransport | None:
    return runtime.http_transport if session.mode == "mock" else None


def _verify(session: ProvisioningSession) -> bool:
    if session.mode == "mock":
        return False
    return bool(session.verify_tls)


def _make_client(runtime: Any, session: ProvisioningSession, api_key: str | None = None) -> PfSenseClient:
    key = api_key
    if key is None and session.pfrest_api_key_enc:
        key = runtime.box.decrypt(session.pfrest_api_key_enc)
    if not key:
        raise ValueError("API-ключ pfREST ещё не создан")
    return PfSenseClient(
        _base_url(runtime, session),
        key,
        verify_tls=_verify(session),
        timeout=runtime.settings.pfsense_timeout_seconds,
        transport=_transport(runtime, session),
    )


async def _basic_ok(runtime: Any, session: ProvisioningSession, username: str, password: str) -> bool:
    url = _base_url(runtime, session) + "/api/v2/auth/jwt"
    try:
        async with httpx.AsyncClient(
            verify=_verify(session),
            timeout=runtime.settings.pfsense_timeout_seconds,
            transport=_transport(runtime, session),
            auth=(username, password),
        ) as http:
            resp = await http.post(url)
            return resp.status_code == 200
    except httpx.HTTPError:
        return False


async def _basic_post(
    runtime: Any, session: ProvisioningSession, username: str, password: str, path: str, payload: dict[str, Any]
) -> httpx.Response:
    url = _base_url(runtime, session) + "/api/v2" + path
    async with httpx.AsyncClient(
        verify=_verify(session),
        timeout=runtime.settings.pfsense_timeout_seconds,
        transport=_transport(runtime, session),
        auth=(username, password),
    ) as http:
        return await http.post(url, json=payload)


async def _mock_admin(runtime: Any, session: ProvisioningSession, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
    if not session.pfrest_api_key_enc:
        raise ValueError("Нет ключа mock-узла")
    key = runtime.box.decrypt(session.pfrest_api_key_enc)
    url = _base_url(runtime, session) + "/api/v2" + path
    async with httpx.AsyncClient(
        timeout=runtime.settings.pfsense_timeout_seconds,
        transport=runtime.http_transport,
        headers={"X-API-Key": key},
    ) as http:
        resp = await http.request(method, url, json=payload)
        if resp.status_code >= 400:
            raise PfSenseError(f"mock pfSense HTTP {resp.status_code}: {resp.text[:200]}")
        return resp.json().get("data")


def _norm_network(value: str) -> tuple[str, str]:
    """Return (ip, prefixlen) from CIDR like 10.0.0.1/24; raises ValueError."""
    try:
        iface = ipaddress.ip_interface(value.strip())
    except ValueError as exc:
        raise ValueError(f"Некорректный IP/CIDR: {value}") from exc
    if iface.version != 4:
        raise ValueError(f"Поддерживается только IPv4: {value}")
    return str(iface.ip), str(iface.network.prefixlen)


def _valid_hostname(name: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?", name))


def _slug_hostname(node_name: str) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "-", node_name.lower()).strip("-")
    slug = re.sub(r"-+", "-", slug)
    return (slug or "pfsense")[:63].strip("-") or "pfsense"


def _strong_password() -> str:
    return "Pf!" + secrets.token_urlsafe(15) + "9aA"


def serialize_session(session: ProvisioningSession, runtime: Any | None = None) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": session.id,
        "mode": session.mode,
        "node_name": session.node_name,
        "status": session.status,
        "current_step": session.current_step,
        "host": session.host,
        "ssh_port": session.ssh_port,
        "ssh_username": session.ssh_username,
        "pfrest_url": session.pfrest_url,
        "verify_tls": session.verify_tls,
        "ssh_host_fingerprint": session.ssh_host_fingerprint,
        "discovery": session.discovery or {},
        "config": session.config or {},
        "steps": session.steps or [],
        "events": session.events or [],
        "report": session.report,
        "last_error": session.last_error,
        "rollback_deadline": session.rollback_deadline.isoformat() if session.rollback_deadline else None,
        "rollback_seconds": session.rollback_seconds,
        "node_id": session.node_id,
        "backup_id": session.backup_id,
        "created_by": session.created_by,
        "created_at": session.created_at.isoformat() if session.created_at else None,
        "updated_at": session.updated_at.isoformat() if session.updated_at else None,
    }
    if runtime is not None:
        creds: dict[str, str] = {}
        for field, label in (
            ("admin_password_enc", "admin_password"),
            ("pfrest_api_key_enc", "pfrest_api_key"),
            ("service_password_enc", "service_password"),
        ):
            enc = getattr(session, field)
            if enc:
                try:
                    creds[label] = runtime.box.decrypt(enc)
                except Exception:  # noqa: BLE001
                    pass
        data["credentials"] = creds
    return data


# --------------------------------------------------------------------------- SSH (real pfSense bootstrap)


def _host_key_policy(asyncssh: Any, expected: str | None) -> Any:
    class Policy(asyncssh.SSHClient):
        def __init__(self) -> None:
            super().__init__()
            self.expected = expected
            self.seen: str | None = None
            self.mismatch = False

        def validate_host_public_key(self, host: str, addr: str, port: int, key: Any) -> bool:
            fp = key.get_fingerprint("sha256")
            self.seen = fp
            if self.expected is None:
                return True
            if str(fp) == str(self.expected):
                return True
            self.mismatch = True
            return False

    return Policy()


async def _ssh_run(runtime: Any, session: ProvisioningSession, command: str) -> tuple[int, str, str]:
    try:
        import asyncssh
    except ImportError as exc:  # pragma: no cover
        raise ValueError("SSH-недоступен: не установлен asyncssh") from exc
    if not session.host or not session.ssh_username:
        raise ValueError("Не указаны SSH-хост или пользователь")
    password = runtime.box.decrypt(session.ssh_password_enc) if session.ssh_password_enc else None
    if not password:
        raise ValueError("Для первичной инициализации нужен SSH-пароль bootstrap-пользователя")
    policies: list[Any] = []

    def factory() -> Any:
        p = _host_key_policy(asyncssh, session.ssh_host_fingerprint)
        policies.append(p)
        return p

    try:
        async with asyncssh.connect(
            host=session.host,
            port=int(session.ssh_port or 22),
            username=session.ssh_username,
            password=password,
            known_hosts=None,
            client_factory=factory,
            connect_timeout=15,
            login_timeout=15,
        ) as conn:
            result = await conn.run(command, check=False, timeout=180)
    except asyncssh.HostKeyNotVerifiable as exc:
        raise ValueError(f"SSH-ключ хоста изменился. Сбросьте fingerprint сессии или начните заново: {exc}") from exc
    except (asyncssh.Error, OSError, TimeoutError) as exc:
        raise ValueError(f"SSH ({session.host}:{session.ssh_port}): {exc}") from exc

    seen = next((p for p in reversed(policies) if p.seen), None)
    if seen is not None and session.ssh_host_fingerprint is None:
        session.ssh_host_fingerprint = seen.seen
    stdout = result.stdout
    stderr = result.stderr
    if isinstance(stdout, bytes):
        stdout = stdout.decode("utf-8", errors="replace")
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", errors="replace")
    return int(result.exit_status or 0), str(stdout), str(stderr)


# --------------------------------------------------------------------------- options & session lifecycle


def builtin_options() -> list[dict[str, Any]]:
    return [
        {
            "key": item["key"],
            "title": item["title"],
            "default": item["default"],
            "spec": item["spec"],
        }
        for item in BUILTIN_RULES
    ]


async def get_options(db: AsyncSession) -> dict[str, Any]:
    rules = (await db.execute(select(CentralRule).order_by(CentralRule.id))).scalars().all()
    aliases = (await db.execute(select(CentralAlias).order_by(CentralAlias.id))).scalars().all()
    return {
        "builtin_rules": builtin_options(),
        "central_rules": [
            {
                "id": r.id,
                "uid": r.uid,
                "name": r.name,
                "type": (r.spec or {}).get("type", "pass"),
                "default": True,
            }
            for r in rules
        ],
        "central_aliases": [
            {"id": a.id, "uid": a.uid, "name": a.name, "type": (a.spec or {}).get("type", ""), "default": True}
            for a in aliases
        ],
        "service_username": SERVICE_USERNAME,
        "default_rollback_seconds": 300,
    }


async def create_session(runtime: Any, db: AsyncSession, *, username: str, data: dict[str, Any]) -> ProvisioningSession:
    node_name = str(data.get("node_name") or "").strip()
    if not node_name:
        raise ValueError("Укажите имя узла")
    if len(node_name) > 128:
        raise ValueError("Имя узла слишком длинное (максимум 128 символов)")
    mode = str(data.get("mode") or "mock")
    if mode not in ("mock", "real"):
        raise ValueError("mode должен быть mock или real")
    existing_node = (
        await db.execute(select(Node).where(func.lower(Node.name) == node_name.lower()))
    ).scalars().first()
    if existing_node is not None:
        raise ValueError(f"Узел с именем '{node_name}' уже существует")
    active = (
        await db.execute(
            select(ProvisioningSession).where(
                func.lower(ProvisioningSession.node_name) == node_name.lower(),
                ProvisioningSession.status.notin_(("rolled_back", "failed", "completed")),
            )
        )
    ).scalars().first()
    if active is not None:
        raise ValueError(f"Уже есть активная сессия инициализации с именем '{node_name}'")

    rollback_seconds = int(data.get("rollback_seconds") or runtime.settings.provisioning_rollback_seconds)
    rollback_seconds = max(10, min(3600, rollback_seconds))
    session = ProvisioningSession(
        mode=mode,
        node_name=node_name,
        status="created",
        rollback_seconds=rollback_seconds,
        steps=_init_steps(),
        events=[],
        discovery={},
        config={},
        created_by=username,
        ssh_port=int(data.get("ssh_port") or 22),
        ssh_username=data.get("ssh_username") or ("admin" if mode == "real" else None),
        host=data.get("host") or None,
        pfrest_url=data.get("pfrest_url") or None,
        verify_tls=bool(data.get("verify_tls", False)),
        mock_target_key="mock-bare-key",
    )
    password = data.get("ssh_password")
    if password:
        session.ssh_password_enc = runtime.box.encrypt(str(password))
    db.add(session)
    await db.commit()
    await db.refresh(session)
    _event(session, f"Сессия создана: узел '{node_name}', режим {mode}", "info")
    await db.commit()
    return session


async def discover(runtime: Any, db: AsyncSession, session: ProvisioningSession) -> ProvisioningSession:
    if session.status not in ("created", "discovered", "failed"):
        raise ValueError(f"Обнаружение недоступно в статусе {session.status}")
    _set_step(session, "preflight", "running")
    await db.commit()
    try:
        if session.mode == "mock":
            # Reset the dedicated virtual bare firewall to a clean factory state.
            await _mock_reset(runtime, session)
            client = _make_client(runtime, session, api_key="mock-bare-key")
            try:
                status = await client.get_system_status()
                version = await client.get_version()
                interfaces = await client.get_interface_configs()
                packages = await client.get_packages()
                dhcp = await client.get_dhcp_servers()
                system_dns = await client.get_system_dns()
                dns_resolver = await client.get_dns_resolver_settings()
            finally:
                await client.aclose()
            discovery = {
                "platform": status.get("platform"),
                "serial": status.get("serial"),
                "version": version.get("version") or version.get("base"),
                "base_version": version.get("base"),
                "hostname": "pfsense",
                "domain": "home.arpa",
                "pfrest_installed": False,
                "interfaces": interfaces,
                "packages": packages,
                "dhcp_servers": dhcp,
                "system_dns": system_dns,
                "dns_resolver": dns_resolver,
                "serial_console": False,
            }
            session.pfrest_api_key_enc = runtime.box.encrypt("mock-bare-key")
            _event(session, f"Mock-узел сброшен в состояние «голый pfSense» ({discovery['version']})")
        else:
            rc, out, err = await _ssh_run(runtime, session, "cat /etc/version")
            if rc != 0:
                raise ValueError(f"Не удалось определить версию pfSense: {err or out}")
            version_text = (out or "").strip().splitlines()[0] if out.strip() else ""
            if not version_text:
                raise ValueError("Пустой ответ /etc/version")
            base = re.sub(r"-.*$", "", version_text)
            rc2, out2, _ = await _ssh_run(runtime, session, "pkg info -e pfSense-pkg-RESTAPI")
            pfrest_installed = rc2 == 0
            rc3, out3, _ = await _ssh_run(runtime, session, "ifconfig -l")
            ports = out3.split() if rc3 == 0 else []
            interfaces: list[dict[str, Any]] = []
            # If pfREST is already installed, try to read assigned interfaces via Basic API.
            if pfrest_installed and session.ssh_username and session.ssh_password_enc:
                try:
                    password = runtime.box.decrypt(session.ssh_password_enc)
                    async with httpx.AsyncClient(
                        verify=session.verify_tls, auth=(session.ssh_username, password), timeout=10
                    ) as http:
                        resp = await http.get(session.pfrest_url + "/api/v2/interfaces")
                        data = resp.json().get("data") if resp.status_code == 200 else None
                        if isinstance(data, list):
                            interfaces = data
                except Exception:  # noqa: BLE001
                    pass
            if not interfaces:
                for idx, port in enumerate(ports):
                    interfaces.append(
                        {
                            "id": idx,
                            "if": port,
                            "ifname": port,
                            "descr": "",
                            "enable": idx < 2,
                            "typev4": "none",
                            "ipaddr": "",
                            "subnet": "",
                            "gateway": "",
                        }
                    )
            discovery = {
                "platform": "pfSense",
                "serial": None,
                "version": version_text,
                "base_version": base,
                "hostname": session.host,
                "domain": "",
                "pfrest_installed": pfrest_installed,
                "interfaces": interfaces,
                "packages": [],
                "dhcp_servers": [],
                "ports": ports,
            }
            _event(session, f"SSH подключение успешно: pfSense {version_text}, pfREST {'установлен' if pfrest_installed else 'не установлен'}")
        session.discovery = discovery
        session.status = "discovered"
        session.last_error = None
        _set_step(session, "preflight", "ok", f"Найдено интерфейсов: {len(discovery.get('interfaces', []))}")
        await db.commit()
        return session
    except Exception as exc:  # noqa: BLE001
        session.last_error = str(exc)[:1000]
        session.status = "failed"
        _set_step(session, "preflight", "error", str(exc))
        _event(session, f"Ошибка обнаружения: {exc}", "error")
        await db.commit()
        raise


async def _mock_reset(runtime: Any, session: ProvisioningSession) -> None:
    url = str(runtime.settings.mock_pfsense_url).rstrip("/") + "/api/v2/mock/reset_bare"
    async with httpx.AsyncClient(
        timeout=runtime.settings.pfsense_timeout_seconds, transport=runtime.http_transport
    ) as http:
        resp = await http.post(url, headers={"X-API-Key": "mock-bare-key"})
        if resp.status_code >= 400:
            raise ValueError(f"Mock pfSense недоступен: HTTP {resp.status_code}")


# --------------------------------------------------------------------------- execution: phase 1


async def _run_step(session: ProvisioningSession, db: AsyncSession, key: str, fn: Any) -> None:
    _set_step(session, key, "running")
    await db.commit()
    try:
        message = await fn()
        _set_step(session, key, "ok", message or "")
        _event(session, f"{key}: {message}" if message else f"{key}: готово")
        await db.commit()
    except Exception as exc:  # noqa: BLE001
        _set_step(session, key, "error", str(exc))
        _event(session, f"{key}: ошибка — {exc}", "error")
        await db.commit()
        raise


async def _take_snapshot(runtime: Any, session: ProvisioningSession) -> None:
    if session.mode == "mock":
        snapshot = await _mock_admin(runtime, session, "GET", "/mock/snapshot")
        payload = {"kind": "mock_state", "state": snapshot}
    else:
        client = _make_client(runtime, session)
        try:
            xml = await client.get_config_xml()
        finally:
            await client.aclose()
        payload = {"kind": "config_xml", "config_xml": xml}
    session.rollback_snapshot_enc = runtime.box.encrypt(json.dumps(payload))


async def _step_install(runtime: Any, session: ProvisioningSession) -> str:
    if session.mode == "mock":
        client = _make_client(runtime, session, api_key="mock-bare-key")
        try:
            await client._post("/mock/install_pfrest", {})
        finally:
            await client.aclose()
        return "pfSense-pkg-RESTAPI установлен (mock 2.7.2)"
    if (session.discovery or {}).get("pfrest_installed"):
        return "pfREST уже установлен на узле"
    base = str((session.discovery or {}).get("base_version") or "").strip()
    if not re.fullmatch(r"[0-9]+(\.[0-9]+){1,2}", base):
        raise ValueError(f"Неподдерживаемый формат версии pfSense: {base}")
    url = f"https://github.com/pfrest/pfSense-pkg-RESTAPI/releases/latest/download/pfSense-{base}-pkg-RESTAPI.pkg"
    _event(session, f"Установка pfREST через SSH: {url}")
    rc, out, err = await _ssh_run(runtime, session, f"pkg-static add {url}")
    if rc != 0:
        raise ValueError(f"pkg-static add завершился с кодом {rc}: {(err or out)[-400:]}")
    # Wait until the API responds with the bootstrap credentials.
    password = runtime.box.decrypt(session.ssh_password_enc) if session.ssh_password_enc else ""
    for _ in range(20):
        if await _basic_ok(runtime, session, session.ssh_username or "admin", password):
            break
        import asyncio

        await asyncio.sleep(1.5)
    else:
        raise ValueError("pfREST установлен, но API не ответил с bootstrap-учётными данными")
    return f"pfSense-pkg-RESTAPI установлен ({base})"


async def _step_api_access(runtime: Any, session: ProvisioningSession) -> str:
    bootstrap_user = "admin" if session.mode == "mock" else (session.ssh_username or "admin")
    bootstrap_password = (
        DEFAULT_BOOTSTRAP_PASSWORD
        if session.mode == "mock"
        else (runtime.box.decrypt(session.ssh_password_enc) if session.ssh_password_enc else "")
    )
    if not bootstrap_password:
        raise ValueError("Нет bootstrap-пароля для создания API-доступа")
    base_url = _base_url(runtime, session)
    transport = _transport(runtime, session)
    service_password = _strong_password()
    # Create/update the dedicated automation user via Basic auth.
    if not await _basic_ok(runtime, session, bootstrap_user, bootstrap_password):
        raise ValueError("Bootstrap-учётные данные не подходят для API pfREST")
    resp = await _basic_post(
        runtime,
        session,
        bootstrap_user,
        bootstrap_password,
        "/user",
        {
            "name": SERVICE_USERNAME,
            "password": service_password,
            "descr": "Pfleet automation (provisioning wizard)",
            "priv": ["WebCfg - All pages"],
            "scope": "user",
        },
    )
    if resp.status_code not in (200, 201, 409):
        # Mock and real implementations may differ in error shape; report clearly.
        raise ValueError(f"Не удалось создать служебного пользователя pfREST (HTTP {resp.status_code}): {resp.text[:200]}")
    key = await create_pfrest_api_key(
        base_url,
        SERVICE_USERNAME,
        service_password,
        descr="Pfleet provisioning",
        verify_tls=_verify(session),
        timeout=runtime.settings.pfsense_timeout_seconds,
        transport=transport,
    )
    if not key:
        raise ValueError("pfREST не вернул API-ключ")
    old_key_enc = session.pfrest_api_key_enc
    session.pfrest_api_key_enc = runtime.box.encrypt(key)
    session.service_password_enc = runtime.box.encrypt(service_password)
    client = _make_client(runtime, session)
    try:
        status = await client.get_system_status()
        settings = await client.get_restapi_settings()
    except Exception:
        session.pfrest_api_key_enc = old_key_enc
        raise
    finally:
        await client.aclose()
    if not status:
        raise ValueError("API не ответил с созданным ключом")
    session.discovery = {
        **(session.discovery or {}),
        "pfrest_installed": True,
        "restapi_settings": settings,
    }
    return f"Служебный пользователь {SERVICE_USERNAME} создан, API-ключ проверен"


async def _step_rotate_admin(runtime: Any, session: ProvisioningSession) -> str:
    bootstrap_user = "admin" if session.mode == "mock" else (session.ssh_username or "admin")
    old_password = (
        DEFAULT_BOOTSTRAP_PASSWORD
        if session.mode == "mock"
        else (runtime.box.decrypt(session.ssh_password_enc) if session.ssh_password_enc else "")
    )
    new_password = _strong_password()
    client = _make_client(runtime, session)
    try:
        users = await client.get_users()
        admin = next((u for u in users if u.get("name") == bootstrap_user), None)
        if admin is None:
            raise ValueError(f"Учётная запись '{bootstrap_user}' не найдена на узле")
        await client.update_user(int(admin.get("id", 0)), {"password": new_password})
    finally:
        await client.aclose()
    session.admin_password_enc = runtime.box.encrypt(new_password)
    # Verify: old default password is rejected, new password works.
    if old_password and old_password == DEFAULT_BOOTSTRAP_PASSWORD and await _basic_ok(runtime, session, bootstrap_user, old_password):
        raise ValueError("После смены пароля старый пароль всё ещё принимается")
    if not await _basic_ok(runtime, session, bootstrap_user, new_password):
        raise ValueError("Новый пароль администратора не проходит проверку API")
    return "Пароль администратора заменён на сгенерированный сильный; старый не принимается"


async def _step_identity(runtime: Any, session: ProvisioningSession, db: AsyncSession, config: dict[str, Any]) -> str:
    hostname = str(config.get("pfsense_hostname") or _slug_hostname(session.node_name)).strip().lower()
    domain = str(config.get("domain") or (session.discovery or {}).get("domain") or "home.arpa").strip()
    if not _valid_hostname(hostname):
        raise ValueError(f"Некорректный hostname pfSense: {hostname}")
    if not domain or not re.fullmatch(r"[A-Za-z0-9.-]+", domain):
        raise ValueError(f"Некорректный домен: {domain}")
    client = _make_client(runtime, session)
    try:
        await client.update_hostname(hostname, domain)
    finally:
        await client.aclose()

    node = Node(
        name=session.node_name,
        base_url=_base_url(runtime, session),
        description="Инициализирован мастером Pfleet",
        tags=["provisioned"],
        api_key_enc=session.pfrest_api_key_enc,
        verify_tls=_verify(session),
        enabled=False,
        backup_transport="auto",
    )
    if session.mode == "real":
        node.ssh_host = session.host
        node.ssh_port = int(session.ssh_port or 22)
        node.ssh_username = session.ssh_username
        node.ssh_password_enc = session.ssh_password_enc
    disc = session.discovery or {}
    node.pfsense_version = disc.get("version")
    node.platform = disc.get("platform")
    node.serial = disc.get("serial")
    db.add(node)
    await db.flush()
    session.node_id = node.id
    session.discovery = {
        **disc,
        "hostname": hostname,
        "domain": domain,
        "node_id": node.id,
    }
    await db.commit()
    return f"Узел '{session.node_name}' создан (id {node.id}); pfSense hostname {hostname}.{domain}"


async def _step_dns(runtime: Any, session: ProvisioningSession, config: dict[str, Any]) -> str:
    dns_cfg = config.get("system_dns") or {}
    resolver_cfg = config.get("dns_resolver") or {}
    raw_servers = dns_cfg.get("dnsserver") or []
    if isinstance(raw_servers, str):
        raw_servers = [part.strip() for part in raw_servers.split(",")]
    servers: list[str] = []
    for value in raw_servers:
        text = str(value).strip()
        if not text:
            continue
        try:
            parsed = ipaddress.ip_address(text)
        except ValueError as exc:
            raise ValueError(f"Некорректный DNS-сервер pfSense: {text}") from exc
        normalized = str(parsed)
        if normalized not in servers:
            servers.append(normalized)
    if len(servers) > 10:
        raise ValueError("Слишком много DNS-серверов (максимум 10)")
    raw_mode = dns_cfg.get("dnslocalhost")
    mode = None if raw_mode in (None, "", "auto") else str(raw_mode)
    if mode not in (None, "local", "remote"):
        raise ValueError("dnslocalhost должен быть auto, local или remote")
    allow_override = bool(dns_cfg.get("dnsallowoverride", True))
    if mode == "remote" and not servers:
        raise ValueError("Для режима «только удалённые DNS» укажите хотя бы один DNS-сервер")
    resolver_enable = bool(resolver_cfg.get("enable", True))
    dnssec = bool(resolver_cfg.get("dnssec", True))
    forwarding = bool(resolver_cfg.get("forwarding", False))
    if forwarding and not servers:
        raise ValueError("Для режима forwarding DNS Resolver укажите DNS-серверы pfSense")
    system_payload = {
        "dnsallowoverride": allow_override,
        "dnslocalhost": mode,
        "dnsserver": servers,
    }
    resolver_payload = {
        "enable": resolver_enable,
        "dnssec": dnssec,
        "forwarding": forwarding,
    }
    client = _make_client(runtime, session)
    try:
        await client.update_system_dns(system_payload)
        await client.update_dns_resolver_settings(resolver_payload)
        if resolver_enable:
            await client.apply_dns_resolver()
        saved_dns = await client.get_system_dns()
        saved_resolver = await client.get_dns_resolver_settings()
        if list(saved_dns.get("dnsserver") or []) != servers or saved_dns.get("dnsallowoverride") != allow_override:
            raise ValueError("Настройки системных DNS не сохранились на узле")
        if saved_dns.get("dnslocalhost") != mode:
            raise ValueError("Поведение DNS (dnslocalhost) не сохранилось на узле")
        for key, expected in resolver_payload.items():
            if saved_resolver.get(key) != expected:
                raise ValueError(f"Настройка резолвера '{key}' не сохранилась на узле")
    finally:
        await client.aclose()
    session.discovery = {
        **(session.discovery or {}),
        "system_dns_after": saved_dns,
        "dns_resolver_after": saved_resolver,
    }
    mode_label = {"local": "только локальный резолвер", "remote": "только удалённые DNS"}.get(mode or "auto", "авто (локальный + резервные удалённые)")
    servers_label = ", ".join(servers) if servers else "не заданы"
    return (
        f"DNS pfSense: серверы {servers_label}; поведение — {mode_label}; "
        f"override DHCP={allow_override}; резолвер {'вкл' if resolver_enable else 'выкл'}"
        + (f", DNSSEC={'вкл' if dnssec else 'выкл'}, forwarding={'вкл' if forwarding else 'выкл'}" if resolver_enable else "")
    )


async def _step_interfaces(runtime: Any, session: ProvisioningSession, config: dict[str, Any]) -> str:
    desired_list = config.get("interfaces") or []
    # Validate everything before mutating anything.
    parsed: list[dict[str, Any]] = []
    for item in desired_list:
        name = str(item.get("interface") or "").strip()
        typ = str(item.get("type") or "none")
        if not name or typ == "none":
            continue
        entry: dict[str, Any] = {"interface": name, "type": typ}
        if typ == "static":
            ip, prefix = _norm_network(str(item.get("ip_cidr") or ""))
            if not ip:
                raise ValueError(f"Не указан IP для интерфейса {name}")
            entry.update({"ipaddr": ip, "subnet": prefix, "typev4": "static"})
            gateway = str(item.get("gateway") or "").strip()
            if gateway:
                ipaddress.ip_address(gateway)
                entry["gateway"] = gateway
            else:
                entry["gateway"] = ""
        elif typ == "dhcp":
            entry.update({"ipaddr": "", "subnet": "", "gateway": "", "typev4": "dhcp"})
        elif typ == "none":
            continue
        else:
            raise ValueError(f"Неизвестный тип адресации {typ} для {name}")
        if item.get("descr") is not None:
            entry["descr"] = str(item["descr"])[:255]
        entry["enable"] = True
        parsed.append(entry)
    if not parsed:
        return "IP интерфейсов не изменялись"
    client = _make_client(runtime, session)
    try:
        actual = await client.get_interface_configs()
        by_name = {str(c.get("if")): c for c in actual}
        changed: list[str] = []
        for entry in parsed:
            target = by_name.get(entry["interface"])
            if target is None:
                raise ValueError(f"Интерфейс '{entry['interface']}' не найден на узле")
            updates = {k: v for k, v in entry.items() if k != "interface"}
            current = {k: target.get(k) for k in updates}
            if current != updates:
                await client.update_interface_config(int(target.get("id", 0)), updates)
                changed.append(entry["interface"])
        if changed:
            await client.apply_interfaces()
        after = await client.get_interface_configs()
        session.discovery = {**(session.discovery or {}), "interfaces_after": after}
        return f"Настроены интерфейсы: {', '.join(changed)}" if changed else "Интерфейсы уже соответствовали настройкам"
    finally:
        await client.aclose()


async def _step_mgmt_vlan(runtime: Any, session: ProvisioningSession, config: dict[str, Any]) -> str:
    vlan = config.get("mgmt_vlan") or {}
    if not vlan.get("enabled"):
        return "Management VLAN не запрошен"
    parent = str(vlan.get("parent_if") or "").strip()
    if not parent:
        raise ValueError("Выберите интерфейс (parent), на котором создать management VLAN")
    try:
        tag = int(vlan.get("tag"))
    except (TypeError, ValueError):
        raise ValueError("Укажите VLAN tag (1–4094)")
    if not 1 <= tag <= 4094:
        raise ValueError("VLAN tag должен быть в диапазоне 1–4094")
    ip, prefix = _norm_network(str(vlan.get("ip_cidr") or ""))
    gateway = str(vlan.get("gateway") or "").strip()
    if gateway:
        ipaddress.ip_address(gateway)
    descr = str(vlan.get("descr") or "MGMT")[:255]
    client = _make_client(runtime, session)
    try:
        configs = await client.get_interface_configs()
        parent_cfg = next(
            (c for c in configs if str(c.get("ifname")) == parent or str(c.get("if")) == parent),
            None,
        )
        if parent_cfg is None:
            raise ValueError(f"Интерфейс-носитель '{parent}' не найден")
        parent_hwif = str(parent_cfg.get("ifname") or parent_cfg.get("if"))
        created = await client.create_vlan({"if": parent_hwif, "tag": tag, "descr": descr})
        vlanif = str(created.get("vlanif") or f"{parent_hwif}.{tag}")
        assigned_if = created.get("assigned_if")
        configs = await client.get_interface_configs()
        target = None
        if assigned_if:
            target = next((c for c in configs if c.get("if") == assigned_if), None)
        if target is None:
            target = next(
                (c for c in configs if c.get("ifname") == vlanif or c.get("descr") == descr),
                None,
            )
        if target is None:
            raise ValueError(
                f"VLAN {vlanif} создан, но не найден назначенный интерфейс для IP. "
                "Назначьте VLAN интерфейсу (optN) в pfSense и повторите шаг."
            )
        updates: dict[str, Any] = {
            "enable": True,
            "typev4": "static",
            "ipaddr": ip,
            "subnet": prefix,
            "gateway": gateway,
            "descr": descr,
        }
        await client.update_interface_config(int(target.get("id", 0)), updates)
        await client.apply_interfaces()
        after = await client.get_interface_configs()
        mgmt_if = str(target.get("if"))
        session.discovery = {
            **(session.discovery or {}),
            "interfaces_after": after,
            "mgmt_vlan": {"parent_if": parent_hwif, "tag": tag, "vlanif": vlanif, "interface": mgmt_if, "ip_cidr": f"{ip}/{prefix}", "descr": descr},
        }
        return f"Management VLAN {tag} на {parent_hwif} → {vlanif} ({mgmt_if}) с IP {ip}/{prefix}"
    finally:
        await client.aclose()


async def _step_dhcp(runtime: Any, session: ProvisioningSession, config: dict[str, Any]) -> str:
    dhcp = config.get("dhcp") or {}
    if not dhcp.get("enabled"):
        return "DHCP-сервер не настраивался"
    interface = str(dhcp.get("interface") or "lan").strip()
    range_from = str(dhcp.get("range_from") or "").strip()
    range_to = str(dhcp.get("range_to") or "").strip()
    gateway = str(dhcp.get("gateway") or "").strip()
    if not interface or not range_from or not range_to:
        raise ValueError("Для DHCP укажите интерфейс и диапазон адресов")
    start = ipaddress.ip_address(range_from)
    end = ipaddress.ip_address(range_to)
    if start.version != 4 or end.version != 4 or int(start) > int(end):
        raise ValueError("Некорректный диапазон DHCP (start должен быть меньше end)")
    if gateway:
        gw = ipaddress.ip_address(gateway)
        if gw not in ipaddress.ip_network(f"{range_from}/24", strict=False):
            raise ValueError("Шлюз DHCP должен находиться в той же подсети /24, что и диапазон")
    if start not in ipaddress.ip_network(f"{range_to}/24", strict=False):
        raise ValueError("Начало и конец диапазона DHCP должны быть в одной подсети /24")
    domain = str(dhcp.get("domain") or "").strip()
    dns = [str(x).strip() for x in (dhcp.get("dnsserver") or []) if str(x).strip()]
    for item in dns:
        ipaddress.ip_address(item)
    payload: dict[str, Any] = {
        "interface": interface,
        "enable": True,
        "range_from": range_from,
        "range_to": range_to,
        "gateway": gateway,
        "domain": domain,
        "dnsserver": dns,
        "defaultleasetime": int(dhcp.get("defaultleasetime") or 86400),
        "maxleasetime": int(dhcp.get("maxleasetime") or 86400),
    }
    client = _make_client(runtime, session)
    try:
        servers = await client.get_dhcp_servers()
        existing = next((s for s in servers if str(s.get("interface")) == interface), None)
        updates = {k: v for k, v in payload.items() if k != "interface"}
        if existing is not None:
            await client.update_dhcp_server(int(existing.get("id", 0)), updates)
            action = "обновлён"
        else:
            await client.create_dhcp_server(payload)
            action = "создан"
        await client.apply_dhcp_server()
        after = await client.get_dhcp_servers()
        saved = next((s for s in after if str(s.get("interface")) == interface), None)
        if saved is None:
            raise ValueError("DHCP-сервер не найден после сохранения")
        session.discovery = {**(session.discovery or {}), "dhcp_after": after}
        return f"DHCP-сервер на {interface} {action}: {range_from}–{range_to}, шлюз {gateway or '—'}"
    finally:
        await client.aclose()


async def execute(runtime: Any, db: AsyncSession, session: ProvisioningSession, config: dict[str, Any]) -> ProvisioningSession:
    if session.status != "discovered":
        raise ValueError(f"Запуск инициализации недоступен в статусе {session.status}")
    session.config = copy.deepcopy(config or {})
    session.status = "running"
    session.last_error = None
    await db.commit()
    try:
        await _run_step(session, db, "install_pfrest", lambda: _step_install(runtime, session))
        await _run_step(session, db, "api_access", lambda: _step_api_access(runtime, session))
        await _take_snapshot(runtime, session)
        await db.commit()
        _event(session, "Снимок для отката сохранён (зашифрован)")
        await db.commit()
        await _run_step(session, db, "rotate_admin", lambda: _step_rotate_admin(runtime, session))
        await _run_step(session, db, "identity", lambda: _step_identity(runtime, session, db, config))
        await _run_step(session, db, "dns", lambda: _step_dns(runtime, session, config))
        await _run_step(session, db, "interfaces", lambda: _step_interfaces(runtime, session, config))
        await _run_step(session, db, "management_vlan", lambda: _step_mgmt_vlan(runtime, session, config))
        await _run_step(session, db, "dhcp", lambda: _step_dhcp(runtime, session, config))
        deadline = _now() + timedelta(seconds=int(session.rollback_seconds or runtime.settings.provisioning_rollback_seconds))
        session.rollback_deadline = deadline
        session.status = "awaiting_confirm"
        session.current_step = "awaiting_confirm"
        _event(
            session,
            f"Сетевые настройки применены. Подтвердите доступность узла до {deadline.isoformat()}; "
            f"иначе через {session.rollback_seconds} с будет выполнен автоматический откат.",
            "warning",
        )
        await db.commit()
        return session
    except Exception as exc:  # noqa: BLE001
        session.last_error = str(exc)[:1000]
        _event(session, f"Инициализация остановлена: {exc}", "error")
        await db.commit()
        if session.rollback_snapshot_enc:
            await rollback(runtime, db, session, reason=f"Ошибка шага: {exc}")
        else:
            session.status = "failed"
            await db.commit()
        raise


# --------------------------------------------------------------------------- execution: phase 2 (after connectivity confirm)


async def _step_firewall(runtime: Any, db: AsyncSession, session: ProvisioningSession, config: dict[str, Any]) -> str:
    node = await db.get(Node, session.node_id) if session.node_id else None
    if node is None:
        raise ValueError("Узел не зарегистрирован в Pfleet")
    deployed_aliases = 0
    deployed_rules = 0
    failures: list[str] = []
    for alias_id in config.get("central_alias_ids") or []:
        alias = await db.get(CentralAlias, int(alias_id))
        if alias is None:
            failures.append(f"центральный алиас #{alias_id} не найден")
            continue
        results = await central.sync_alias(
            runtime, db, alias, [node], dry_run=False, apply=False, prior_node_ids=set()
        )
        if all(r.get("ok") for r in results):
            deployed_aliases += 1
        else:
            failures.extend(f"алиас {alias.name}: {r.get('error')}" for r in results if not r.get("ok"))
    for rule_id in config.get("central_rule_ids") or []:
        rule = await db.get(CentralRule, int(rule_id))
        if rule is None:
            failures.append(f"центральное правило #{rule_id} не найдено")
            continue
        results = await central.sync_rule(runtime, db, rule, [node], dry_run=False, apply=False)
        if all(r.get("ok") for r in results):
            deployed_rules += 1
        else:
            failures.extend(f"правило {rule.uid}: {r.get('error')}" for r in results if not r.get("ok"))
    await db.commit()
    if failures:
        raise ValueError("; ".join(failures)[:800])

    baseline = config.get("baseline_rules") or {}
    builtin_created = 0
    builtin_skipped = 0
    client = _make_client(runtime, session)
    try:
        existing = await client.get_rules()
        for item in BUILTIN_RULES:
            enabled = bool(baseline.get(item["key"], item["default"]))
            if not enabled:
                continue
            descr = item["spec"]["descr"]
            if any(str(r.get("descr") or "") == descr for r in existing):
                builtin_skipped += 1
                continue
            payload = fw.sanitize_rule_payload(copy.deepcopy(item["spec"]), for_create=True)
            await client.create_rule(payload)
            builtin_created += 1
    finally:
        await client.aclose()
    summary = (
        f"Алиасов: {deployed_aliases}, центральных правил: {deployed_rules}, "
        f"базовых правил создано: {builtin_created}"
        + (f", уже были: {builtin_skipped}" if builtin_skipped else "")
    )
    session.discovery = {
        **(session.discovery or {}),
        "firewall": {
            "central_aliases": deployed_aliases,
            "central_rules": deployed_rules,
            "builtin_created": builtin_created,
            "builtin_skipped": builtin_skipped,
        },
    }
    await db.commit()
    return summary


async def _step_apply(runtime: Any, db: AsyncSession, session: ProvisioningSession) -> str:
    node = await db.get(Node, session.node_id) if session.node_id else None
    if node is None:
        raise ValueError("Узел не зарегистрирован в Pfleet")
    result = await fw.apply_with_backup(runtime, db, node)
    applied = result.get("applied") or {}
    if isinstance(applied, dict) and applied.get("applied") is False:
        raise ValueError("pfSense сообщил, что изменения не применены")
    if result.get("backup_id"):
        session.backup_id = int(result["backup_id"])
    session.discovery = {
        **(session.discovery or {}),
        "apply": {"backup_id": result.get("backup_id"), "backup_created": result.get("backup_created")},
    }
    await db.commit()
    return "Изменения применены" + (" (pre-change бэкап создан)" if result.get("backup_id") else " (бэкап best-effort не создан)")


async def _acceptance(runtime: Any, db: AsyncSession, session: ProvisioningSession) -> str:
    checks: list[dict[str, Any]] = []

    def add(key: str, title: str, ok: bool, details: str = "", warn: bool = False) -> None:
        checks.append(
            {
                "key": key,
                "title": title,
                "status": "warn" if (warn and not ok) else ("pass" if ok else "fail"),
                "details": details[:600],
            }
        )

    config = session.config or {}
    node = await db.get(Node, session.node_id) if session.node_id else None
    add("node_registered", "Узел зарегистрирован в Pfleet", node is not None, f"node_id={session.node_id}")
    if node is None:
        report = {"overall": "failed", "passed": 0, "failed": 1, "warnings": 0, "checks": checks, "generated_at": _now().isoformat()}
        session.report = report
        return "Приёмка не пройдена: узел не зарегистрирован"

    client = _make_client(runtime, session)
    try:
        status = await client.get_system_status()
        version = await client.get_version()
        add("api", "pfREST API отвечает с ключом Pfleet", bool(status), f"{version.get('version') or version.get('base')}")
        packages = await client.get_packages()
        names = {str(p.get("name")) for p in packages}
        add("pfrest_package", "Пакет pfSense-pkg-RESTAPI установлен", "pfSense-pkg-RESTAPI" in names or session.mode == "mock", ", ".join(sorted(names))[:200])
        settings = await client.get_restapi_settings()
        add("restapi_settings", "pfREST включён", bool(settings.get("enabled", True)), f"auth_methods={settings.get('auth_methods')}")

        # Default admin password must no longer work.
        bootstrap_user = "admin" if session.mode == "mock" else (session.ssh_username or "admin")
        old_password = (
            DEFAULT_BOOTSTRAP_PASSWORD
            if session.mode == "mock"
            else (runtime.box.decrypt(session.ssh_password_enc) if session.ssh_password_enc else "")
        )
        old_works = await _basic_ok(runtime, session, bootstrap_user, old_password) if old_password else False
        add(
            "admin_password_rotated",
            "Стандартный пароль администратора больше не принимается",
            not old_works,
            "старый пароль отклонён" if not old_works else "старый пароль всё ещё действует",
        )
        new_admin = runtime.box.decrypt(session.admin_password_enc) if session.admin_password_enc else ""
        new_works = await _basic_ok(runtime, session, bootstrap_user, new_admin) if new_admin else False
        add("admin_password_works", "Новый пароль администратора работает", new_works, "вход по новому паролю выполнен" if new_works else "не удалось войти")

        hostname = await client.get_hostname()
        want_host = str(config.get("pfsense_hostname") or _slug_hostname(session.node_name)).lower()
        want_domain = str(config.get("domain") or "home.arpa")
        add(
            "identity",
            "Hostname и домен pfSense установлены",
            str(hostname.get("hostname", "")).lower() == want_host and str(hostname.get("domain", "")) == want_domain,
            f"{hostname.get('hostname')}.{hostname.get('domain')}",
        )

        # System DNS servers/behavior and DNS Resolver settings.
        saved_dns = await client.get_system_dns()
        dns_cfg = config.get("system_dns") or {}
        want_servers = [str(x).strip() for x in (dns_cfg.get("dnsserver") or []) if str(x).strip()]
        raw_want_mode = dns_cfg.get("dnslocalhost")
        want_mode = None if raw_want_mode in (None, "", "auto") else raw_want_mode
        want_override = bool(dns_cfg.get("dnsallowoverride", True))
        actual_servers = [str(x) for x in (saved_dns.get("dnsserver") or [])]
        dns_ok = (
            actual_servers == want_servers
            and saved_dns.get("dnslocalhost") == want_mode
            and bool(saved_dns.get("dnsallowoverride")) == want_override
        )
        add(
            "system_dns",
            "DNS-серверы и поведение DNS pfSense настроены",
            dns_ok,
            f"серверы={', '.join(actual_servers) or '—'}; режим={saved_dns.get('dnslocalhost') or 'auto'}; override={saved_dns.get('dnsallowoverride')}",
        )
        saved_resolver = await client.get_dns_resolver_settings()
        resolver_cfg = config.get("dns_resolver") or {}
        want_resolver = {
            "enable": bool(resolver_cfg.get("enable", True)),
            "dnssec": bool(resolver_cfg.get("dnssec", True)),
            "forwarding": bool(resolver_cfg.get("forwarding", False)),
        }
        resolver_problems = [
            f"{k}: {saved_resolver.get(k)} != {v}"
            for k, v in want_resolver.items()
            if saved_resolver.get(k) != v
        ]
        add(
            "dns_resolver",
            "DNS Resolver (Unbound) настроен",
            not resolver_problems,
            "; ".join(resolver_problems)
            or f"enable={want_resolver['enable']}, dnssec={want_resolver['dnssec']}, forwarding={want_resolver['forwarding']}",
        )

        ifaces = await client.get_interface_configs()
        iface_by_name = {str(c.get("if")): c for c in ifaces}
        desired_ifaces = [i for i in (config.get("interfaces") or []) if str(i.get("type") or "none") != "none"]
        iface_problems: list[str] = []
        for item in desired_ifaces:
            name = str(item.get("interface"))
            actual = iface_by_name.get(name)
            if actual is None:
                iface_problems.append(f"{name}: не найден")
                continue
            if item.get("type") == "static":
                ip, prefix = _norm_network(str(item.get("ip_cidr") or ""))
                if str(actual.get("ipaddr")) != ip or str(actual.get("subnet")) != prefix or str(actual.get("typev4")) != "static":
                    iface_problems.append(f"{name}: {actual.get('ipaddr')}/{actual.get('subnet')} != {ip}/{prefix}")
            elif item.get("type") == "dhcp" and str(actual.get("typev4")) != "dhcp":
                iface_problems.append(f"{name}: не DHCP")
        add("interfaces_ip", "IP-адреса на интерфейсах соответствуют заданию", not iface_problems, "; ".join(iface_problems) or f"проверено интерфейсов: {len(desired_ifaces)}")

        vlan_cfg = config.get("mgmt_vlan") or {}
        if vlan_cfg.get("enabled"):
            vlans = await client.get_vlans()
            tag = int(vlan_cfg.get("tag"))
            mgmt_info = (session.discovery or {}).get("mgmt_vlan") or {}
            mgmt_if = str(mgmt_info.get("interface") or "")
            mgmt_cfg = iface_by_name.get(mgmt_if)
            ip, prefix = _norm_network(str(vlan_cfg.get("ip_cidr") or ""))
            vlan_ok = any(int(v.get("tag", -1)) == tag for v in vlans)
            ip_ok = bool(mgmt_cfg and str(mgmt_cfg.get("ipaddr")) == ip and str(mgmt_cfg.get("subnet")) == prefix)
            add(
                "mgmt_vlan",
                f"Management VLAN {tag} создан и настроен",
                vlan_ok and ip_ok,
                f"{mgmt_info.get('vlanif') or '—'} → {mgmt_if or '—'} ({ip}/{prefix})",
            )
        else:
            add("mgmt_vlan", "Management VLAN не запрошен", True, "пропущено", warn=False)

        dhcp_cfg = config.get("dhcp") or {}
        if dhcp_cfg.get("enabled"):
            servers = await client.get_dhcp_servers()
            srv = next((s for s in servers if str(s.get("interface")) == str(dhcp_cfg.get("interface") or "lan")), None)
            dhcp_ok = bool(
                srv
                and srv.get("enable")
                and str(srv.get("range_from")) == str(dhcp_cfg.get("range_from"))
                and str(srv.get("range_to")) == str(dhcp_cfg.get("range_to"))
            )
            add("dhcp", "DHCP-сервер настроен и применён", dhcp_ok, f"{srv.get('interface') if srv else '—'}: {srv.get('range_from') if srv else '—'}–{srv.get('range_to') if srv else '—'}")
        else:
            add("dhcp", "DHCP-сервер не настраивался", True, "пропущено")

        # Firewall: baseline + central selections + apply state.
        rules = await client.get_rules()
        descrs = [str(r.get("descr") or "") for r in rules]
        baseline = config.get("baseline_rules") or {}
        missing: list[str] = []
        for item in BUILTIN_RULES:
            if bool(baseline.get(item["key"], item["default"])) and item["spec"]["descr"] not in descrs:
                missing.append(f"baseline:{item['key']}")
        for rule_id in config.get("central_rule_ids") or []:
            rule = await db.get(CentralRule, int(rule_id))
            if rule is None or not any(d.startswith(f"[{rule.uid}]") for d in descrs):
                missing.append(f"CR#{rule_id}")
        aliases = await client.get_aliases()
        alias_names = {str(a.get("name") or "").lower() for a in aliases}
        try:
            url_aliases = await client.get_url_aliases()
            alias_names |= {str(a.get("name") or "").lower() for a in url_aliases}
        except Exception:  # noqa: BLE001
            pass
        for alias_id in config.get("central_alias_ids") or []:
            alias = await db.get(CentralAlias, int(alias_id))
            if alias is None or alias.name.lower() not in alias_names:
                missing.append(f"CA#{alias_id}")
        add("firewall_rules", "Выбранные правила и алиасы установлены на узле", not missing, "; ".join(missing) or f"правил на узле: {len(rules)}, алиасов: {len(aliases)}")
        apply_status = await client.get_firewall_apply_status()
        add("firewall_applied", "Изменения фаервола применены", bool(apply_status.get("applied")), f"pending={apply_status.get('pending_subsystems') or []}")
    except Exception as exc:  # noqa: BLE001
        add("acceptance_error", "Приёмка выполнена без ошибок", False, str(exc))
    finally:
        await client.aclose()

    try:
        verification_result = await verification.try_verify_node(runtime, db, node)
        add("policy_verification", "Центр верификации поставил политики на проверку", bool(verification_result), "см. раздел «Верификация»", warn=True)
    except Exception as exc:  # noqa: BLE001
        add("policy_verification", "Центр верификации недоступен", False, str(exc), warn=True)

    passed = sum(1 for c in checks if c["status"] == "pass")
    failed = sum(1 for c in checks if c["status"] == "fail")
    warnings = sum(1 for c in checks if c["status"] == "warn")
    report = {
        "overall": "passed" if failed == 0 else "failed",
        "passed": passed,
        "failed": failed,
        "warnings": warnings,
        "checks": checks,
        "generated_at": _now().isoformat(),
        "node_name": node.name,
        "node_id": node.id,
        "version": version.get("version") if "version" in locals() else None,
    }
    session.report = report
    return f"Приёмка: {passed} PASS, {failed} FAIL, {warnings} WARN — {'узел принят' if failed == 0 else 'требуется внимание'}"


async def confirm(runtime: Any, db: AsyncSession, session: ProvisioningSession) -> ProvisioningSession:
    if session.status != "awaiting_confirm":
        raise ValueError(f"Подтверждение недоступно в статусе {session.status}")
    session.rollback_deadline = None
    session.status = "running"
    _event(session, "Администратор подтвердил доступность узла. Таймер отката остановлен.")
    await db.commit()
    node = await db.get(Node, session.node_id) if session.node_id else None
    if node is not None:
        node.enabled = True
        await db.commit()
    try:
        await _run_step(session, db, "firewall", lambda: _step_firewall(runtime, db, session, session.config or {}))
        await _run_step(session, db, "firewall_apply", lambda: _step_apply(runtime, db, session))
        # Populate monitoring data for the newly enabled node (best effort).
        if node is not None:
            try:
                from .monitor import refresh_node

                await refresh_node(runtime, node)
            except Exception:  # noqa: BLE001
                logger.debug("Monitoring refresh after provisioning failed", exc_info=True)
        await _run_step(session, db, "acceptance", lambda: _acceptance(runtime, db, session))
        overall = (session.report or {}).get("overall")
        if overall != "passed":
            session.status = "acceptance_failed"
            _event(session, "Приёмка выявила проблемы — узел не принят", "error")
        else:
            session.status = "completed"
            session.current_step = "completed"
            _event(session, "Инициализация завершена: узел принят и добавлен в Pfleet", "info")
        await db.commit()
        return session
    except Exception as exc:  # noqa: BLE001
        session.last_error = str(exc)[:1000]
        _event(session, f"Ошибка после подтверждения: {exc}", "error")
        await db.commit()
        if session.rollback_snapshot_enc:
            await rollback(runtime, db, session, reason=f"Ошибка шага: {exc}")
        else:
            session.status = "failed"
            await db.commit()
        raise


async def rollback(runtime: Any, db: AsyncSession, session: ProvisioningSession, *, reason: str) -> ProvisioningSession:
    session.rollback_deadline = None
    restored = False
    error: str | None = None
    try:
        if not session.rollback_snapshot_enc:
            raise ValueError("Снимок для отката отсутствует")
        payload = json.loads(runtime.box.decrypt(session.rollback_snapshot_enc))
        kind = payload.get("kind")
        if kind == "mock_state" and session.mode == "mock":
            client = _make_client(runtime, session, api_key="mock-bare-key")
            try:
                await client._post("/mock/restore", {"snapshot": payload["state"]})
            finally:
                await client.aclose()
            restored = True
        else:
            raise ValueError(
                "Автоматическое восстановление config.xml на реальном pfSense не поддерживается через pfREST; "
                "снимок config.xml сохранён в зашифрованной сессии, восстановите его вручную через WebGUI/консоль."
            )
    except Exception as exc:  # noqa: BLE001
        error = str(exc)[:800]

    if restored and session.node_id:
        node = await db.get(Node, session.node_id)
        if node is not None:
            await db.delete(node)
            await db.flush()
        session.node_id = None
        steps = copy.deepcopy(session.steps or [])
        for step in steps:
            if step.get("key") not in ("preflight",) and step.get("status") in ("ok", "running"):
                step["status"] = "rolled_back"
        session.steps = steps
        session.status = "rolled_back"
        session.current_step = "rolled_back"
        session.last_error = reason[:1000]
        _event(session, f"Выполнен откат к снимку: {reason}", "warning")
    else:
        session.status = "rollback_failed"
        session.last_error = error or reason
        _event(session, f"Откат не выполнен: {error or reason}", "error")
    await db.commit()
    return session


async def expire_overdue_sessions(runtime: Any) -> list[int]:
    """Dead-man timer: roll back sessions whose confirmation deadline has passed."""
    expired: list[int] = []
    now = _now()
    async with runtime.session() as db:
        rows = (
            await db.execute(
                select(ProvisioningSession).where(
                    ProvisioningSession.status == "awaiting_confirm",
                    ProvisioningSession.rollback_deadline.is_not(None),
                    ProvisioningSession.rollback_deadline <= now,
                )
            )
        ).scalars().all()
        for session in rows:
            await rollback(runtime, db, session, reason="Таймер отката истёк: администратор не подтвердил доступность узла")
            expired.append(session.id)
    return expired


async def get_session(runtime: Any, db: AsyncSession, session_id: int) -> ProvisioningSession:
    session = await db.get(ProvisioningSession, session_id)
    if session is None:
        raise ValueError("Сессия инициализации не найдена")
    if session.status == "awaiting_confirm" and session.rollback_deadline and session.rollback_deadline <= _now():
        await rollback(
            runtime,
            db,
            session,
            reason="Таймер отката истёк: администратор не подтвердил доступность узла",
        )
    return session
