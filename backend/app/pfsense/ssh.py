"""SSH fallback for downloading /conf/config.xml from pfSense.

Requires ``backup_transport`` = ``ssh`` or ``auto`` and SSH credentials on the node.
The executed command is fixed and validated by the caller.

Host keys are pinned per node on first use (trust-on-first-use). If the server
key changes later, the connection is aborted before authentication and an admin
alert is raised; an administrator must explicitly reset the pinned key
(``DELETE /api/nodes/{id}/ssh-host-key``) before the new key is accepted.
"""

from __future__ import annotations

import hmac
import logging
from typing import Any
from urllib.parse import urlparse

from ..models import SshHostKey
from .client import PfSenseError

logger = logging.getLogger("pfleet.ssh")


def _validate_config_xml(output: str) -> str:
    if not output or not output.strip():
        raise PfSenseError("SSH: получен пустой config.xml")
    if "<?xml" not in output[:200] and "<pfsense" not in output[:2000]:
        raise PfSenseError("SSH: ответ не похож на config.xml")
    return output


def _make_host_key_policy(asyncssh: Any, expected_fingerprint: str | None) -> Any:
    class HostKeyPolicy(asyncssh.SSHClient):
        def __init__(self) -> None:
            super().__init__()
            self.expected = expected_fingerprint
            self.seen_fingerprint: str | None = None
            self.seen_key: Any = None
            self.mismatch = False

        def validate_host_public_key(
            self, host: str, addr: str, port: int, key: Any
        ) -> bool:
            fingerprint = key.get_fingerprint("sha256")
            self.seen_fingerprint = fingerprint
            self.seen_key = key
            if self.expected is None:
                return True
            if hmac.compare_digest(str(fingerprint), str(self.expected)):
                return True
            self.mismatch = True
            return False

    return HostKeyPolicy()


async def _record_host_key(
    runtime: Any, node: Any, host: str, port: int, policy: Any
) -> None:
    async with runtime.session() as db:
        existing = await db.get(SshHostKey, node.id)
        if existing is not None:
            return
        try:
            public_key = policy.seen_key.export_public_key()
            if isinstance(public_key, bytes):
                public_key = public_key.decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            public_key = ""
        db.add(
            SshHostKey(
                node_id=node.id,
                fingerprint=str(policy.seen_fingerprint),
                public_key=str(public_key),
                host=f"{host}:{port}",
            )
        )
        await db.commit()
        from .services.audit import log_audit

        await log_audit(
            db,
            username="system",
            action="ssh.host_key_trusted",
            node_id=node.id,
            details=f"{host}:{port} {policy.seen_fingerprint} (TOFU)",
        )


async def _report_host_key_mismatch(
    runtime: Any, node: Any, host: str, port: int, expected: str, actual: str | None
) -> None:
    from .services.alerts import raise_alert
    from .services.audit import log_audit

    message = (
        f"SSH-ключ хоста {host}:{port} изменился. Ожидался {expected}, получен {actual}. "
        "Соединение прервано. Если это плановая замена ключа, сбросьте сохранённый ключ "
        f"узла #{node.id} (DELETE /api/nodes/{node.id}/ssh-host-key) и повторите бэкап."
    )
    async with runtime.session() as db:
        await log_audit(
            db,
            username="system",
            action="ssh.host_key_mismatch",
            node_id=node.id,
            details=message,
        )
        await raise_alert(
            runtime,
            db,
            node=node,
            type="ssh_host_key_mismatch",
            severity="critical",
            title=f"SSH-ключ хоста изменён на {node.name}",
            message=message,
            dedup_key=f"ssh_host_key_mismatch:{node.id}",
        )


async def fetch_config_xml_ssh(runtime: Any, node: Any) -> str:
    try:
        import asyncssh
    except ImportError as exc:  # pragma: no cover
        raise PfSenseError(
            "SSH-бэкап недоступен: не установлена библиотека asyncssh"
        ) from exc

    host = node.ssh_host
    if not host:
        parsed = urlparse(node.base_url)
        host = parsed.hostname
    if not host:
        raise PfSenseError("SSH: не удалось определить хост (укажите ssh_host)")
    if not node.ssh_username:
        raise PfSenseError("SSH: не указан ssh_username")
    if not node.ssh_password_enc and not node.ssh_private_key_enc:
        raise PfSenseError("SSH: не заданы пароль или приватный ключ")

    password = runtime.box.decrypt(node.ssh_password_enc) if node.ssh_password_enc else None
    client_key = None
    if node.ssh_private_key_enc:
        try:
            key_text = runtime.box.decrypt(node.ssh_private_key_enc)
            client_key = asyncssh.import_private_key(key_text)
        except Exception as exc:  # noqa: BLE001
            raise PfSenseError(f"SSH: не удалось прочитать приватный ключ: {exc}") from exc

    async with runtime.session() as db:
        stored_key = await db.get(SshHostKey, node.id)
        expected_fingerprint = stored_key.fingerprint if stored_key is not None else None

    policies: list[Any] = []

    def _client_factory() -> Any:
        created = _make_host_key_policy(asyncssh, expected_fingerprint)
        policies.append(created)
        return created

    def _seen_policy() -> Any:
        return next((p for p in reversed(policies) if p.seen_key is not None), None)

    port = int(node.ssh_port or 22)
    connect_kwargs: dict[str, Any] = {
        "host": host,
        "port": port,
        "username": node.ssh_username,
        # Host key verification is performed explicitly by HostKeyPolicy below
        # (pinned key per node); no implicit known_hosts file is used.
        "known_hosts": None,
        "client_factory": _client_factory,
        "connect_timeout": 10,
        "login_timeout": 10,
    }
    if password:
        connect_kwargs["password"] = password
    if client_key is not None:
        connect_kwargs["client_keys"] = [client_key]

    try:
        async with asyncssh.connect(**connect_kwargs) as conn:
            result = await conn.run("cat /conf/config.xml", check=False, timeout=20)
    except asyncssh.HostKeyNotVerifiable as exc:
        mismatched = next((p for p in reversed(policies) if p.mismatch), None)
        if mismatched is not None:
            await _report_host_key_mismatch(
                runtime,
                node,
                host,
                port,
                str(expected_fingerprint),
                mismatched.seen_fingerprint,
            )
            raise PfSenseError(
                f"SSH ({host}:{port}): ключ хоста изменился (ожидался "
                f"{expected_fingerprint}, получен {mismatched.seen_fingerprint}). "
                "Соединение прервано; подтвердите новый ключ, сбросив сохранённый ключ узла."
            ) from exc
        raise PfSenseError(f"SSH ({host}:{port}): не удалось проверить ключ хоста: {exc}") from exc
    except (asyncssh.Error, OSError, TimeoutError) as exc:
        raise PfSenseError(f"SSH ({host}:{port}): {exc}") from exc

    if result.exit_status != 0:
        stderr = (result.stderr or "").strip()[:200]
        raise PfSenseError(
            f"SSH: cat /conf/config.xml вернул код {result.exit_status}"
            + (f": {stderr}" if stderr else "")
        )
    output = result.stdout
    if isinstance(output, bytes):
        output = output.decode("utf-8", errors="replace")
    xml = _validate_config_xml(output)

    seen_policy = _seen_policy()
    if expected_fingerprint is None and seen_policy is not None and seen_policy.seen_fingerprint:
        await _record_host_key(runtime, node, host, port, seen_policy)
    else:
        from .services.alerts import resolve_alert

        async with runtime.session() as db:
            await resolve_alert(
                runtime, db, node=node, dedup_key=f"ssh_host_key_mismatch:{node.id}"
            )
    return xml
