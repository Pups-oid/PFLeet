"""SSH fallback for downloading /conf/config.xml from pfSense.

Requires ``backup_transport`` = ``ssh`` or ``auto`` and SSH credentials on the node.
The executed command is fixed and validated by the caller.
"""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlparse

from .client import PfSenseError

logger = logging.getLogger("pfleet.ssh")


def _validate_config_xml(output: str) -> str:
    if not output or not output.strip():
        raise PfSenseError("SSH: получен пустой config.xml")
    if "<?xml" not in output[:200] and "<pfsense" not in output[:2000]:
        raise PfSenseError("SSH: ответ не похож на config.xml")
    return output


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

    port = int(node.ssh_port or 22)
    connect_kwargs: dict[str, Any] = {
        "host": host,
        "port": port,
        "username": node.ssh_username,
        "known_hosts": None,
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
    return _validate_config_xml(output)
