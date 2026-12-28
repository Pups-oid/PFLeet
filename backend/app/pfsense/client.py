"""Async client for the pfSense REST API (pfREST, /api/v2).

Reference: https://pfrest.org/api-docs/
Authentication: API key in the ``X-API-Key`` header.
"""

from __future__ import annotations

import base64
import json
import xml.etree.ElementTree as ET
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

import httpx

API_PREFIX = "/api/v2"
URL_ALIAS_TYPES = {"urltable", "urltable_ports"}


def parse_url_aliases(xml_text: str) -> list[dict[str, Any]]:
    """Extract URL-table aliases (not exposed by pfREST) from config.xml."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise PfSenseError(f"Не удалось разобрать config.xml: {exc}") from exc
    result: list[dict[str, Any]] = []
    for alias in root.findall("./aliases/alias"):
        name = (alias.findtext("name") or "").strip()
        typ = (alias.findtext("type") or "").strip()
        if not name or typ not in URL_ALIAS_TYPES:
            continue
        url = (alias.findtext("url") or "").strip()
        if not url:
            url = (alias.findtext("address") or "").strip()
        descr = (alias.findtext("descr") or "").strip()
        updatefreq = (alias.findtext("updatefreq") or "7").strip()
        try:
            updatefreq = str(int(updatefreq))
        except ValueError:
            updatefreq = "7"
        result.append(
            {
                "id": f"url:{name}",
                "name": name,
                "type": typ,
                "descr": descr,
                "url": url,
                "updatefreq": updatefreq,
                "address": [url] if url else [],
                "detail": [],
            }
        )
    return result


class PfSenseError(Exception):
    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class PfSenseConnectionError(PfSenseError):
    """Raised when the pfSense host cannot be reached at all."""


class PfSenseClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        verify_tls: bool = True,
        timeout: float = 15.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._client = httpx.AsyncClient(
            verify=verify_tls,
            timeout=httpx.Timeout(timeout, connect=min(timeout, 5.0)),
            transport=transport,
            headers={
                "X-API-Key": api_key,
                "Accept": "application/json",
                "User-Agent": "Pfleet/0.1",
            },
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "PfSenseClient":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    # ------------------------------------------------------------------ low level

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: Any = None,
    ) -> Any:
        url = self.base_url + API_PREFIX + path
        try:
            resp = await self._client.request(method, url, params=params, json=json)
        except httpx.TimeoutException as exc:
            raise PfSenseConnectionError(f"Таймаут при обращении к {self.base_url}") from exc
        except httpx.HTTPError as exc:
            raise PfSenseConnectionError(f"Ошибка соединения с {self.base_url}: {exc}") from exc

        body: Any = None
        try:
            body = resp.json()
        except ValueError:
            body = None

        if resp.status_code >= 400:
            message = None
            if isinstance(body, dict):
                message = body.get("message")
            if not message:
                message = (resp.text or f"HTTP {resp.status_code}")[:300]
            raise PfSenseError(
                f"pfSense API ({self.base_url}) HTTP {resp.status_code}: {message}",
                status_code=resp.status_code,
            )
        if isinstance(body, dict):
            code = body.get("code")
            if isinstance(code, int) and code >= 400:
                raise PfSenseError(
                    f"pfSense API ({self.base_url}): {body.get('message') or code}",
                    status_code=code,
                )
            if "data" in body:
                return body["data"]
        return body

    async def _get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        return await self._request("GET", path, params=params)

    async def _post(self, path: str, json: Any = None) -> Any:
        return await self._request("POST", path, json=json if json is not None else {})

    async def _patch(self, path: str, json: Any) -> Any:
        return await self._request("PATCH", path, json=json)

    async def _delete(self, path: str, params: dict[str, Any] | None = None) -> Any:
        return await self._request("DELETE", path, params=params)

    # ------------------------------------------------------------------ system / status

    async def get_system_status(self) -> dict[str, Any]:
        return await self._get("/status/system") or {}

    async def get_version(self) -> dict[str, Any]:
        return await self._get("/system/version") or {}

    async def get_interfaces(self) -> list[dict[str, Any]]:
        return await self._get("/status/interfaces") or []

    async def get_vlans(self) -> list[dict[str, Any]]:
        return await self._get("/interface/vlans") or []

    async def get_static_routes(self) -> list[dict[str, Any]]:
        return await self._get("/routing/static_routes") or []

    async def get_gateways(self) -> list[dict[str, Any]]:
        return await self._get("/status/gateways") or []

    async def get_services(self) -> list[dict[str, Any]]:
        return await self._get("/status/services") or []

    async def get_carp(self) -> dict[str, Any]:
        return await self._get("/status/carp") or {}

    async def get_firewall_logs(self, limit: int = 500) -> list[dict[str, Any]]:
        return await self._get("/status/logs/firewall", params={"limit": limit}) or []

    async def get_auth_logs(self, limit: int = 500) -> list[dict[str, Any]]:
        return await self._get("/status/logs/auth", params={"limit": limit}) or []

    async def get_log_settings(self) -> dict[str, Any]:
        return await self._get("/status/logs/settings") or {}

    async def patch_log_settings(
        self, data: dict[str, Any], *, dry_run: bool = False
    ) -> dict[str, Any]:
        payload = dict(data)
        if dry_run:
            payload["dry_run"] = True
        return await self._patch("/status/logs/settings", payload) or {}

    async def run_command_prompt(self, command: str) -> dict[str, Any]:
        data = await self._post("/diagnostics/command_prompt", {"command": command})
        return data if isinstance(data, dict) else {}

    async def apply_package_config(
        self,
        package_key: str,
        values: dict[str, Any],
        *,
        service: str | None = None,
        message: str = "configure package",
    ) -> dict[str, Any]:
        """Write package settings into pfSense config.xml and restart its service.

        The php one-liner is fixed; only a small base64-encoded JSON payload is
        interpolated. Requires the command-prompt privilege on pfREST.
        """
        payload = {
            "p": package_key,
            "v": values,
            "r": service or "",
            "m": message[:60],
        }
        token = base64.b64encode(
            json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        ).decode("ascii")
        php = (
            'require_once("/etc/inc/config.inc");'
            '$p=json_decode(base64_decode(getenv("PFLEET_PACKAGE_CONFIG")),true);'
            '$k=$p["p"];'
            '$c=isset($config["installedpackages"][$k]["config"][0])?'
            '$config["installedpackages"][$k]["config"][0]:[];'
            '$config["installedpackages"][$k]["config"][0]=array_merge($c,$p["v"]);'
            'write_config("Pfleet: ".$p["m"]);'
            'if(!empty($p["r"])&&preg_match("/^[a-z0-9_]+$/i",$p["r"])){'
            'exec("/usr/local/etc/rc.d/".$p["r"]." onerestart");}'
        )
        command = (
            f"PFLEET_PACKAGE_CONFIG={token} /usr/local/bin/php -r '{php}'"
        )
        if len(command) > 1000:
            raise PfSenseError(
                "Слишком большой объём настроек пакета для pfREST command prompt"
            )
        result = await self.run_command_prompt(command)
        code = result.get("result_code")
        if code not in (0, None):
            output = str(result.get("output") or "")[:300]
            raise PfSenseError(
                f"Не удалось применить настройки пакета (код {code}): {output}"
            )
        return result

    # ------------------------------------------------------------------ firewall

    async def get_rules(self) -> list[dict[str, Any]]:
        return await self._get("/firewall/rules") or []

    async def create_rule(self, data: dict[str, Any]) -> dict[str, Any]:
        payload = dict(data)
        # pfSense evaluates interface rules top-down and stops at the first match.
        # Blocking/rejecting rules must win over broader allow rules, so new deny
        # rules are placed at the top. Allow rules are appended at the bottom and
        # never silently shadow existing deny rules.
        if payload.get("type") in ("block", "reject") and "placement" not in payload:
            payload["placement"] = 0
        return await self._post("/firewall/rule", payload) or {}

    async def update_rule(self, rule_id: int, data: dict[str, Any]) -> dict[str, Any]:
        payload = dict(data)
        payload["id"] = rule_id
        if payload.get("type") in ("block", "reject") and "placement" not in payload:
            payload["placement"] = 0
        return await self._patch("/firewall/rule", payload) or {}

    async def delete_rule(self, rule_id: int) -> Any:
        return await self._delete("/firewall/rule", params={"id": rule_id})

    async def apply_firewall(self) -> dict[str, Any]:
        return await self._post("/firewall/apply") or {}

    async def get_firewall_apply_status(self) -> dict[str, Any]:
        return await self._get("/firewall/apply") or {}

    async def get_aliases(self) -> list[dict[str, Any]]:
        return await self._get("/firewall/aliases") or []

    async def create_alias(self, data: dict[str, Any]) -> dict[str, Any]:
        return await self._post("/firewall/alias", data) or {}

    async def update_alias(self, alias_id: int, data: dict[str, Any]) -> dict[str, Any]:
        payload = dict(data)
        payload["id"] = alias_id
        return await self._patch("/firewall/alias", payload) or {}

    async def delete_alias(self, alias_id: int, *, apply: bool = False) -> Any:
        params: dict[str, Any] = {"id": alias_id}
        if apply:
            params["apply"] = "true"
        return await self._delete("/firewall/alias", params=params)

    async def get_url_aliases(self) -> list[dict[str, Any]]:
        return parse_url_aliases(await self.get_config_xml())

    async def get_all_aliases(self) -> list[dict[str, Any]]:
        standard = await self.get_aliases()
        try:
            url_aliases = await self.get_url_aliases()
        except PfSenseError:
            url_aliases = []
        return standard + url_aliases

    async def apply_url_alias(
        self, spec: dict[str, Any], *, old_name: str | None = None
    ) -> dict[str, Any]:
        """Create/update a URL-table alias in config.xml (pfREST lacks URL alias support)."""
        url = str(spec.get("url") or ((spec.get("address") or [""])[0]) or "").strip()
        payload = {
            "o": "s",
            "n": str(spec.get("name") or ""),
            "old": old_name or "",
            "t": str(spec.get("type") or ""),
            "d": str(spec.get("descr") or "")[:200],
            "u": url[:900],
            "f": str(spec.get("updatefreq") or 7),
        }
        token = base64.b64encode(
            json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        ).decode("ascii")
        php = (
            'require_once("/etc/inc/config.inc");'
            '$p=json_decode(base64_decode(getenv("PFLEET_URL_ALIAS")),true);'
            '$a=$config["aliases"]["alias"]??[];$n=$p["n"];'
            '$f=0;foreach($a as &$x){if(($x["name"]??"")===$n||($x["name"]??"")===$p["old"]){'
            '$x=["name"=>$n,"type"=>$p["t"],"descr"=>$p["d"],"url"=>$p["u"],'
            '"updatefreq"=>(string)$p["f"]];$f=1;break;}}unset($x);'
            'if(!$f){$a[]=["name"=>$n,"type"=>$p["t"],"descr"=>$p["d"],'
            '"url"=>$p["u"],"updatefreq"=>(string)$p["f"]];}'
            '$config["aliases"]["alias"]=$a;write_config("Pfleet URL alias");'
        )
        command = f"PFLEET_URL_ALIAS={token} /usr/local/bin/php -r '{php}'"
        if len(command) > 1000:
            raise PfSenseError(
                "Слишком длинные URL/описание алиаса для pfREST command prompt; сократите их"
            )
        result = await self.run_command_prompt(command)
        if result.get("result_code") not in (0, None):
            raise PfSenseError(
                f"Не удалось сохранить URL-алиас: {str(result.get('output') or '')[:300]}"
            )
        return {
            "id": f"url:{payload['n']}",
            "name": payload["n"],
            "type": payload["t"],
            "descr": payload["d"],
            "url": payload["u"],
            "updatefreq": payload["f"],
            "address": [payload["u"]],
            "detail": [],
        }

    async def delete_url_alias(self, name: str) -> None:
        payload = {"o": "d", "n": name}
        token = base64.b64encode(
            json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        ).decode("ascii")
        php = (
            'require_once("/etc/inc/config.inc");'
            '$p=json_decode(base64_decode(getenv("PFLEET_URL_ALIAS")),true);'
            '$n=$p["n"];$a=$config["aliases"]["alias"]??[];'
            '$a=array_values(array_filter($a,function($x)use($n){'
            'return ($x["name"]??"")!==$n;}));'
            '$config["aliases"]["alias"]=$a;write_config("Pfleet URL alias delete");'
        )
        command = f"PFLEET_URL_ALIAS={token} /usr/local/bin/php -r '{php}'"
        result = await self.run_command_prompt(command)
        if result.get("result_code") not in (0, None):
            raise PfSenseError(
                f"Не удалось удалить URL-алиас: {str(result.get('output') or '')[:300]}"
            )

    # ------------------------------------------------------------------ NAT port forwarding

    async def get_port_forwards(self) -> list[dict[str, Any]]:
        return await self._get("/firewall/nat/port_forwards") or []

    async def create_port_forward(self, data: dict[str, Any]) -> dict[str, Any]:
        return await self._post("/firewall/nat/port_forward", data) or {}

    async def update_port_forward(self, pf_id: int, data: dict[str, Any]) -> dict[str, Any]:
        payload = dict(data)
        payload["id"] = pf_id
        return await self._patch("/firewall/nat/port_forward", payload) or {}

    async def delete_port_forward(self, pf_id: int, *, apply: bool = False) -> Any:
        params: dict[str, Any] = {"id": pf_id}
        if apply:
            params["apply"] = "true"
        return await self._delete("/firewall/nat/port_forward", params=params)

    # ------------------------------------------------------------------ VPN status

    async def get_ipsec_sas(self) -> list[dict[str, Any]]:
        return await self._get("/status/ipsec/sas") or []

    async def get_openvpn_servers(self) -> list[dict[str, Any]]:
        return await self._get("/status/openvpn/servers") or []

    async def get_openvpn_clients(self) -> list[dict[str, Any]]:
        return await self._get("/status/openvpn/clients") or []

    async def get_wireguard_tunnels(self) -> list[dict[str, Any]]:
        return await self._get("/status/wireguard/tunnels") or []

    async def get_wireguard_peers(self) -> list[dict[str, Any]]:
        return await self._get("/status/wireguard/peers") or []

    # ------------------------------------------------------------------ packages / updates

    async def get_packages(self) -> list[dict[str, Any]]:
        return await self._get("/system/packages") or []

    async def get_available_packages(self) -> list[dict[str, Any]]:
        return await self._get("/system/package/available") or []

    async def install_package(self, name: str) -> Any:
        # pfREST: POST /system/package {"name": "..."} installs or upgrades a package
        # Only documented fields are sent; the request completes after installation.
        return await self._post("/system/package", {"name": name})

    async def remove_package(self, package_name: str) -> Any:
        packages = await self.get_packages()
        target = next((p for p in packages if p.get("name") == package_name), None)
        if target is None:
            raise PfSenseError(f"Пакет {package_name} не найден на узле")
        return await self._delete("/system/package", params={"id": target.get("id")})

    async def system_update(self) -> Any:
        return await self._post("/system/update", {})

    # ------------------------------------------------------------------ config backup

    async def get_config_xml(self) -> str:
        """Fetch /conf/config.xml through the diagnostics command prompt endpoint.

        Requires the ``page-all`` or ``api-v2-diagnostics-command-prompt-post`` privilege.
        The executed command is fixed (not user-controlled).
        """
        data = await self._post(
            "/diagnostics/command_prompt", {"command": "cat /conf/config.xml"}
        )
        if not isinstance(data, dict):
            raise PfSenseError("Неожиданный ответ pfSense при получении config.xml")
        code = data.get("result_code")
        output = data.get("output") or ""
        if (code not in (0, None)) or not output.strip():
            raise PfSenseError(
                f"Не удалось прочитать config.xml (код {code}): {output[:200] or 'пустой ответ'}"
            )
        if "<?xml" not in output[:200] and "<pfsense" not in output[:2000]:
            raise PfSenseError("Ответ pfSense не похож на config.xml")
        return output

    # ------------------------------------------------------------------ provisioning helpers

    async def get_interface_configs(self) -> list[dict[str, Any]]:
        data = await self._get("/interfaces")
        return data if isinstance(data, list) else []

    async def update_interface_config(self, interface_id: int, data: dict[str, Any]) -> Any:
        return await self._patch("/interface", {"id": interface_id, **data})

    async def apply_interfaces(self) -> Any:
        return await self._post("/interface/apply", {})

    async def create_vlan(self, data: dict[str, Any]) -> dict[str, Any]:
        return await self._post("/interface/vlan", data) or {}

    async def get_dhcp_servers(self) -> list[dict[str, Any]]:
        data = await self._get("/services/dhcp_server")
        return data if isinstance(data, list) else []

    async def update_dhcp_server(self, server_id: int, data: dict[str, Any]) -> Any:
        return await self._patch("/services/dhcp_server", {"id": server_id, **data})

    async def create_dhcp_server(self, data: dict[str, Any]) -> Any:
        return await self._post("/services/dhcp_server", data)

    async def apply_dhcp_server(self) -> Any:
        return await self._post("/services/dhcp_server/apply", {})

    async def update_hostname(self, hostname: str, domain: str) -> Any:
        return await self._patch("/system/hostname", {"hostname": hostname, "domain": domain})

    async def get_hostname(self) -> dict[str, Any]:
        data = await self._get("/system/hostname")
        return data if isinstance(data, dict) else {}

    async def get_system_dns(self) -> dict[str, Any]:
        data = await self._get("/system/dns")
        return data if isinstance(data, dict) else {}

    async def update_system_dns(self, data: dict[str, Any]) -> Any:
        return await self._patch("/system/dns", data)

    async def get_dns_resolver_settings(self) -> dict[str, Any]:
        data = await self._get("/services/dns_resolver/settings")
        return data if isinstance(data, dict) else {}

    async def update_dns_resolver_settings(self, data: dict[str, Any]) -> Any:
        return await self._patch("/services/dns_resolver/settings", data)

    async def apply_dns_resolver(self) -> Any:
        return await self._post("/services/dns_resolver/apply", {})

    async def get_users(self) -> list[dict[str, Any]]:
        data = await self._get("/users")
        return data if isinstance(data, list) else []

    async def create_user(self, data: dict[str, Any]) -> Any:
        return await self._post("/user", data)

    async def update_user(self, user_id: int, data: dict[str, Any]) -> Any:
        return await self._patch("/user", {"id": user_id, **data})

    async def get_restapi_settings(self) -> dict[str, Any]:
        data = await self._get("/system/restapi/settings")
        return data if isinstance(data, dict) else {}

    async def update_restapi_settings(self, data: dict[str, Any]) -> Any:
        return await self._patch("/system/restapi/settings", data)


async def create_pfrest_api_key(
    base_url: str,
    username: str,
    password: str,
    *,
    descr: str = "Pfleet automation",
    verify_tls: bool = False,
    timeout: float = 15.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> str:
    """Create a pfREST API key using HTTP Basic auth (bootstrap credentials)."""
    url = base_url.rstrip("/") + API_PREFIX + "/auth/key"
    async with httpx.AsyncClient(
        verify=verify_tls, timeout=timeout, transport=transport, auth=(username, password)
    ) as http:
        try:
            resp = await http.post(url, json={"descr": descr, "username": username})
        except httpx.HTTPError as exc:
            raise PfSenseError(f"Не удалось создать API-ключ pfREST: {exc}") from exc
        if resp.status_code >= 400:
            raise PfSenseError(
                f"pfREST отказал в создании API-ключа (HTTP {resp.status_code})", status_code=resp.status_code
            )
        try:
            body = resp.json()
        except ValueError as exc:
            raise PfSenseError("Некорректный ответ pfREST при создании API-ключа") from exc
        data = body.get("data") if isinstance(body, dict) else None
        key = data.get("key") if isinstance(data, dict) else None
        if not key:
            raise PfSenseError("pfREST не вернул API-ключ")
        return str(key)


@asynccontextmanager
async def pfsense_client(runtime: Any, node: Any) -> AsyncIterator[PfSenseClient]:
    """Open a configured client for a stored Node row."""
    api_key = runtime.box.decrypt(node.api_key_enc)
    client = PfSenseClient(
        node.base_url,
        api_key,
        verify_tls=node.verify_tls,
        timeout=runtime.settings.pfsense_timeout_seconds,
        transport=runtime.http_transport,
    )
    try:
        yield client
    finally:
        await client.aclose()
