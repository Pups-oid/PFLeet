from __future__ import annotations

from typing import Any

import httpx

from app import mock_pfsense


async def _edge(client: httpx.AsyncClient, headers: dict[str, str]) -> dict[str, Any]:
    response = await client.post(
        "/api/nodes",
        headers=headers,
        json={
            "name": "Edge",
            "base_url": "https://mock-edge.local",
            "api_key": "mock-edge-key",
            "verify_tls": False,
        },
    )
    assert response.status_code == 200
    return response.json()


async def test_central_package_install_and_zabbix_agent_config(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    operator_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    edge = await _edge(client, admin_headers)
    profiles = await client.get("/api/packages/profiles", headers=admin_headers)
    assert profiles.status_code == 200
    ids = {p["id"] for p in profiles.json()["profiles"]}
    assert {"zabbix-agent", "zabbix-proxy"} <= ids

    catalog = await client.get("/api/packages/catalog", headers=admin_headers)
    assert catalog.status_code == 200, catalog.text
    data = catalog.json()
    assert {n["node_id"] for n in data["nodes"]} == {core_node["id"], edge["id"]}
    agent_pkg = next(p for p in data["packages"] if p["name"] == "pfSense-pkg-Zabbix-agent")
    assert agent_pkg["nodes"][str(core_node["id"])]["available"] is True
    assert agent_pkg["nodes"][str(core_node["id"])]["installed"] is False

    # Only admins may change packages
    forbidden = await client.post(
        "/api/packages/install",
        headers=operator_headers,
        json={"profile_id": "zabbix-agent", "node_ids": "all"},
    )
    assert forbidden.status_code == 403

    installed = await client.post(
        "/api/packages/install",
        headers=admin_headers,
        json={"profile_id": "zabbix-agent", "node_ids": "all"},
    )
    assert installed.status_code == 200, installed.text
    results = installed.json()["results"]
    assert len(results) == 2
    assert all(r["ok"] and r["package"] == "pfSense-pkg-Zabbix-agent" for r in results)

    catalog = (await client.get("/api/packages/catalog", headers=admin_headers)).json()
    agent_pkg = next(p for p in catalog["packages"] if p["name"] == "pfSense-pkg-Zabbix-agent")
    assert agent_pkg["nodes"][str(core_node["id"])]["installed"] is True
    assert agent_pkg["nodes"][str(core_node["id"])]["installed_version"] == "7.0.5"

    # Missing required field is rejected before touching nodes
    bad = await client.post(
        "/api/packages/configure",
        headers=admin_headers,
        json={"profile_id": "zabbix-agent", "config": {"enabled": True}, "node_ids": "all"},
    )
    assert bad.status_code == 400

    configured = await client.post(
        "/api/packages/configure",
        headers=admin_headers,
        json={
            "profile_id": "zabbix-agent",
            "config": {
                "enabled": True,
                "server": "10.0.0.10",
                "server_active": "10.0.0.10:10051",
                "listen_port": 10050,
                "hostname": "",
            },
            "node_ids": [core_node["id"], edge["id"]],
        },
    )
    assert configured.status_code == 200, configured.text
    assert all(r["ok"] for r in configured.json()["results"])
    core_cfg = mock_pfsense.STATES["mock-core-key"]["package_configs"]["zabbixagent"]
    assert core_cfg["server"] == "10.0.0.10"
    assert core_cfg["serveractive"] == "10.0.0.10:10051"
    assert core_cfg["listenport"] == "10050"
    assert core_cfg["enable"] == "enabled"
    assert core_cfg["hostname"] == "Core"
    edge_cfg = mock_pfsense.STATES["mock-edge-key"]["package_configs"]["zabbixagent"]
    assert edge_cfg["hostname"] == "Edge"

    deployments = await client.get("/api/packages/deployments", headers=admin_headers)
    assert deployments.status_code == 200
    dep = deployments.json()
    assert len(dep) == 2
    assert all(d["profile_id"] == "zabbix-agent" and d["status"] == "applied" for d in dep)
    assert all("server" in d["config"] for d in dep)

    # Remove by profile
    removed = await client.post(
        "/api/packages/remove",
        headers=admin_headers,
        json={"profile_id": "zabbix-agent", "node_ids": [core_node["id"]]},
    )
    assert removed.status_code == 200
    assert removed.json()["results"][0]["ok"] is True
    assert "pfSense-pkg-Zabbix-agent" not in mock_pfsense.STATES["mock-core-key"]["installed"]
    assert "pfSense-pkg-Zabbix-agent" in mock_pfsense.STATES["mock-edge-key"]["installed"]


async def test_zabbix_proxy_install_and_config(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    # ensure_installed auto-installs the matching package and applies settings
    result = await client.post(
        "/api/packages/configure",
        headers=admin_headers,
        json={
            "profile_id": "zabbix-proxy",
            "config": {
                "enabled": True,
                "server": "zabbix.example.com",
                "hostname": "pfleet-proxy",
                "listen_port": 10051,
                "proxy_mode": "0",
            },
            "node_ids": [core_node["id"]],
        },
    )
    assert result.status_code == 200, result.text
    item = result.json()["results"][0]
    assert item["ok"] is True
    assert item["package"] == "pfSense-pkg-Zabbix-proxy"
    cfg = mock_pfsense.STATES["mock-core-key"]["package_configs"]["zabbixproxy"]
    assert cfg["server"] == "zabbix.example.com"
    assert cfg["hostname"] == "pfleet-proxy"
    assert cfg["mode"] == "0"
    assert cfg["enable"] == "enabled"

    # Invalid select option rejected
    bad = await client.post(
        "/api/packages/configure",
        headers=admin_headers,
        json={
            "profile_id": "zabbix-proxy",
            "config": {"server": "x", "proxy_mode": "9"},
            "node_ids": [core_node["id"]],
        },
    )
    assert bad.status_code == 400
