from __future__ import annotations

import httpx


async def test_test_connection_and_poll(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict,
) -> None:
    node_id = core_node["id"]
    test = await client.post(f"/api/nodes/{node_id}/test", headers=admin_headers)
    assert test.status_code == 200
    assert test.json()["ok"] is True
    assert test.json()["version"] == "2.7.2-RELEASE"

    polled = await client.post(f"/api/nodes/{node_id}/poll", headers=admin_headers)
    assert polled.status_code == 200, polled.text
    node = polled.json()
    assert node["status"] == "online"
    assert node["pfsense_version"] == "2.7.2-RELEASE"
    assert node["platform"] == "pfSense"
    assert len(node["interfaces"]) == 4
    assert len(node["packages"]) == 3
    assert node["package_updates"] == 1
    assert len(node["vpn"]["ipsec_sas"]) == 1
    assert len(node["vpn"]["openvpn_servers"]) == 1
    assert len(node["vpn"]["wireguard_tunnels"]) == 1
    assert node["active_alerts"] >= 1  # updates_available

    metrics = await client.get(f"/api/nodes/{node_id}/metrics", headers=admin_headers)
    assert metrics.status_code == 200
    assert len(metrics.json()) == 1
    assert 0 < metrics.json()[0]["cpu_usage"] < 100

    vpn = await client.get(f"/api/nodes/{node_id}/vpn", headers=admin_headers)
    assert vpn.status_code == 200
    assert vpn.json()["ipsec_sas"][0]["state"] == "ESTABLISHED"
    assert vpn.json()["wireguard_peers"][0]["endpoint"].startswith("198.51.100.10")

    dashboard = await client.get("/api/dashboard/summary", headers=admin_headers)
    assert dashboard.status_code == 200
    summary = dashboard.json()
    assert summary["counts"]["nodes_total"] == 1
    assert summary["counts"]["nodes_online"] == 1
    assert summary["counts"]["package_updates"] == 1
    assert len(summary["active_alerts"]) >= 1


async def test_offline_alert_and_recovery(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    created = await client.post(
        "/api/nodes",
        headers=admin_headers,
        json={
            "name": "Broken",
            "base_url": "https://broken.local",
            "api_key": "wrong-key",
        },
    )
    node_id = created.json()["id"]
    polled = await client.post(f"/api/nodes/{node_id}/poll", headers=admin_headers)
    assert polled.status_code == 200
    assert polled.json()["status"] == "offline"
    assert "401" in polled.json()["last_error"]

    alerts = (
        await client.get("/api/alerts?status=active", headers=admin_headers)
    ).json()
    offline = [a for a in alerts if a["type"] == "node_offline"]
    assert len(offline) == 1
    assert offline[0]["severity"] == "critical"

    # Fix credentials and poll again: node recovers and the alert is resolved
    patched = await client.patch(
        f"/api/nodes/{node_id}",
        headers=admin_headers,
        json={"api_key": "mock-edge-key"},
    )
    assert patched.status_code == 200
    polled = await client.post(f"/api/nodes/{node_id}/poll", headers=admin_headers)
    assert polled.json()["status"] == "online"
    alerts = (
        await client.get("/api/alerts?status=active", headers=admin_headers)
    ).json()
    assert not [a for a in alerts if a["type"] == "node_offline"]
    resolved = (
        await client.get("/api/alerts?status=resolved", headers=admin_headers)
    ).json()
    assert any(a["type"] == "node_offline" for a in resolved)


async def test_update_node_and_no_secret_leak(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict,
) -> None:
    node_id = core_node["id"]
    response = await client.patch(
        f"/api/nodes/{node_id}",
        headers=admin_headers,
        json={
            "description": "updated",
            "backup_transport": "auto",
            "ssh_username": "admin",
            "ssh_port": 22,
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["description"] == "updated"
    assert data["ssh_username"] == "admin"
    assert "api_key" not in data
    assert "api_key_enc" not in data
    assert "ssh_password_enc" not in data
    # listing must not leak secrets either
    listing = await client.get("/api/nodes", headers=admin_headers)
    text = listing.text
    assert "mock-core-key" not in text
    assert "api_key_enc" not in text
