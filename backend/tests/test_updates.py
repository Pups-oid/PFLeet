from __future__ import annotations

import httpx


async def test_updates_refresh_and_packages(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    operator_headers: dict[str, str],
    core_node: dict,
) -> None:
    node_id = core_node["id"]

    refreshed = await client.post(
        f"/api/nodes/{node_id}/updates/refresh", headers=operator_headers
    )
    assert refreshed.status_code == 200, refreshed.text
    data = refreshed.json()
    assert data["version"]["version"] == "2.7.2-RELEASE"
    names = [p["name"] for p in data["packages"]]
    assert "pfSense-pkg-RESTAPI" in names
    assert any(p["update_available"] for p in data["packages"])
    assert any(not p["installed"] for p in data["available_packages"])

    # Only admins may change packages
    forbidden = await client.post(
        f"/api/nodes/{node_id}/updates/packages",
        headers=operator_headers,
        json={"name": "pfSense-pkg-Suricata"},
    )
    assert forbidden.status_code == 403

    installed = await client.post(
        f"/api/nodes/{node_id}/updates/packages",
        headers=admin_headers,
        json={"name": "pfSense-pkg-Suricata"},
    )
    assert installed.status_code == 200, installed.text
    refreshed = await client.post(
        f"/api/nodes/{node_id}/updates/refresh", headers=admin_headers
    )
    names = [p["name"] for p in refreshed.json()["packages"]]
    assert "pfSense-pkg-Suricata" in names

    removed = await client.delete(
        f"/api/nodes/{node_id}/updates/packages/pfSense-pkg-Suricata",
        headers=admin_headers,
    )
    assert removed.status_code == 200
    refreshed = await client.post(
        f"/api/nodes/{node_id}/updates/refresh", headers=admin_headers
    )
    names = [p["name"] for p in refreshed.json()["packages"]]
    assert "pfSense-pkg-Suricata" not in names

    # Upgrade an installed package using POST by name
    upgraded = await client.post(
        f"/api/nodes/{node_id}/updates/packages",
        headers=admin_headers,
        json={"name": "pfSense-pkg-OpenVPN-client-export"},
    )
    assert upgraded.status_code == 200
    refreshed = await client.post(
        f"/api/nodes/{node_id}/updates/refresh", headers=admin_headers
    )
    packages = refreshed.json()["packages"]
    assert not any(p["update_available"] for p in packages)

    # System update requires explicit confirmation
    no_confirm = await client.post(
        f"/api/nodes/{node_id}/updates/system", headers=admin_headers, json={}
    )
    assert no_confirm.status_code == 400
    confirmed = await client.post(
        f"/api/nodes/{node_id}/updates/system",
        headers=admin_headers,
        json={"confirm": True},
    )
    assert confirmed.status_code == 200

    stored = await client.get(
        f"/api/nodes/{node_id}/updates", headers=admin_headers
    )
    assert stored.status_code == 200
    assert stored.json()["version_str"] == "2.7.2-RELEASE"
