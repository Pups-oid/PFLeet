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
    assert response.status_code == 200, response.text
    return response.json()


async def test_url_table_alias_per_node_crud(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    node_id = core_node["id"]
    url = f"/api/nodes/{node_id}/firewall/aliases"

    aliases = (await client.get(url, headers=admin_headers)).json()["aliases"]
    dynamic = next(a for a in aliases if a["name"] == "DYNAMIC_SUBNETS")
    assert dynamic["type"] == "urltable"
    assert dynamic["url"] == "https://example.com/pfleet/subnets.txt"
    assert dynamic["updatefreq"] == "7"
    assert dynamic["id"] == "url:DYNAMIC_SUBNETS"

    # Validation
    bad = await client.post(
        url,
        headers=admin_headers,
        json={"name": "BAD_URL", "type": "urltable", "descr": "x", "url": "not-a-url"},
    )
    assert bad.status_code == 400
    bad_freq = await client.post(
        url,
        headers=admin_headers,
        json={
            "name": "BAD_FREQ",
            "type": "urltable",
            "url": "https://example.com/list.txt",
            "updatefreq": 0,
        },
    )
    assert bad_freq.status_code == 400

    created = await client.post(
        url,
        headers=admin_headers,
        json={
            "name": "TEST_URL_NETS",
            "type": "urltable",
            "descr": "Dynamic subnets test",
            "url": "https://example.com/test-subnets.txt",
            "updatefreq": 3,
        },
    )
    assert created.status_code == 200, created.text
    alias = created.json()["alias"]
    assert alias["id"] == "url:TEST_URL_NETS"
    assert alias["type"] == "urltable"
    assert alias["url"] == "https://example.com/test-subnets.txt"

    # Persisted in config.xml and visible in the list
    config = mock_pfsense.STATES["mock-core-key"]
    stored = next(a for a in config["url_aliases"] if a["name"] == "TEST_URL_NETS")
    assert stored["url"] == "https://example.com/test-subnets.txt"
    assert stored["updatefreq"] == "3"
    aliases = (await client.get(url, headers=admin_headers)).json()["aliases"]
    assert any(a["name"] == "TEST_URL_NETS" for a in aliases)

    patched = await client.patch(
        f"{url}/url:TEST_URL_NETS",
        headers=admin_headers,
        json={
            "name": "TEST_URL_NETS",
            "type": "urltable",
            "descr": "Updated",
            "url": "https://example.com/updated.txt",
            "updatefreq": 5,
        },
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["alias"]["url"] == "https://example.com/updated.txt"
    stored = next(a for a in config["url_aliases"] if a["name"] == "TEST_URL_NETS")
    assert stored["updatefreq"] == "5"

    removed = await client.delete(
        f"{url}/url:TEST_URL_NETS", headers=admin_headers
    )
    assert removed.status_code == 200, removed.text
    assert not any(a["name"] == "TEST_URL_NETS" for a in config["url_aliases"])


async def test_central_url_table_alias_sync_drift_delete(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    edge = await _edge(client, admin_headers)
    spec = {
        "type": "urltable",
        "descr": "Central URL table",
        "url": "https://example.com/central-subnets.txt",
        "updatefreq": 4,
    }
    dry = await client.post(
        "/api/central/aliases",
        headers=admin_headers,
        json={
            "name": "CENTRAL_URL_NETS",
            "spec": spec,
            "target_node_ids": [core_node["id"], edge["id"]],
            "dry_run": True,
        },
    )
    assert dry.status_code == 200, dry.text
    assert {r["action"] for r in dry.json()["results"]} == {"would_create"}
    assert (await client.get("/api/central/aliases", headers=admin_headers)).json() == []

    created = await client.post(
        "/api/central/aliases",
        headers=admin_headers,
        json={
            "name": "CENTRAL_URL_NETS",
            "spec": spec,
            "target_node_ids": [core_node["id"], edge["id"]],
        },
    )
    assert created.status_code == 200, created.text
    alias = created.json()["alias"]
    assert alias["uid"].startswith("CA-")
    for key in ("mock-core-key", "mock-edge-key"):
        stored = next(
            a for a in mock_pfsense.STATES[key]["url_aliases"] if a["name"] == "CENTRAL_URL_NETS"
        )
        assert stored["url"] == "https://example.com/central-subnets.txt"
        assert stored["updatefreq"] == "4"
        assert stored["type"] == "urltable"

    drift = await client.get(
        f"/api/central/aliases/{alias['id']}/drift", headers=admin_headers
    )
    assert drift.status_code == 200
    assert {d["state"] for d in drift.json()["drift"]} == {"in_sync"}

    # Local drift: change URL directly in mock config
    core_url_alias = next(
        a for a in mock_pfsense.STATES["mock-core-key"]["url_aliases"] if a["name"] == "CENTRAL_URL_NETS"
    )
    core_url_alias["url"] = "https://example.com/local-change.txt"
    drift = (
        await client.get(
            f"/api/central/aliases/{alias['id']}/drift", headers=admin_headers
        )
    ).json()["drift"]
    core_state = next(d for d in drift if d["node_id"] == core_node["id"])
    edge_state = next(d for d in drift if d["node_id"] == edge["id"])
    assert core_state["state"] == "drifted"
    assert core_state["diff"]["url"]["actual"] == "https://example.com/local-change.txt"
    assert edge_state["state"] == "in_sync"

    # Central update syncs new URL to both nodes
    updated = await client.patch(
        f"/api/central/aliases/{alias['id']}",
        headers=admin_headers,
        json={
            "spec": {"url": "https://example.com/new-central.txt", "updatefreq": 10},
            "target_node_ids": [core_node["id"], edge["id"]],
        },
    )
    assert updated.status_code == 200, updated.text
    assert {r["action"] for r in updated.json()["results"]} == {"updated"}
    for key in ("mock-core-key", "mock-edge-key"):
        stored = next(
            a for a in mock_pfsense.STATES[key]["url_aliases"] if a["name"] == "CENTRAL_URL_NETS"
        )
        assert stored["url"] == "https://example.com/new-central.txt"
        assert stored["updatefreq"] == "10"
    drift = (
        await client.get(
            f"/api/central/aliases/{alias['id']}/drift", headers=admin_headers
        )
    ).json()["drift"]
    assert {d["state"] for d in drift} == {"in_sync"}

    deleted = await client.delete(
        f"/api/central/aliases/{alias['id']}", headers=admin_headers
    )
    assert deleted.status_code == 200, deleted.text
    for key in ("mock-core-key", "mock-edge-key"):
        assert not any(
            a["name"] == "CENTRAL_URL_NETS"
            for a in mock_pfsense.STATES[key]["url_aliases"]
        )


async def test_vlan_and_route_read_only_inventory(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    edge = await _edge(client, admin_headers)

    vlans = await client.get("/api/network/vlans", headers=admin_headers)
    assert vlans.status_code == 200, vlans.text
    data = vlans.json()
    assert {n["node_id"] for n in data["nodes"]} == {core_node["id"], edge["id"]}
    assert all(n["ok"] for n in data["nodes"])
    tag10 = next(t for t in data["tags"] if t["tag"] == 10)
    assert tag10["status"] == "warning"
    assert len(tag10["mismatched_nodes"]) == 1
    tag20 = next(t for t in data["tags"] if t["tag"] == 20)
    assert tag20["status"] == "info"
    assert edge["name"] in tag20["missing_nodes"]
    codes = {i["code"] for i in data["issues"]}
    assert "vlan_descr_mismatch" in codes
    assert "vlan_not_on_all_nodes" in codes

    routes = await client.get("/api/network/routes", headers=admin_headers)
    assert routes.status_code == 200, routes.text
    rdata = routes.json()
    assert {n["node_id"] for n in rdata["nodes"]} == {core_node["id"], edge["id"]}
    codes = {i["code"] for i in rdata["issues"]}
    assert "route_overlap" in codes
    assert "route_disabled" in codes
    assert "route_not_on_all_nodes" in codes
    partner = next(n for n in rdata["networks"] if n["network"] == "192.168.50.0/24")
    assert partner["status"] == "ok"
    assert partner["missing_nodes"] == []
    # Viewer can read inventory
    assert (await client.get("/api/network/vlans", headers=admin_headers)).status_code == 200
