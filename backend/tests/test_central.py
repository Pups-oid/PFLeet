from __future__ import annotations

from typing import Any

import httpx


async def _create_edge(client: httpx.AsyncClient, headers: dict[str, str]) -> dict[str, Any]:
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


async def test_central_rule_sync_drift_and_stats(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    edge = await _create_edge(client, admin_headers)
    for node in (core_node, edge):
        poll = await client.post(f"/api/nodes/{node['id']}/poll", headers=admin_headers)
        assert poll.status_code == 200

    spec = {
        "type": "pass",
        "interface": ["lan"],
        "ipprotocol": "inet",
        "protocol": "tcp",
        "source": "lan",
        "destination": "any",
        "destination_port": "443",
        "descr": "Central HTTPS outbound",
        "log": True,
    }
    # Dry-run must not persist anything
    dry = await client.post(
        "/api/central/rules",
        headers=admin_headers,
        json={"name": "HTTPS out", "spec": spec, "target_node_ids": "all", "dry_run": True},
    )
    assert dry.status_code == 200, dry.text
    assert dry.json()["dry_run"] is True
    assert all(r["action"] == "would_create" for r in dry.json()["results"])
    assert (await client.get("/api/central/rules", headers=admin_headers)).json() == []

    created = await client.post(
        "/api/central/rules",
        headers=admin_headers,
        json={
            "name": "HTTPS out",
            "spec": spec,
            "target_node_ids": [core_node["id"], edge["id"]],
        },
    )
    assert created.status_code == 200, created.text
    body = created.json()
    rule = body["rule"]
    assert rule["uid"].startswith("CR-")
    assert len(rule["targets"]) == 2
    assert all(t["sync_status"] == "synced" for t in rule["targets"])
    assert {r["action"] for r in body["results"]} == {"created"}
    central_tracker = rule["tracker"]

    # Each node got the same tracker and UID-prefixed description
    for node in (core_node, edge):
        rules = (
            await client.get(f"/api/nodes/{node['id']}/firewall/rules", headers=admin_headers)
        ).json()["rules"]
        pushed = next(r for r in rules if r["descr"].startswith(f"[{rule['uid']}]"))
        assert pushed["tracker"] == central_tracker
        assert pushed["descr"].endswith("Central HTTPS outbound")

    # Drift detection reports in_sync, then driven by local modification
    drift = await client.get(
        f"/api/central/rules/{rule['id']}/drift", headers=admin_headers
    )
    assert drift.status_code == 200
    assert {d["state"] for d in drift.json()["drift"]} == {"in_sync"}

    core_rules = (
        await client.get(
            f"/api/nodes/{core_node['id']}/firewall/rules", headers=admin_headers
        )
    ).json()["rules"]
    local = next(r for r in core_rules if r["descr"].startswith(f"[{rule['uid']}]"))
    changed = await client.patch(
        f"/api/nodes/{core_node['id']}/firewall/rules/{local['id']}",
        headers=admin_headers,
        json={"destination_port": "8443"},
    )
    assert changed.status_code == 200
    drift = (
        await client.get(f"/api/central/rules/{rule['id']}/drift", headers=admin_headers)
    ).json()["drift"]
    core_state = next(d for d in drift if d["node_id"] == core_node["id"])
    edge_state = next(d for d in drift if d["node_id"] == edge["id"])
    assert core_state["state"] == "drifted"
    assert core_state["diff"]["destination_port"] == {"expected": "443", "actual": "8443"}
    assert edge_state["state"] == "in_sync"

    synced = await client.post(
        f"/api/central/rules/{rule['id']}/sync", headers=admin_headers, json={}
    )
    assert synced.status_code == 200, synced.text
    assert {r["action"] for r in synced.json()["results"]} == {"updated"}
    drift = (
        await client.get(f"/api/central/rules/{rule['id']}/drift", headers=admin_headers)
    ).json()["drift"]
    assert {d["state"] for d in drift} == {"in_sync"}

    # Manual apply across selected nodes creates pre-change backups
    applied = await client.post(
        "/api/central/firewall/apply",
        headers=admin_headers,
        json={"node_ids": [core_node["id"], edge["id"]]},
    )
    assert applied.status_code == 200, applied.text
    results = applied.json()["results"]
    assert len(results) == 2
    for item in results:
        assert item["ok"] is True
        assert item["applied"]["applied"] is True
        assert item["backup_id"] is not None

    # Statistics: each stats fetch consumes the mock's logged traffic lines
    central_stats: dict[str, Any] | None = None
    for _ in range(6):
        for node in (core_node, edge):
            await client.get(
                f"/api/nodes/{node['id']}/rule-stats", headers=admin_headers
            )
        stats = (
            await client.get(
                f"/api/central/rules/{rule['id']}/stats", headers=admin_headers
            )
        ).json()["stats"]
        if stats["total_hits"] > 0:
            central_stats = stats
            break
    assert central_stats is not None
    assert central_stats["total_hits"] >= 2
    assert central_stats["total_bytes"] > 0
    assert len(central_stats["by_node"]) == 2
    assert all(item["hits"] > 0 for item in central_stats["by_node"])

    overview = await client.get("/api/stats/rules", headers=admin_headers)
    assert overview.status_code == 200
    overview_data = overview.json()
    entry = next(
        r for r in overview_data["central_rules"] if r["id"] == rule["id"]
    )
    assert entry["stats"]["total_hits"] > 0
    assert overview_data["nodes"]
    assert overview_data["nodes"][0]["rules"]

    # Node-level rule stats are joined with live rules
    node_stats = await client.get(
        f"/api/nodes/{core_node['id']}/rule-stats", headers=admin_headers
    )
    assert node_stats.status_code == 200
    pushed_stats = next(
        r for r in node_stats.json()["rules"] if r["tracker"] == central_tracker
    )
    assert pushed_stats["hits"] > 0
    assert pushed_stats["bytes"] > 0

    # Viewer cannot mutate central rules
    viewer = await client.post(
        "/api/users",
        headers=admin_headers,
        json={"username": "viewer2", "password": "secret123", "role": "viewer"},
    )
    assert viewer.status_code == 200
    token = (
        await client.post(
            "/api/auth/login", json={"username": "viewer2", "password": "secret123"}
        )
    ).json()["access_token"]
    forbidden = await client.post(
        "/api/central/rules",
        headers={"Authorization": f"Bearer {token}"},
        json={"name": "x", "spec": spec, "target_node_ids": "all"},
    )
    assert forbidden.status_code == 403

    # Delete removes the rule from every node and from the central inventory
    deleted = await client.delete(
        f"/api/central/rules/{rule['id']}", headers=admin_headers
    )
    assert deleted.status_code == 200, deleted.text
    assert all(r["ok"] for r in deleted.json()["results"])
    for node in (core_node, edge):
        rules = (
            await client.get(f"/api/nodes/{node['id']}/firewall/rules", headers=admin_headers)
        ).json()["rules"]
        assert not any(r["descr"].startswith(f"[{rule['uid']}]") for r in rules)
    assert (await client.get("/api/central/rules", headers=admin_headers)).json() == []


async def test_central_alias_sync_drift_and_delete(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    edge = await _create_edge(client, admin_headers)
    spec = {
        "type": "network",
        "descr": "Central admin networks",
        "address": ["10.50.0.0/24", "192.168.50.0/24"],
        "detail": ["HQ", "VPN"],
    }
    dry = await client.post(
        "/api/central/aliases",
        headers=admin_headers,
        json={
            "name": "CENTRAL_ADMINS",
            "spec": spec,
            "target_node_ids": [core_node["id"], edge["id"]],
            "dry_run": True,
        },
    )
    assert dry.status_code == 200, dry.text
    assert all(r["action"] == "would_create" for r in dry.json()["results"])
    assert (await client.get("/api/central/aliases", headers=admin_headers)).json() == []

    created = await client.post(
        "/api/central/aliases",
        headers=admin_headers,
        json={
            "name": "CENTRAL_ADMINS",
            "spec": spec,
            "target_node_ids": [core_node["id"], edge["id"]],
        },
    )
    assert created.status_code == 200, created.text
    alias = created.json()["alias"]
    assert alias["uid"].startswith("CA-")
    assert len(alias["targets"]) == 2
    for node in (core_node, edge):
        aliases = (
            await client.get(f"/api/nodes/{node['id']}/firewall/aliases", headers=admin_headers)
        ).json()["aliases"]
        pushed = next(a for a in aliases if a["name"] == "CENTRAL_ADMINS")
        assert pushed["address"] == ["10.50.0.0/24", "192.168.50.0/24"]

    drift = (
        await client.get(
            f"/api/central/aliases/{alias['id']}/drift", headers=admin_headers
        )
    ).json()["drift"]
    assert {d["state"] for d in drift} == {"in_sync"}

    # Local change on one node is detected as drift
    core_aliases = (
        await client.get(
            f"/api/nodes/{core_node['id']}/firewall/aliases", headers=admin_headers
        )
    ).json()["aliases"]
    local = next(a for a in core_aliases if a["name"] == "CENTRAL_ADMINS")
    await client.patch(
        f"/api/nodes/{core_node['id']}/firewall/aliases/{local['id']}",
        headers=admin_headers,
        json={"address": ["10.60.0.0/24"], "detail": ["HQ"]},
    )
    drift = (
        await client.get(
            f"/api/central/aliases/{alias['id']}/drift", headers=admin_headers
        )
    ).json()["drift"]
    core_state = next(d for d in drift if d["node_id"] == core_node["id"])
    assert core_state["state"] == "drifted"
    assert core_state["diff"]["address"]["actual"] == ["10.60.0.0/24"]

    # Central update pushes the new definition to selected nodes
    updated = await client.patch(
        f"/api/central/aliases/{alias['id']}",
        headers=admin_headers,
        json={
            "spec": {"address": ["10.70.0.0/24"], "detail": ["HQ new"]},
            "target_node_ids": [core_node["id"], edge["id"]],
        },
    )
    assert updated.status_code == 200, updated.text
    results = updated.json()["results"]
    assert {r["action"] for r in results} == {"updated"}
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
    for node in (core_node, edge):
        aliases = (
            await client.get(f"/api/nodes/{node['id']}/firewall/aliases", headers=admin_headers)
        ).json()["aliases"]
        assert not any(a["name"] == "CENTRAL_ADMINS" for a in aliases)
