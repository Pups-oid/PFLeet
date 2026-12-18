from __future__ import annotations

from typing import Any

import httpx

from app import mock_pfsense


async def _create_rule(client: httpx.AsyncClient, headers: dict[str, str], node_id: int) -> dict[str, Any]:
    response = await client.post(
        f"/api/nodes/{node_id}/firewall/rules",
        headers=headers,
        json={
            "type": "pass",
            "interface": ["lan"],
            "ipprotocol": "inet",
            "protocol": "tcp",
            "source": "lan",
            "destination": "any",
            "destination_port": "8443",
            "descr": "Verify me",
            "log": True,
        },
    )
    assert response.status_code == 200, response.text
    return response.json()["rule"]


async def test_local_rule_verification_pending_apply_drift_and_cleanup(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    node_id = core_node["id"]
    rule = await _create_rule(client, admin_headers, node_id)

    results = (
        await client.get(f"/api/verification/results?node_id={node_id}", headers=admin_headers)
    ).json()
    mine = next(r for r in results if r["object_type"] == "local_rule" and r["object_key"] == f"rule:{rule['id']}")
    assert mine["status"] == "pending_apply"
    assert mine["applied"] is False
    assert mine["checked_at"] is not None

    applied = await client.post(
        f"/api/nodes/{node_id}/firewall/apply", headers=admin_headers
    )
    assert applied.status_code == 200, applied.text
    results = (
        await client.get(f"/api/verification/results?node_id={node_id}", headers=admin_headers)
    ).json()
    mine = next(r for r in results if r["object_key"] == f"rule:{rule['id']}")
    assert mine["status"] == "verified"
    assert mine["applied"] is True
    assert mine["last_success_at"] is not None
    summary_ok = (await client.get("/api/verification/summary", headers=admin_headers)).json()
    assert summary_ok["statuses"]["verified"] >= 1
    assert summary_ok["sync_to_verified_ms"]["samples"] >= 1

    # Simulate an out-of-band change on pfSense: Pfleet did not make this edit.
    state = mock_pfsense.STATES["mock-core-key"]
    for item in state["rules"]:
        if item.get("descr") == "Verify me":
            item["destination_port"] = "9999"
    run = await client.post(
        "/api/verification/run", headers=admin_headers, json={"node_id": node_id}
    )
    assert run.status_code == 200, run.text
    assert run.json()["ok"] is True
    results = (
        await client.get(f"/api/verification/results?node_id={node_id}", headers=admin_headers)
    ).json()
    mine = next(r for r in results if r["object_key"] == f"rule:{rule['id']}")
    assert mine["status"] == "drifted"
    assert mine["diff"]["destination_port"] == {"expected": "8443", "actual": "9999"}
    summary = (await client.get("/api/verification/summary", headers=admin_headers)).json()
    assert summary["total"] >= 1
    assert summary["statuses"]["drifted"] >= 1
    alerts = (await client.get("/api/alerts?status=active", headers=admin_headers)).json()
    assert any(a["type"] == "policy_verification" for a in alerts)

    history = (
        await client.get(
            f"/api/verification/history?node_id={node_id}&object_type=local_rule&object_key=rule:{rule['id']}",
            headers=admin_headers,
        )
    ).json()
    assert {h["status"] for h in history} >= {"pending_apply", "verified", "drifted"}

    deleted = await client.delete(
        f"/api/nodes/{node_id}/firewall/rules/{rule['id']}", headers=admin_headers
    )
    assert deleted.status_code == 200
    results = (
        await client.get(f"/api/verification/results?node_id={node_id}", headers=admin_headers)
    ).json()
    assert not any(r["object_key"] == f"rule:{rule['id']}" for r in results)


async def test_central_rule_and_local_alias_verification(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    operator_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    node_id = core_node["id"]
    created = await client.post(
        "/api/central/rules",
        headers=admin_headers,
        json={
            "name": "Central verify",
            "spec": {
                "type": "pass",
                "interface": ["lan"],
                "ipprotocol": "inet",
                "protocol": "tcp",
                "source": "lan",
                "destination": "any",
                "destination_port": "9443",
                "descr": "Central verify",
            },
            "target_node_ids": [node_id],
        },
    )
    assert created.status_code == 200, created.text
    uid = created.json()["rule"]["uid"]
    results = (
        await client.get("/api/verification/results?object_type=central_rule", headers=admin_headers)
    ).json()
    mine = next(r for r in results if r["object_key"] == uid)
    assert mine["status"] == "pending_apply"
    applied = await client.post(
        "/api/central/firewall/apply", headers=admin_headers, json={"node_ids": [node_id]}
    )
    assert applied.status_code == 200
    results = (
        await client.get("/api/verification/results?object_type=central_rule", headers=admin_headers)
    ).json()
    assert next(r for r in results if r["object_key"] == uid)["status"] == "verified"

    alias = await client.post(
        f"/api/nodes/{node_id}/firewall/aliases",
        headers=operator_headers,
        json={
            "name": "VERIFY_ALIAS",
            "type": "network",
            "address": ["10.77.0.0/24"],
            "detail": ["Verify"],
            "descr": "Verify alias",
        },
    )
    assert alias.status_code == 200, alias.text
    alias_id = alias.json()["alias"]["id"]
    results = (
        await client.get("/api/verification/results?object_type=local_alias", headers=admin_headers)
    ).json()
    mine = next(r for r in results if r["object_key"] == f"alias:{alias_id}")
    assert mine["status"] == "pending_apply"
    applied = await client.post(
        f"/api/nodes/{node_id}/firewall/apply", headers=operator_headers
    )
    assert applied.status_code == 200
    results = (
        await client.get("/api/verification/results?object_type=local_alias", headers=admin_headers)
    ).json()
    assert next(r for r in results if r["object_key"] == f"alias:{alias_id}")["status"] == "verified"

    summary = (await client.get("/api/verification/summary", headers=admin_headers)).json()
    assert summary["runtime"]["logged_trackers"] >= 0
    assert "sync_to_verified_ms" in summary
    assert "p50" in summary["sync_to_verified_ms"]
    node_row = next(n for n in summary["nodes"] if n["node_id"] == node_id)
    assert node_row["total"] >= 2
    assert node_row["verified"] >= 2


async def test_viewer_cannot_run_verification_but_can_read_summary(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    viewer_headers: dict[str, str],
) -> None:
    assert (await client.get("/api/verification/summary", headers=viewer_headers)).status_code == 200
    assert (await client.get("/api/verification/results", headers=viewer_headers)).status_code == 200
    denied = await client.post("/api/verification/run", headers=viewer_headers, json={})
    assert denied.status_code == 403
