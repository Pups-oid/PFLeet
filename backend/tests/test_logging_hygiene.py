from __future__ import annotations

from typing import Any

import httpx

from app import mock_pfsense


async def test_node_auth_events_in_audit(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    polled = await client.post(f"/api/nodes/{core_node['id']}/poll", headers=admin_headers)
    assert polled.status_code == 200
    audit = (
        await client.get("/api/audit?limit=200", headers=admin_headers)
    ).json()
    node_auth = [
        e for e in audit if e["action"].startswith("node.auth.login")
    ]
    assert node_auth, "auth events from pfSense auth.log must appear in the audit log"
    assert {"node.auth.login_success", "node.auth.login_failed"} <= {
        e["action"] for e in node_auth
    }
    for entry in node_auth:
        assert entry["node_id"] == core_node["id"]
        assert entry["username"]
        assert entry["ip_address"]
        assert entry["details"]
        assert entry["created_at"]
    success = next(e for e in node_auth if e["action"] == "node.auth.login_success")
    assert success["ip_address"] == "10.10.0.5"
    failed = next(e for e in node_auth if e["action"] == "node.auth.login_failed")
    assert failed["ip_address"].startswith(("203.0.113.", "198.51.100."))

    # Polling again must not duplicate already-seen auth events
    count_before = len(
        [e for e in audit if e["action"].startswith("node.auth.login")]
    )
    await client.post(f"/api/nodes/{core_node['id']}/poll", headers=admin_headers)
    audit2 = (
        await client.get("/api/audit?limit=500", headers=admin_headers)
    ).json()
    node_auth2 = [e for e in audit2 if e["action"].startswith("node.auth.login")]
    # Mock appends new events on each auth-log read, so counts may grow,
    # but previously ingested records must remain unique by (node, user, ip, details).
    fingerprints = [
        (e["node_id"], e["username"], e["ip_address"], e["details"]) for e in node_auth2
    ]
    assert len(fingerprints) == len(set(fingerprints))
    assert len(node_auth2) >= count_before


async def test_central_remote_logging_dry_run_and_apply(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    operator_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    state = mock_pfsense.STATES["mock-core-key"]
    state["log_settings"]["enableremotelogging"] = False

    current = await client.get("/api/central/remote-logging", headers=admin_headers)
    assert current.status_code == 200, current.text
    node_item = current.json()["nodes"][0]
    assert node_item["ok"] is True
    assert node_item["config"]["enabled"] is False

    config = {
        "enabled": True,
        "remoteserver": "192.0.2.10",
        "remoteserver2": "192.0.2.11:514",
        "ipprotocol": "ipv4",
        "sourceip": "lan",
        "logall": False,
        "filter": True,
        "auth": True,
        "vpn": True,
        "system": True,
        "logconfigchanges": True,
    }
    forbidden = await client.post(
        "/api/central/remote-logging",
        headers=operator_headers,
        json={"config": config, "node_ids": [core_node["id"]]},
    )
    assert forbidden.status_code == 403

    dry = await client.post(
        "/api/central/remote-logging",
        headers=admin_headers,
        json={"config": config, "node_ids": [core_node["id"]], "dry_run": True},
    )
    assert dry.status_code == 200, dry.text
    assert dry.json()["results"][0]["ok"] is True
    assert state["log_settings"]["enableremotelogging"] is False

    invalid = await client.post(
        "/api/central/remote-logging",
        headers=admin_headers,
        json={"config": {"enabled": True, "remoteserver": ""}, "node_ids": [core_node["id"]]},
    )
    assert invalid.status_code == 400

    applied = await client.post(
        "/api/central/remote-logging",
        headers=admin_headers,
        json={"config": config, "node_ids": [core_node["id"]]},
    )
    assert applied.status_code == 200, applied.text
    assert applied.json()["results"][0]["ok"] is True
    settings = state["log_settings"]
    assert settings["enableremotelogging"] is True
    assert settings["remoteserver"] == "192.0.2.10"
    assert settings["remoteserver2"] == "192.0.2.11:514"
    assert settings["filter"] is True
    assert settings["auth"] is True
    assert settings["logconfigchanges"] is True

    current = (
        await client.get(
            f"/api/central/remote-logging?node_ids={core_node['id']}", headers=admin_headers
        )
    ).json()["nodes"][0]
    assert current["config"]["enabled"] is True
    assert current["config"]["remoteserver"] == "192.0.2.10"

    disabled = await client.post(
        "/api/central/remote-logging",
        headers=admin_headers,
        json={"config": {"enabled": False}, "node_ids": [core_node["id"]]},
    )
    assert disabled.status_code == 200
    assert state["log_settings"]["enableremotelogging"] is False


async def test_best_practice_hygiene_findings(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    await client.post(f"/api/nodes/{core_node['id']}/poll", headers=admin_headers)
    report = await client.get(
        f"/api/hygiene/nodes/{core_node['id']}", headers=admin_headers
    )
    assert report.status_code == 200, report.text
    data = report.json()
    codes = {f["code"] for f in data["findings"]}
    assert "tls_verification_disabled" in codes
    assert "rule_without_logging" in codes
    assert "nat_open_to_any" in codes
    assert data["counts"]["warning"] >= 1
    for finding in data["findings"]:
        assert finding["severity"] in ("critical", "warning", "info")
        assert finding["recommendation"]
        assert finding["title"]

    summary = await client.get("/api/hygiene/summary", headers=admin_headers)
    assert summary.status_code == 200
    payload = summary.json()
    assert payload["totals"]["warning"] >= 1
    assert 0 <= payload["score"] <= 100
    assert len(payload["nodes"]) == 1
