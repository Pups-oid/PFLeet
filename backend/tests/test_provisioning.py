from __future__ import annotations

from datetime import timedelta
from typing import Any

import httpx
from sqlalchemy import select

from app import mock_pfsense
from app.models import Node, ProvisioningSession, utcnow


def _iface(name: str, typ: str, ip: str = "", gateway: str = "", descr: str | None = None) -> dict[str, Any]:
    return {"interface": name, "type": typ, "ip_cidr": ip, "gateway": gateway, "descr": descr}


def _execute_payload(rule_id: int | None = None, alias_id: int | None = None) -> dict[str, Any]:
    return {
        "pfsense_hostname": "branch-new",
        "domain": "lab.local",
        "interfaces": [
            _iface("wan", "dhcp"),
            _iface("lan", "static", "10.50.0.1/24", descr="LAN 10.50"),
            _iface("opt1", "static", "10.60.0.1/24", descr="DMZ"),
        ],
        "mgmt_vlan": {
            "enabled": True,
            "parent_if": "igb2",
            "tag": 30,
            "ip_cidr": "10.99.30.1/24",
            "descr": "MGMT VLAN 30",
        },
        "dhcp": {
            "enabled": True,
            "interface": "opt3",
            "range_from": "10.99.30.100",
            "range_to": "10.99.30.200",
            "gateway": "10.99.30.1",
            "domain": "lab.local",
            "dnsserver": ["10.99.30.1"],
            "defaultleasetime": 86400,
            "maxleasetime": 86400,
        },
        "system_dns": {
            "dnsserver": ["1.1.1.1", "8.8.8.8"],
            "dnsallowoverride": False,
            "dnslocalhost": "local",
        },
        "dns_resolver": {"enable": True, "dnssec": True, "forwarding": False},
        "baseline_rules": {
            "allow_lan_icmp": True,
            "allow_lan_dns": True,
            "block_wan_ssh": True,
            "block_wan_web": False,
        },
        "central_rule_ids": [rule_id] if rule_id else [],
        "central_alias_ids": [alias_id] if alias_id else [],
    }


async def test_provisioning_full_flow_mock(
    client: httpx.AsyncClient, app: Any, admin_headers: dict[str, str], core_node: dict[str, Any]
) -> None:
    # Existing central policy that should be rolled out to the new node.
    alias_resp = await client.post(
        "/api/central/aliases",
        headers=admin_headers,
        json={
            "name": "BRANCH_NET",
            "spec": {"type": "network", "descr": "Branch network", "address": ["10.70.0.0/24"]},
            "target_node_ids": [core_node["id"]],
        },
    )
    assert alias_resp.status_code == 200, alias_resp.text
    alias_id = alias_resp.json()["alias"]["id"]
    rule_resp = await client.post(
        "/api/central/rules",
        headers=admin_headers,
        json={
            "name": "Branch HTTPS out",
            "spec": {
                "type": "pass",
                "interface": ["lan"],
                "source": "lan",
                "destination": "any",
                "protocol": "tcp",
                "destination_port": "443",
                "descr": "Allow HTTPS",
            },
            "target_node_ids": [core_node["id"]],
        },
    )
    assert rule_resp.status_code == 200, rule_resp.text
    rule_id = rule_resp.json()["rule"]["id"]

    created = await client.post(
        "/api/provisioning/sessions",
        headers=admin_headers,
        json={"mode": "mock", "node_name": "Office New", "rollback_seconds": 120},
    )
    assert created.status_code == 200, created.text
    sid = created.json()["id"]

    options = await client.get("/api/provisioning/options", headers=admin_headers)
    assert options.status_code == 200
    keys = {r["key"]: r for r in options.json()["builtin_rules"]}
    assert keys["allow_lan_icmp"]["default"] is True
    assert keys["block_wan_ssh"]["default"] is False
    assert any(r["id"] == rule_id and r["default"] is True for r in options.json()["central_rules"])

    discovered = await client.post(f"/api/provisioning/sessions/{sid}/discover", headers=admin_headers)
    assert discovered.status_code == 200, discovered.text
    d = discovered.json()
    assert d["status"] == "discovered"
    assert len(d["discovery"]["interfaces"]) == 4
    assert d["discovery"]["pfrest_installed"] is False
    assert "pfsense" not in d["credentials"]  # no secrets yet

    executed = await client.post(
        f"/api/provisioning/sessions/{sid}/execute",
        headers=admin_headers,
        json=_execute_payload(rule_id, alias_id),
    )
    assert executed.status_code == 200, executed.text
    ex = executed.json()
    assert ex["status"] == "awaiting_confirm"
    assert ex["rollback_deadline"] is not None
    steps = {s["key"]: s for s in ex["steps"]}
    for key in ("install_pfrest", "api_access", "rotate_admin", "identity", "dns", "interfaces", "management_vlan", "dhcp"):
        assert steps[key]["status"] == "ok", (key, steps[key])
    assert steps["firewall"]["status"] == "pending"
    assert ex["discovery"]["mgmt_vlan"]["interface"] == "opt3"
    assert ex["discovery"]["mgmt_vlan"]["vlanif"] == "igb2.30"
    assert ex["credentials"]["admin_password"] and ex["credentials"]["admin_password"] != "pfsense"
    node_id = ex["node_id"]
    assert node_id

    # Before confirmation the node is registered but disabled; state contains changes.
    async with app.state.runtime.session() as db:
        node = await db.get(Node, node_id)
        assert node is not None and node.enabled is False
    state = mock_pfsense.STATES["mock-bare-key"]
    assert state["hostname"] == "branch-new"
    assert state["users"]["admin"]["password"] != "pfsense"
    assert "pfleet-automation" in state["users"]
    assert state["installed"]["pfSense-pkg-RESTAPI"]
    assert state["system_dns"] == {
        "dnsallowoverride": False,
        "dnslocalhost": "local",
        "dnsserver": ["1.1.1.1", "8.8.8.8"],
    }
    assert state["dns_resolver"]["enable"] is True
    assert state["dns_resolver"]["dnssec"] is True
    assert state["dns_resolver"]["forwarding"] is False
    lan = next(i for i in state["interface_configs"] if i["if"] == "lan")
    assert lan["ipaddr"] == "10.50.0.1" and lan["subnet"] == "24"
    assert any(v["vlanif"] == "igb2.30" for v in state["vlans"])
    dhcp = next(s for s in state["dhcp_servers"] if s["interface"] == "opt3")
    assert dhcp["range_from"] == "10.99.30.100" and dhcp["range_to"] == "10.99.30.200"
    assert state["interfaces_applied"] is True and state["dhcp_applied"] is True

    confirmed = await client.post(f"/api/provisioning/sessions/{sid}/confirm", headers=admin_headers)
    assert confirmed.status_code == 200, confirmed.text
    done = confirmed.json()
    assert done["status"] == "completed", done
    report = done["report"]
    assert report["overall"] == "passed", report
    checks = {c["key"]: c for c in report["checks"]}
    for key in ("node_registered", "api", "pfrest_package", "admin_password_rotated", "admin_password_works", "identity", "system_dns", "dns_resolver", "interfaces_ip", "mgmt_vlan", "dhcp", "firewall_rules", "firewall_applied"):
        assert checks[key]["status"] == "pass", (key, checks[key])

    # Node is now enabled and visible in Pfleet; rules/aliases were deployed.
    nodes = (await client.get("/api/nodes", headers=admin_headers)).json()
    node_json = next(n for n in nodes if n["id"] == node_id)
    assert node_json["name"] == "Office New" and node_json["enabled"] is True
    assert any(v["vlanif"] == "igb2.30" for v in state["vlans"])
    assert any(s["interface"] == "opt3" for s in state["dhcp_servers"])
    descrs = {r["descr"] for r in state["rules"]}
    assert "Pfleet baseline: allow LAN ICMP" in descrs
    assert "Pfleet baseline: allow LAN DNS" in descrs
    assert "Pfleet baseline: block WAN SSH" in descrs
    assert "Pfleet baseline: block WAN WebGUI" not in descrs
    # Central rule/alias selected for rollout exist on the mock node.
    uid = rule_resp.json()["rule"]["uid"]
    assert any(str(d).startswith(f"[{uid}]") for d in descrs)
    assert any(a["name"] == "BRANCH_NET" for a in state["aliases"])
    assert state["applied"] is True

    # New node appears as a target of the existing central policy.
    aliases_central = (await client.get("/api/central/aliases", headers=admin_headers)).json()
    alias_row = next(a for a in aliases_central if a["id"] == alias_id)
    assert node_id in {t["node_id"] for t in alias_row["targets"]}
    rules_central = (await client.get("/api/central/rules", headers=admin_headers)).json()
    rule_row = next(r for r in rules_central if r["id"] == rule_id)
    assert node_id in {t["node_id"] for t in rule_row["targets"]}


async def test_provisioning_rollback_timer_restores_bare_state(
    client: httpx.AsyncClient, app: Any, admin_headers: dict[str, str]
) -> None:
    created = await client.post(
        "/api/provisioning/sessions",
        headers=admin_headers,
        json={"mode": "mock", "node_name": "Timer Node", "rollback_seconds": 60},
    )
    assert created.status_code == 200, created.text
    sid = created.json()["id"]
    assert (await client.post(f"/api/provisioning/sessions/{sid}/discover", headers=admin_headers)).status_code == 200
    ex = await client.post(
        f"/api/provisioning/sessions/{sid}/execute", headers=admin_headers, json=_execute_payload()
    )
    assert ex.status_code == 200, ex.text
    node_id = ex.json()["node_id"]
    assert node_id
    # Simulate that the admin never confirmed and the timer has elapsed.
    async with app.state.runtime.session() as db:
        session = await db.get(ProvisioningSession, sid)
        assert session is not None
        session.rollback_deadline = utcnow() - timedelta(seconds=1)
        await db.commit()

    checked = await client.get(f"/api/provisioning/sessions/{sid}", headers=admin_headers)
    assert checked.status_code == 200, checked.text
    data = checked.json()
    assert data["status"] == "rolled_back", data
    assert data["rollback_deadline"] is None
    # Node was removed from Pfleet and mock firewall returned to bare state.
    nodes = (await client.get("/api/nodes", headers=admin_headers)).json()
    assert all(n["id"] != node_id for n in nodes)
    state = mock_pfsense.STATES["mock-bare-key"]
    assert state["hostname"] == "pfsense"
    assert state["users"]["admin"]["password"] == "pfsense"
    assert state["vlans"] == []
    assert not any(r["descr"].startswith("Pfleet baseline") for r in state["rules"])
    assert state["users"]["admin"]["password"] == "pfsense"
    # Manual rollback endpoint is idempotent for already rolled back session.
    again = await client.post(f"/api/provisioning/sessions/{sid}/rollback", headers=admin_headers)
    assert again.status_code == 200 and again.json()["status"] == "rolled_back"


async def test_provisioning_is_admin_only(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    operator_headers: dict[str, str],
    viewer_headers: dict[str, str],
) -> None:
    for headers in (operator_headers, viewer_headers):
        assert (await client.get("/api/provisioning/options", headers=headers)).status_code == 403
        assert (await client.get("/api/provisioning/sessions", headers=headers)).status_code == 403
        resp = await client.post(
            "/api/provisioning/sessions", headers=headers, json={"mode": "mock", "node_name": "Nope"}
        )
        assert resp.status_code == 403


async def test_provisioning_requires_node_name(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    resp = await client.post(
        "/api/provisioning/sessions", headers=admin_headers, json={"mode": "mock", "node_name": "   "}
    )
    assert resp.status_code == 400
    assert "имя узла" in resp.json()["detail"].lower()
