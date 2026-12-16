"""End-to-end smoke check against a locally running Pfleet preview over HTTPS."""

from __future__ import annotations

import sys
import time

import httpx

BASE = "https://127.0.0.1:9999"


def main() -> int:
    client = httpx.Client(base_url=BASE, verify=False, timeout=60.0)
    for _ in range(40):
        try:
            if client.get("/api/health").status_code == 200:
                break
        except Exception:
            pass
        time.sleep(1)
    else:
        print("FAIL: preview is not reachable over HTTPS")
        return 1
    print("OK https health:", client.get("/api/health").json())

    index = client.get("/")
    assert index.status_code == 200
    assert "strict-transport-security" in {k.lower() for k in index.headers.keys()}
    assert "content-security-policy" in {k.lower() for k in index.headers.keys()}
    print("OK HTTPS headers + SPA index")

    login = client.post("/api/auth/login", json={"username": "admin", "password": "admin"})
    assert login.status_code == 200, login.text
    client.headers["Authorization"] = "Bearer " + login.json()["access_token"]

    nodes = client.get("/api/nodes").json()
    assert len(nodes) == 2
    for node in nodes:
        polled = client.post(f"/api/nodes/{node['id']}/poll")
        assert polled.status_code == 200 and polled.json()["status"] == "online"
    print("OK nodes:", [n["name"] for n in nodes])

    # Central rule: dry-run, create, apply, drift, stats
    spec = {
        "type": "pass",
        "interface": ["lan"],
        "ipprotocol": "inet",
        "protocol": "tcp",
        "source": "lan",
        "destination": "any",
        "destination_port": "443",
        "descr": "Demo central HTTPS",
        "log": True,
    }
    dry = client.post(
        "/api/central/rules",
        json={"name": "Demo HTTPS", "spec": spec, "target_node_ids": "all", "dry_run": True},
    )
    assert dry.status_code == 200 and dry.json()["dry_run"] is True, dry.text
    created = client.post(
        "/api/central/rules",
        json={"name": "Demo HTTPS", "spec": spec, "target_node_ids": "all"},
    )
    assert created.status_code == 200, created.text
    rule = created.json()["rule"]
    assert all(r["ok"] for r in created.json()["results"])
    drift = client.get(f"/api/central/rules/{rule['id']}/drift").json()["drift"]
    assert {d["state"] for d in drift} == {"in_sync"}
    applied = client.post("/api/central/firewall/apply", json={"node_ids": "all"})
    assert applied.status_code == 200 and all(r["ok"] for r in applied.json()["results"])
    print("OK central rule:", rule["uid"], "tracker", rule["tracker"])

    # Stats: poll nodes and read rule stats until the central rule has hits
    stats = None
    for _ in range(8):
        for node in nodes:
            client.post(f"/api/nodes/{node['id']}/poll")
            client.get(f"/api/nodes/{node['id']}/rule-stats")
        stats = client.get(f"/api/central/rules/{rule['id']}/stats").json()["stats"]
        if stats["total_hits"] > 0:
            break
    assert stats and stats["total_hits"] > 0, "expected rule hits in statistics"
    print("OK rule stats: hits", stats["total_hits"], "bytes", stats["total_bytes"])

    # Central alias
    alias_spec = {
        "type": "network",
        "descr": "Pfleet demo networks",
        "address": ["10.99.0.0/24"],
        "detail": ["Demo"],
    }
    alias = client.post(
        "/api/central/aliases",
        json={"name": "PFLEET_DEMO_NETS", "spec": alias_spec, "target_node_ids": "all"},
    )
    assert alias.status_code == 200, alias.text
    print("OK central alias:", alias.json()["alias"]["uid"])

    url_alias = client.post(
        "/api/central/aliases",
        json={
            "name": "PFLEET_DYNAMIC_NETS",
            "spec": {
                "type": "urltable",
                "descr": "Dynamic subnets from URL",
                "url": "https://example.com/pfleet/demo-subnets.txt",
                "updatefreq": 7,
            },
            "target_node_ids": "all",
        },
    )
    assert url_alias.status_code == 200, url_alias.text
    url_alias_id = url_alias.json()["alias"]["id"]
    drift = client.get(f"/api/central/aliases/{url_alias_id}/drift").json()["drift"]
    assert {d["state"] for d in drift} == {"in_sync"}
    node_aliases = client.get(f"/api/nodes/{nodes[0]['id']}/firewall/aliases").json()["aliases"]
    assert any(a["name"] == "PFLEET_DYNAMIC_NETS" and a["type"] == "urltable" for a in node_aliases)
    print("OK central URL-table alias:", url_alias.json()["alias"]["uid"])

    # Read-only VLAN / route inventory with drift and conflicts
    vlans = client.get("/api/network/vlans").json()
    assert len(vlans["nodes"]) == 2 and vlans["tags"]
    assert any(i["code"] == "vlan_descr_mismatch" for i in vlans["issues"])
    routes = client.get("/api/network/routes").json()
    assert len(routes["nodes"]) == 2 and routes["networks"]
    assert any(i["code"] == "route_overlap" for i in routes["issues"])
    print("OK VLAN/route inventory: issues", len(vlans["issues"]), len(routes["issues"]))

    # Packages: catalog + Zabbix agent/proxy profiles
    profiles = client.get("/api/packages/profiles").json()["profiles"]
    assert {"zabbix-agent", "zabbix-proxy"} <= {p["id"] for p in profiles}
    catalog = client.get("/api/packages/catalog").json()
    assert catalog["nodes"] and catalog["packages"]
    agent = client.post(
        "/api/packages/configure",
        json={
            "profile_id": "zabbix-agent",
            "config": {
                "enabled": True,
                "server": "10.10.0.50",
                "server_active": "10.10.0.50:10051",
                "listen_port": 10050,
                "hostname": "",
            },
            "node_ids": "all",
            "ensure_installed": True,
        },
    )
    assert agent.status_code == 200 and all(r["ok"] for r in agent.json()["results"]), agent.text
    proxy = client.post(
        "/api/packages/configure",
        json={
            "profile_id": "zabbix-proxy",
            "config": {
                "enabled": True,
                "server": "10.10.0.50",
                "hostname": "pfleet-demo-proxy",
                "listen_port": 10051,
                "proxy_mode": "0",
            },
            "node_ids": "all",
            "ensure_installed": True,
        },
    )
    assert proxy.status_code == 200 and all(r["ok"] for r in proxy.json()["results"]), proxy.text
    deployments = client.get("/api/packages/deployments").json()
    assert len(deployments) == 4
    print("OK packages: Zabbix agent + proxy installed and configured on 2 nodes")

    # Remote logging
    current = client.get("/api/central/remote-logging").json()["nodes"]
    assert current and current[0]["ok"]
    config = {
        "enabled": True,
        "remoteserver": "192.0.2.10",
        "ipprotocol": "ipv4",
        "sourceip": "lan",
        "filter": True,
        "auth": True,
        "vpn": True,
        "system": True,
        "logall": False,
        "logconfigchanges": True,
    }
    dry_log = client.post(
        "/api/central/remote-logging",
        json={"config": config, "node_ids": "all", "dry_run": True},
    )
    assert dry_log.status_code == 200 and all(r["ok"] for r in dry_log.json()["results"])
    applied_log = client.post(
        "/api/central/remote-logging",
        json={"config": config, "node_ids": "all"},
    )
    assert applied_log.status_code == 200 and all(r["ok"] for r in applied_log.json()["results"])
    current = client.get("/api/central/remote-logging").json()["nodes"]
    assert all(n["config"]["enabled"] and n["config"]["remoteserver"] == "192.0.2.10" for n in current)
    print("OK remote logging configured on all nodes")

    # Node auth events in audit
    audit = client.get("/api/audit?limit=500").json()
    node_auth = [e for e in audit if e["action"].startswith("node.auth.login")]
    assert node_auth, "expected node auth events in audit log"
    assert any(e["action"] == "node.auth.login_success" for e in node_auth)
    assert any(e["action"] == "node.auth.login_failed" for e in node_auth)
    assert all(e["ip_address"] and e["username"] for e in node_auth)
    print("OK node auth audit events:", len(node_auth))

    # Best practices
    hygiene = client.get("/api/hygiene/summary").json()
    assert hygiene["nodes"] and hygiene["totals"]["warning"] + hygiene["totals"]["info"] > 0
    print("OK hygiene score:", hygiene["score"], "totals:", hygiene["totals"])

    stats_overview = client.get("/api/stats/rules").json()
    assert stats_overview["central_rules"]
    print("OK stats overview:", len(stats_overview["central_rules"]), "central rules")
    print("SMOKE OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
