from __future__ import annotations

import httpx


async def test_rules_crud_with_manual_apply(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict,
) -> None:
    node_id = core_node["id"]
    url = f"/api/nodes/{node_id}/firewall"

    rules = (await client.get(f"{url}/rules", headers=admin_headers)).json()["rules"]
    assert len(rules) == 6

    created = await client.post(
        f"{url}/rules",
        headers=admin_headers,
        json={
            "type": "pass",
            "interface": ["lan"],
            "ipprotocol": "inet",
            "protocol": "tcp",
            "source": "lan",
            "destination": "any",
            "destination_port": "2222",
            "descr": "Test rule",
        },
    )
    assert created.status_code == 200, created.text
    rule = created.json()["rule"]
    assert rule["descr"] == "Test rule"
    # allow rules are appended at the bottom and never shadow existing deny rules
    assert rule["id"] == 6
    rules = (await client.get(f"{url}/rules", headers=admin_headers)).json()["rules"]
    assert rules[-1]["descr"] == "Test rule"
    denied = await client.post(
        f"{url}/rules",
        headers=admin_headers,
        json={
            "type": "block",
            "interface": ["wan"],
            "ipprotocol": "inet",
            "protocol": "tcp",
            "source": "any",
            "destination": "any",
            "destination_port": "23",
            "descr": "Deny telnet",
        },
    )
    assert denied.status_code == 200, denied.text
    denied_rule = denied.json()["rule"]
    # deny rules take priority and are placed at the top
    assert denied_rule["id"] == 0
    rules = (await client.get(f"{url}/rules", headers=admin_headers)).json()["rules"]
    assert rules[0]["descr"] == "Deny telnet"
    rule = next(r for r in rules if r["descr"] == "Test rule")
    apply_status = (
        await client.get(f"{url}/apply", headers=admin_headers)
    ).json()
    assert apply_status["applied"] is False

    patched = await client.patch(
        f"{url}/rules/{rule['id']}",
        headers=admin_headers,
        json={"descr": "Renamed rule", "disabled": True},
    )
    assert patched.status_code == 200
    assert patched.json()["rule"]["descr"] == "Renamed rule"
    assert patched.json()["rule"]["disabled"] is True

    applied = await client.post(f"{url}/apply", headers=admin_headers)
    assert applied.status_code == 200
    apply_status = (await client.get(f"{url}/apply", headers=admin_headers)).json()
    assert apply_status["applied"] is True

    deleted = await client.delete(
        f"{url}/rules/{rule['id']}", headers=admin_headers
    )
    assert deleted.status_code == 200
    denied_now = await client.delete(
        f"{url}/rules/{denied_rule['id']}", headers=admin_headers
    )
    assert denied_now.status_code == 200
    rules = (await client.get(f"{url}/rules", headers=admin_headers)).json()["rules"]
    assert len(rules) == 6

    # validation errors
    invalid = await client.post(
        f"{url}/rules",
        headers=admin_headers,
        json={"type": "pass", "interface": [], "source": "any", "destination": "any"},
    )
    assert invalid.status_code == 400
    unknown = await client.post(
        f"{url}/rules",
        headers=admin_headers,
        json={"interface": ["lan"], "bogus_field": 1},
    )
    assert unknown.status_code == 400


async def test_aliases_crud(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    operator_headers: dict[str, str],
    core_node: dict,
) -> None:
    node_id = core_node["id"]
    url = f"/api/nodes/{node_id}/firewall"
    aliases = (await client.get(f"{url}/aliases", headers=admin_headers)).json()[
        "aliases"
    ]
    names = {a["name"] for a in aliases}
    assert {"WEB_SERVERS", "ALLOWED_ADMINS", "WEB_PORTS", "DYNAMIC_SUBNETS"} <= names
    assert len(aliases) == 4

    created = await client.post(
        f"{url}/aliases",
        headers=operator_headers,
        json={
            "name": "LAB_NETS",
            "type": "network",
            "descr": "Lab networks",
            "address": ["10.30.0.0/24", "10.31.0.0/24"],
            "detail": ["Lab A", "Lab B"],
        },
    )
    assert created.status_code == 200, created.text
    alias = created.json()["alias"]
    assert alias["name"] == "LAB_NETS"
    assert alias["id"] == 3

    patched = await client.patch(
        f"{url}/aliases/{alias['id']}",
        headers=operator_headers,
        json={"address": ["10.30.0.0/24"], "detail": ["Lab A"]},
    )
    assert patched.status_code == 200
    assert patched.json()["alias"]["address"] == ["10.30.0.0/24"]

    applied = await client.post(f"{url}/apply", headers=operator_headers)
    assert applied.status_code == 200

    deleted = await client.delete(
        f"{url}/aliases/{alias['id']}", headers=operator_headers
    )
    assert deleted.status_code == 200
    aliases = (await client.get(f"{url}/aliases", headers=admin_headers)).json()[
        "aliases"
    ]
    assert "LAB_NETS" not in {a["name"] for a in aliases}
    assert len(aliases) == 4

    bad_type = await client.post(
        f"{url}/aliases",
        headers=admin_headers,
        json={"name": "BAD", "type": "unknown"},
    )
    assert bad_type.status_code == 400


async def test_nat_port_forwarding_crud(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    operator_headers: dict[str, str],
    viewer_headers: dict[str, str],
    core_node: dict,
) -> None:
    node_id = core_node["id"]
    url = f"/api/nodes/{node_id}/firewall/nat/port_forwards"

    items = (await client.get(url, headers=viewer_headers)).json()["port_forwards"]
    assert len(items) == 2

    payload = {
        "interface": "wan",
        "protocol": "tcp",
        "source": "any",
        "destination": "wanip",
        "destination_port": "8081",
        "target": "10.20.0.20",
        "local_port": "80",
        "descr": "NAT test",
    }
    assert (
        await client.post(url, headers=viewer_headers, json=payload)
    ).status_code == 403
    created = await client.post(url, headers=operator_headers, json=payload)
    assert created.status_code == 200, created.text
    item = created.json()["port_forward"]
    assert item["id"] == 2
    assert item["descr"] == "NAT test"
    status = (
        await client.get(
            f"/api/nodes/{node_id}/firewall/apply", headers=admin_headers
        )
    ).json()
    assert status["applied"] is False

    patched = await client.patch(
        f"{url}/{item['id']}", headers=operator_headers, json={"local_port": "8080"}
    )
    assert patched.status_code == 200
    assert patched.json()["port_forward"]["local_port"] == "8080"

    applied = await client.post(
        f"/api/nodes/{node_id}/firewall/apply", headers=operator_headers
    )
    assert applied.status_code == 200

    deleted = await client.delete(
        f"{url}/{item['id']}", headers=operator_headers
    )
    assert deleted.status_code == 200
    items = (await client.get(url, headers=admin_headers)).json()["port_forwards"]
    assert len(items) == 2

    invalid = await client.post(
        url, headers=admin_headers, json={"interface": "wan", "protocol": "icmp"}
    )
    assert invalid.status_code == 400
