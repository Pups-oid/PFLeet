from __future__ import annotations

from typing import Any

import httpx

from app.models import Node
from app.security import hash_password, verify_password
from app.services.firewall import (
    RULE_PROTOCOLS,
    sanitize_port_forward_payload,
    sanitize_rule_payload,
)
from app.services.log_cursor import CURSOR_WINDOW, fingerprint, select_new_lines
from app.services.rule_stats import parse_filterlog_line
from app.services.serializers import sanitize_vpn_data


def test_protocol_defaults_and_validation_match_pfrest() -> None:
    payload = sanitize_rule_payload({"interface": ["lan"]}, for_create=True)
    # pfREST has no "any" value in FirewallRule.protocol; omit it on create.
    assert "protocol" not in payload
    assert sanitize_rule_payload(
        {"interface": ["lan"], "protocol": "any"}, for_create=True
    ).get("protocol") is None
    assert sanitize_rule_payload(
        {"protocol": "any"}, for_create=False
    )["protocol"] is None
    assert "icmp6" not in RULE_PROTOCOLS
    assert sanitize_rule_payload(
        {"interface": ["lan"], "protocol": "ipv6"}, for_create=True
    )["protocol"] == "ipv6"
    try:
        sanitize_rule_payload(
            {"interface": ["lan"], "protocol": "icmp6"}, for_create=True
        )
    except ValueError:
        pass
    else:  # pragma: no cover
        raise AssertionError("icmp6 must be rejected: pfREST uses 'ipv6'")
    pf = sanitize_port_forward_payload(
        {
            "interface": "wan",
            "protocol": "tcp",
            "source": "any",
            "destination": "wanip",
            "target": "10.0.0.5",
            "local_port": "443",
            "natreflection": "purenat",
        },
        for_create=True,
    )
    assert pf["natreflection"] == "purenat"


def test_invalid_password_iterations_do_not_crash() -> None:
    assert verify_password("x", "pbkdf2_sha256$0$salt$deadbeef") is False
    assert verify_password("x", "pbkdf2_sha256$999999999$salt$deadbeef") is False
    assert verify_password("x", "pbkdf2_sha256$notanint$salt$deadbeef") is False
    stored = hash_password("correct-horse")
    assert verify_password("correct-horse", stored) is True
    assert verify_password("wrong", stored) is False


def test_sanitize_vpn_strips_wireguard_secrets() -> None:
    raw = {
        "wireguard_peers": [
            {"public_key": "pub", "preshared_key": "TOP-SECRET-PSK", "endpoint": "1.2.3.4:51820"}
        ],
        "wireguard_tunnels": [
            {"name": "wg0", "private_key": "PRIVATE", "peers": [{"preshared_key": "NESTED"}]}
        ],
        "ipsec_sas": [{"state": "ESTABLISHED", "encr_keysize": 256}],
    }
    clean = sanitize_vpn_data(raw)
    text = str(clean)
    assert "TOP-SECRET-PSK" not in text
    assert "PRIVATE" not in text
    assert "NESTED" not in text
    assert clean["wireguard_peers"][0]["public_key"] == "pub"
    assert clean["ipsec_sas"][0]["state"] == "ESTABLISHED"


def test_filterlog_ipv6_parsing() -> None:
    line = (
        "Dec 18 10:00:00 fw filterlog[123]: "
        "5,0,,123456789,igb0,match,block,in,6,0x00,0x00000,64,6,tcp,60,"
        "2001:db8::1,2001:db8::2,12345,443,0,S,1,1,1,1"
    )
    parsed = parse_filterlog_line(line)
    assert parsed is not None
    assert parsed["tracker"] == 123456789
    assert parsed["protocol"] == "tcp"
    assert parsed["length"] == 60
    assert parsed["src"] == "2001:db8::1"
    assert parsed["dst"] == "2001:db8::2"
    assert parsed["src_port"] == "12345"
    assert parsed["dst_port"] == "443"
    ipv4 = (
        "Dec 18 10:00:00 fw filterlog[124]: "
        "1,0,,1002,lan,match,pass,in,4,0x0,,64,1,0,DF,6,tcp,150,10.0.0.5,10.0.0.9,50000,443,0,S,1,1,1,1"
    )
    parsed4 = parse_filterlog_line(ipv4)
    assert parsed4 is not None and parsed4["length"] == 150
    assert parsed4["src"] == "10.0.0.5" and parsed4["dst_port"] == "443"


def test_log_cursor_is_idempotent_and_survives_rotation() -> None:
    lines = ["a", "b", "c", "d"]
    previous = [fingerprint(x) for x in lines][-CURSOR_WINDOW:]
    assert select_new_lines(previous, lines) == []
    assert select_new_lines(previous, ["a", "b", "c", "d", "e"]) == ["e"]
    # Last line disappeared (e.g. rotation) but earlier tail still overlaps.
    assert select_new_lines(previous, ["b", "c", "d", "e"]) == ["e"]
    # Full rotation: everything in the new buffer is new.
    assert select_new_lines(previous, ["x", "y"]) == ["x", "y"]
    # Repeated identical lines are consumed only once.
    prev_same = [fingerprint("dup"), fingerprint("dup")]
    assert select_new_lines(prev_same, ["dup", "dup", "dup"]) == ["dup"]


async def test_operator_cannot_redirect_stored_node_credentials(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    operator_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    node_id = core_node["id"]
    denied = await client.patch(
        f"/api/nodes/{node_id}",
        headers=operator_headers,
        json={"base_url": "https://attacker.example", "verify_tls": False},
    )
    assert denied.status_code == 403
    # Supplying fresh credentials for the new endpoint is allowed.
    allowed = await client.patch(
        f"/api/nodes/{node_id}",
        headers=operator_headers,
        json={
            "base_url": "https://attacker.example",
            "verify_tls": False,
            "api_key": "new-own-key",
        },
    )
    assert allowed.status_code == 200, allowed.text
    # Admin may change the endpoint while keeping stored credentials.
    other = await client.post(
        "/api/nodes",
        headers=admin_headers,
        json={
            "name": "AdminNode",
            "base_url": "https://mock-core.local",
            "api_key": "mock-core-key",
            "verify_tls": False,
        },
    )
    assert other.status_code == 200
    changed = await client.patch(
        f"/api/nodes/{other.json()['id']}",
        headers=admin_headers,
        json={"base_url": "https://mock-core2.local"},
    )
    assert changed.status_code == 200


async def test_password_change_revokes_existing_tokens(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    changed = await client.post(
        "/api/auth/change-password",
        headers=admin_headers,
        json={"current_password": "admin", "new_password": "new-password-123"},
    )
    assert changed.status_code == 200
    old = await client.get("/api/auth/me", headers=admin_headers)
    assert old.status_code == 401
    login = await client.post(
        "/api/auth/login", json={"username": "admin", "password": "new-password-123"}
    )
    assert login.status_code == 200
    fresh = await client.get(
        "/api/auth/me", headers={"Authorization": "Bearer " + login.json()["access_token"]}
    )
    assert fresh.status_code == 200


async def test_url_alias_cannot_overwrite_regular_alias(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    response = await client.post(
        f"/api/nodes/{core_node['id']}/firewall/aliases",
        headers=admin_headers,
        json={
            "name": "WEB_SERVERS",
            "type": "urltable",
            "url": "https://example.com/list.txt",
            "updatefreq": 7,
        },
    )
    assert response.status_code == 400
    assert "уже существует" in response.json()["detail"]


async def test_vpn_serialization_hides_stored_secrets(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict[str, Any],
    app: Any,
) -> None:
    runtime = app.state.runtime
    async with runtime.session() as db:
        node = await db.get(Node, core_node["id"])
        assert node is not None
        node.vpn = {
            "wireguard_peers": [{"preshared_key": "LEAK-ME-NOT", "public_key": "pub"}],
            "wireguard_tunnels": [{"name": "wg0", "peers": [{"preshared_key": "LEAK2"}]}],
        }
        await db.commit()
    detail = await client.get(f"/api/nodes/{core_node['id']}", headers=admin_headers)
    assert detail.status_code == 200
    assert "LEAK-ME-NOT" not in detail.text
    assert "LEAK2" not in detail.text


async def test_central_update_detaches_removed_target_and_renames_alias(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    edge_resp = await client.post(
        "/api/nodes",
        headers=admin_headers,
        json={
            "name": "Edge",
            "base_url": "https://mock-edge.local",
            "api_key": "mock-edge-key",
            "verify_tls": False,
        },
    )
    assert edge_resp.status_code == 200
    edge = edge_resp.json()
    spec = {
        "type": "pass",
        "interface": ["lan"],
        "ipprotocol": "inet",
        "protocol": "tcp",
        "source": "lan",
        "destination": "any",
        "destination_port": "8443",
        "descr": "Temporary central policy",
    }
    created = await client.post(
        "/api/central/rules",
        headers=admin_headers,
        json={
            "name": "Temp",
            "spec": spec,
            "target_node_ids": [core_node["id"], edge["id"]],
        },
    )
    assert created.status_code == 200, created.text
    rule = created.json()["rule"]
    # Removing a target from the rule also removes its deployed copy.
    updated = await client.patch(
        f"/api/central/rules/{rule['id']}",
        headers=admin_headers,
        json={"target_node_ids": [core_node["id"]]},
    )
    assert updated.status_code == 200, updated.text
    actions = {(r["node_id"], r["action"]) for r in updated.json()["results"]}
    assert (edge["id"], "removed") in actions
    assert [t["node_id"] for t in updated.json()["rule"]["targets"]] == [core_node["id"]]
    edge_rules = (
        await client.get(f"/api/nodes/{edge['id']}/firewall/rules", headers=admin_headers)
    ).json()["rules"]
    assert not any(r["descr"].startswith(f"[{rule['uid']}]") for r in edge_rules)

    alias_spec = {
        "type": "network",
        "descr": "Rename test",
        "address": ["10.99.0.0/24"],
        "detail": ["Test"],
    }
    alias_resp = await client.post(
        "/api/central/aliases",
        headers=admin_headers,
        json={
            "name": "OLD_ALIAS_NAME",
            "spec": alias_spec,
            "target_node_ids": [core_node["id"], edge["id"]],
        },
    )
    assert alias_resp.status_code == 200, alias_resp.text
    alias = alias_resp.json()["alias"]
    renamed = await client.patch(
        f"/api/central/aliases/{alias['id']}",
        headers=admin_headers,
        json={
            "name": "NEW_ALIAS_NAME",
            "spec": {"name": "NEW_ALIAS_NAME"},
            "target_node_ids": [core_node["id"], edge["id"]],
        },
    )
    assert renamed.status_code == 200, renamed.text
    for node in (core_node, edge):
        aliases = (
            await client.get(f"/api/nodes/{node['id']}/firewall/aliases", headers=admin_headers)
        ).json()["aliases"]
        names = {a["name"] for a in aliases}
        assert "NEW_ALIAS_NAME" in names
        assert "OLD_ALIAS_NAME" not in names
