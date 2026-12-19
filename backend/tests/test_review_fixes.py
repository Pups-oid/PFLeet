from __future__ import annotations

from pathlib import Path
from typing import Any

import asyncssh
import httpx
import pytest

from app import mock_pfsense
from app.config import Settings
from app.main import create_app
from app.pfsense import ssh as ssh_mod
from app.pfsense.client import PfSenseClient

from .conftest import login_headers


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


async def test_alias_rename_keeps_local_alias_on_new_node_and_reports_dry_run(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    edge = await _edge(client, admin_headers)
    # Node B has its own local alias with the name the central alias used to have.
    local = await client.post(
        f"/api/nodes/{edge['id']}/firewall/aliases",
        headers=admin_headers,
        json={
            "name": "OFFICE_OLD",
            "type": "network",
            "descr": "Local office alias (not managed)",
            "address": ["10.88.0.0/24"],
            "detail": ["local"],
        },
    )
    assert local.status_code == 200, local.text
    created = await client.post(
        "/api/central/aliases",
        headers=admin_headers,
        json={
            "name": "OFFICE_OLD",
            "spec": {
                "type": "network",
                "descr": "Central office alias",
                "address": ["10.87.0.0/24"],
                "detail": ["central"],
            },
            "target_node_ids": [core_node["id"]],
        },
    )
    assert created.status_code == 200, created.text
    alias = created.json()["alias"]

    # Dry-run rename must show the deletion of the old name.
    dry = await client.patch(
        f"/api/central/aliases/{alias['id']}",
        headers=admin_headers,
        json={
            "name": "OFFICE_NEW",
            "spec": {"name": "OFFICE_NEW"},
            "target_node_ids": [core_node["id"]],
            "dry_run": True,
        },
    )
    assert dry.status_code == 200, dry.text
    dry_results = dry.json()["results"]
    assert len(dry_results) == 1
    assert dry_results[0]["action"] == "would_rename"
    assert dry_results[0]["would_delete"] == "OFFICE_OLD"
    core_aliases = (
        await client.get(f"/api/nodes/{core_node['id']}/firewall/aliases", headers=admin_headers)
    ).json()["aliases"]
    assert not any(a["name"] == "OFFICE_NEW" for a in core_aliases)
    central_list = (await client.get("/api/central/aliases", headers=admin_headers)).json()
    assert next(a for a in central_list if a["id"] == alias["id"])["name"] == "OFFICE_OLD"

    renamed = await client.patch(
        f"/api/central/aliases/{alias['id']}",
        headers=admin_headers,
        json={
            "name": "OFFICE_NEW",
            "spec": {"name": "OFFICE_NEW"},
            "target_node_ids": [core_node["id"], edge["id"]],
        },
    )
    assert renamed.status_code == 200, renamed.text
    by_node = {r["node_id"]: r for r in renamed.json()["results"]}
    assert by_node[core_node["id"]]["ok"] is True
    assert by_node[core_node["id"]]["action"] == "renamed"
    assert by_node[edge["id"]]["ok"] is True
    assert by_node[edge["id"]]["action"] == "created"

    edge_aliases = (
        await client.get(f"/api/nodes/{edge['id']}/firewall/aliases", headers=admin_headers)
    ).json()["aliases"]
    names = {a["name"]: a for a in edge_aliases}
    assert "OFFICE_OLD" in names, "local alias on the newly added node must not be deleted"
    assert names["OFFICE_OLD"]["address"] == ["10.88.0.0/24"]
    assert "OFFICE_NEW" in names
    assert names["OFFICE_NEW"]["address"] == ["10.87.0.0/24"]
    core_aliases = (
        await client.get(f"/api/nodes/{core_node['id']}/firewall/aliases", headers=admin_headers)
    ).json()["aliases"]
    assert "OFFICE_NEW" in {a["name"] for a in core_aliases}
    assert "OFFICE_OLD" not in {a["name"] for a in core_aliases}


async def test_alias_name_collision_on_new_node_is_an_explicit_conflict(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    edge = await _edge(client, admin_headers)
    local = await client.post(
        f"/api/nodes/{edge['id']}/firewall/aliases",
        headers=admin_headers,
        json={
            "name": "SHARED_NAME",
            "type": "network",
            "descr": "Local foreign alias",
            "address": ["10.77.0.0/24"],
            "detail": ["local"],
        },
    )
    assert local.status_code == 200, local.text
    created = await client.post(
        "/api/central/aliases",
        headers=admin_headers,
        json={
            "name": "SHARED_NAME",
            "spec": {
                "type": "network",
                "descr": "Central",
                "address": ["10.76.0.0/24"],
                "detail": ["central"],
            },
            "target_node_ids": [core_node["id"]],
        },
    )
    assert created.status_code == 200, created.text
    alias = created.json()["alias"]
    updated = await client.patch(
        f"/api/central/aliases/{alias['id']}",
        headers=admin_headers,
        json={"target_node_ids": [core_node["id"], edge["id"]]},
    )
    assert updated.status_code == 200, updated.text
    edge_result = next(
        r for r in updated.json()["results"] if r["node_id"] == edge["id"]
    )
    assert edge_result["ok"] is False
    assert edge_result["action"] == "conflict"
    assert "уже существует" in edge_result["error"]
    edge_aliases = (
        await client.get(f"/api/nodes/{edge['id']}/firewall/aliases", headers=admin_headers)
    ).json()["aliases"]
    foreign = next(a for a in edge_aliases if a["name"] == "SHARED_NAME")
    assert foreign["address"] == ["10.77.0.0/24"], "foreign local alias must not be overwritten"


async def test_ambiguous_rule_match_is_blocked(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    created = await client.post(
        "/api/central/rules",
        headers=admin_headers,
        json={
            "name": "Ambiguous",
            "spec": {
                "type": "pass",
                "interface": ["lan"],
                "source": "lan",
                "destination": "any",
                "descr": "Central ambiguous rule",
            },
            "target_node_ids": [core_node["id"]],
        },
    )
    assert created.status_code == 200, created.text
    rule = created.json()["rule"]
    # A second node rule matches the UID prefix but has a different tracker.
    local = await client.post(
        f"/api/nodes/{core_node['id']}/firewall/rules",
        headers=admin_headers,
        json={
            "type": "pass",
            "interface": ["lan"],
            "source": "lan",
            "destination": "any",
            "descr": f"[{rule['uid']}] local duplicate",
        },
    )
    assert local.status_code == 200, local.text
    drift = (
        await client.get(f"/api/central/rules/{rule['id']}/drift", headers=admin_headers)
    ).json()["drift"]
    assert drift[0]["state"] == "conflict"
    assert "несколько правил" in drift[0]["error"]
    synced = await client.post(
        f"/api/central/rules/{rule['id']}/sync",
        headers=admin_headers,
        json={},
    )
    assert synced.status_code == 200, synced.text
    result = synced.json()["results"][0]
    assert result["ok"] is False
    assert result["action"] == "conflict"
    # Neither rule was modified by the aborted sync.
    node_rules = (
        await client.get(f"/api/nodes/{core_node['id']}/firewall/rules", headers=admin_headers)
    ).json()["rules"]
    assert sum(1 for r in node_rules if rule["uid"] in str(r.get("descr"))) == 2


async def test_uid_is_not_reused_after_delete(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    def payload(name: str) -> dict[str, Any]:
        return {
            "name": name,
            "spec": {
                "type": "pass",
                "interface": ["lan"],
                "source": "lan",
                "destination": "any",
                "descr": name,
            },
            "target_node_ids": [core_node["id"]],
        }

    first = await client.post("/api/central/rules", headers=admin_headers, json=payload("one"))
    assert first.status_code == 200, first.text
    first_uid = first.json()["rule"]["uid"]
    deleted = await client.delete(
        f"/api/central/rules/{first.json()['rule']['id']}", headers=admin_headers
    )
    assert deleted.status_code == 200 and deleted.json()["ok"] is True
    second = await client.post("/api/central/rules", headers=admin_headers, json=payload("two"))
    assert second.status_code == 200, second.text
    second_uid = second.json()["rule"]["uid"]
    assert first_uid.startswith("CR-") and second_uid.startswith("CR-")
    assert first_uid != second_uid


async def test_delete_retry_after_apply_failure_reapplies_and_audits(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created = await client.post(
        "/api/central/rules",
        headers=admin_headers,
        json={
            "name": "Retry apply",
            "spec": {
                "type": "pass",
                "interface": ["lan"],
                "source": "lan",
                "destination": "any",
                "descr": "Retry apply rule",
            },
            "target_node_ids": [core_node["id"]],
        },
    )
    assert created.status_code == 200, created.text
    rule = created.json()["rule"]

    original_apply = PfSenseClient.apply_firewall
    calls = {"n": 0}

    async def flaky_apply(self: Any) -> dict[str, Any]:
        calls["n"] += 1
        if calls["n"] == 1:
            from app.pfsense import PfSenseError

            raise PfSenseError("simulated apply failure")
        return await original_apply(self)

    monkeypatch.setattr(PfSenseClient, "apply_firewall", flaky_apply)

    first = await client.delete(
        f"/api/central/rules/{rule['id']}?apply=true", headers=admin_headers
    )
    assert first.status_code == 200, first.text
    assert first.json()["ok"] is False
    first_result = first.json()["results"][0]
    assert first_result["ok"] is False
    assert "simulated apply failure" in first_result["error"]
    remaining = (await client.get("/api/central/rules", headers=admin_headers)).json()
    assert any(r["id"] == rule["id"] for r in remaining)
    audit = (await client.get("/api/audit?limit=20", headers=admin_headers)).json()
    delete_audit = [
        e for e in audit if e["action"] == "central.rule.delete" and rule["uid"] in (e["details"] or "")
    ]
    assert delete_audit, "failed partial delete must still be audited"
    assert "simulated apply failure" in delete_audit[0]["details"]
    apply_status = (
        await client.get(
            f"/api/nodes/{core_node['id']}/firewall/apply", headers=admin_headers
        )
    ).json()
    assert apply_status["applied"] is False

    second = await client.delete(
        f"/api/central/rules/{rule['id']}?apply=true", headers=admin_headers
    )
    assert second.status_code == 200, second.text
    assert second.json()["ok"] is True
    assert calls["n"] == 2, "retry must call apply again even though the rule is already gone"
    apply_status = (
        await client.get(
            f"/api/nodes/{core_node['id']}/firewall/apply", headers=admin_headers
        )
    ).json()
    assert apply_status["applied"] is True
    assert (await client.get("/api/central/rules", headers=admin_headers)).json() == []


async def test_secret_key_persists_and_demo_accounts_are_disabled(
    workdir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.delenv("FERNET_KEY", raising=False)
    db_url = f"sqlite+aiosqlite:///{(workdir / 'persist.db').as_posix()}"

    def make(**overrides: Any) -> Settings:
        values: dict[str, Any] = {
            "database_url": db_url,
            "secret_key": None,
            "admin_username": "admin",
            "admin_password": "admin",
            "scheduler_enabled": False,
            "metrics_retention_days": 7,
            "environment": "test",
        }
        values.update(overrides)
        return Settings(_env_file=None, **values)

    mock_pfsense.reset_mock_state()
    transport = httpx.ASGITransport(app=mock_pfsense.app)
    first = create_app(make(demo_mode=True), http_transport=transport)
    async with first.router.lifespan_context(first):
        key1 = first.state.runtime.settings.secret_key
        assert key1
        assert (workdir / ".pfleet_keys.json").is_file()
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=first), base_url="http://test"
        ) as c1:
            headers = await login_headers(c1)
            user = await c1.post(
                "/api/users",
                headers=headers,
                json={"username": "persist", "password": "Persist123!", "role": "viewer"},
            )
            assert user.status_code == 200, user.text
            token = (
                await c1.post(
                    "/api/auth/login", json={"username": "persist", "password": "Persist123!"}
                )
            ).json()["access_token"]
            assert (
                await c1.post("/api/auth/login", json={"username": "operator", "password": "operator"})
            ).status_code == 200

    second = create_app(
        make(demo_mode=False, admin_password="StrongPass123!"), http_transport=transport
    )
    async with second.router.lifespan_context(second):
        assert second.state.runtime.settings.secret_key == key1
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=second), base_url="http://test"
        ) as c2:
            me = await c2.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
            assert me.status_code == 200, "JWT from the previous run must stay valid"
            assert (
                await c2.post("/api/auth/login", json={"username": "operator", "password": "operator"})
            ).status_code == 401
            assert (
                await c2.post("/api/auth/login", json={"username": "admin", "password": "admin"})
            ).status_code == 401
            assert (
                await c2.post(
                    "/api/auth/login", json={"username": "admin", "password": "StrongPass123!"}
                )
            ).status_code == 200


async def test_production_refuses_default_admin_password(workdir: Path) -> None:
    settings = Settings(
        _env_file=None,
        database_url=f"sqlite+aiosqlite:///{(workdir / 'prod.db').as_posix()}",
        secret_key="test-secret-key-0123456789abcdef0123456789",
        admin_password="admin",
        demo_mode=False,
        environment="production",
        scheduler_enabled=False,
    )
    application = create_app(settings)
    with pytest.raises(RuntimeError, match="default administrator password"):
        async with application.router.lifespan_context(application):
            pass


async def test_ssh_host_key_policy_and_reset_endpoint(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    operator_headers: dict[str, str],
    core_node: dict[str, Any],
) -> None:
    class DummyKey:
        def __init__(self, fingerprint: str) -> None:
            self.fingerprint = fingerprint

        def get_fingerprint(self, algorithm: str = "sha256") -> str:
            return self.fingerprint

    expected = "SHA256:expected"
    policy = ssh_mod._make_host_key_policy(asyncssh, expected)
    assert policy.validate_host_public_key("h", "10.0.0.1", 22, DummyKey(expected)) is True
    assert policy.mismatch is False
    assert policy.seen_fingerprint == expected

    mismatch = ssh_mod._make_host_key_policy(asyncssh, expected)
    assert mismatch.validate_host_public_key("h", "10.0.0.1", 22, DummyKey("SHA256:evil")) is False
    assert mismatch.mismatch is True

    tofu = ssh_mod._make_host_key_policy(asyncssh, None)
    assert tofu.validate_host_public_key("h", "10.0.0.1", 22, DummyKey("SHA256:new")) is True
    assert tofu.seen_fingerprint == "SHA256:new"

    forbidden = await client.delete(
        f"/api/nodes/{core_node['id']}/ssh-host-key", headers=operator_headers
    )
    assert forbidden.status_code == 403
    reset = await client.delete(
        f"/api/nodes/{core_node['id']}/ssh-host-key", headers=admin_headers
    )
    assert reset.status_code == 200
    assert reset.json()["ok"] is True
