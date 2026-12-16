from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from app.models import Backup
from app.pfsense import PfSenseError


async def _backup(
    client: httpx.AsyncClient, headers: dict[str, str], node_id: int
) -> dict[str, Any]:
    response = await client.post(
        f"/api/nodes/{node_id}/backups", headers=headers, json={}
    )
    assert response.status_code == 200, response.text
    return response.json()


async def test_backup_dedup_diff_encryption_alerts(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    operator_headers: dict[str, str],
    viewer_headers: dict[str, str],
    core_node: dict,
    app: Any,
) -> None:
    node_id = core_node["id"]
    await client.post(f"/api/nodes/{node_id}/poll", headers=admin_headers)

    first = await _backup(client, admin_headers, node_id)
    assert first["created"] is True
    first_id = first["backup"]["id"]
    assert first["backup"]["version"] == "2.7.2-RELEASE"

    # Identical config is not duplicated
    second = await _backup(client, admin_headers, node_id)
    assert second["created"] is False
    assert second["backup"]["id"] == first_id

    # Change config via firewall rule, then back it up again
    created = await client.post(
        f"/api/nodes/{node_id}/firewall/rules",
        headers=admin_headers,
        json={
            "type": "pass",
            "interface": ["lan"],
            "source": "lan",
            "destination": "any",
            "descr": "Diff test rule",
        },
    )
    assert created.status_code == 200
    third = await _backup(client, admin_headers, node_id)
    assert third["created"] is True
    third_id = third["backup"]["id"]
    assert third_id > first_id
    assert third["backup"]["previous_id"] == first_id

    alerts = (await client.get("/api/alerts", headers=admin_headers)).json()
    changed = [a for a in alerts if a["type"] == "config_changed"]
    assert len(changed) == 1
    assert "Изменения" in changed[0]["message"]
    assert changed[0]["severity"] == "info"

    # Diff against previous backup by default
    diff = await client.get(
        f"/api/backups/{third_id}/diff", headers=operator_headers
    )
    assert diff.status_code == 200, diff.text
    data = diff.json()
    assert data["identical"] is False
    assert data["added"] >= 1
    assert data["backup"]["id"] == third_id
    assert data["against"]["id"] == first_id
    assert "Diff test rule" in data["unified"]
    assert data["added"] > 0 or data["removed"] > 0

    # Explicit base backup
    diff2 = await client.get(
        f"/api/backups/{third_id}/diff?against={first_id}",
        headers=operator_headers,
    )
    assert diff2.status_code == 200
    assert diff2.json()["against"]["id"] == first_id

    # Content download and RBAC
    content = await client.get(
        f"/api/backups/{third_id}/content", headers=operator_headers
    )
    assert content.status_code == 200
    assert "<pfsense>" in content.text
    assert (
        await client.get(f"/api/backups/{third_id}/content", headers=viewer_headers)
    ).status_code == 403
    assert (
        await client.get(f"/api/backups/{third_id}/diff", headers=viewer_headers)
    ).status_code == 403
    assert (
        await client.get("/api/backups", headers=viewer_headers)
    ).status_code == 200

    # Secrets are encrypted at rest
    async with app.state.runtime.session() as db:
        rows = (await db.execute(select(Backup))).scalars().all()
        assert len(rows) == 2
        for backup in rows:
            assert "<?xml" not in backup.content_enc
            assert "<pfsense>" not in backup.content_enc
            assert "<descr>Diff test rule</descr>" not in backup.content_enc

    # Manual resolve of the config_changed alert
    alert_id = changed[0]["id"]
    resolved = await client.post(
        f"/api/alerts/{alert_id}/resolve", headers=operator_headers
    )
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "resolved"

    # Backup deletion permissions
    assert (
        await client.delete(f"/api/backups/{third_id}", headers=viewer_headers)
    ).status_code == 403
    assert (
        await client.delete(f"/api/backups/{third_id}", headers=operator_headers)
    ).status_code == 200


async def test_backup_ssh_transport_without_credentials(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict,
) -> None:
    node_id = core_node["id"]
    patched = await client.patch(
        f"/api/nodes/{node_id}",
        headers=admin_headers,
        json={"backup_transport": "ssh"},
    )
    assert patched.status_code == 200
    response = await client.post(
        f"/api/nodes/{node_id}/backups", headers=admin_headers, json={}
    )
    assert response.status_code == 502
    assert "SSH" in response.json()["detail"]
    alerts = (await client.get("/api/alerts", headers=admin_headers)).json()
    assert any(a["type"] == "backup_failed" for a in alerts)


async def test_auto_transport_falls_back_to_ssh(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    node_id = core_node["id"]
    patched = await client.patch(
        f"/api/nodes/{node_id}",
        headers=admin_headers,
        json={
            "backup_transport": "auto",
            "ssh_username": "admin",
            "ssh_password": "secret",
        },
    )
    assert patched.status_code == 200

    @asynccontextmanager
    async def broken_api(runtime: Any, node: Any) -> Any:
        raise PfSenseError("command prompt is disabled")
        yield  # pragma: no cover

    async def fake_ssh(runtime: Any, node: Any) -> str:
        return '<?xml version="1.0"?><pfsense><system><hostname>via-ssh</hostname></system></pfsense>'

    monkeypatch.setattr("app.services.backups.pfsense_client", broken_api)
    monkeypatch.setattr("app.pfsense.ssh.fetch_config_xml_ssh", fake_ssh)

    response = await client.post(
        f"/api/nodes/{node_id}/backups", headers=admin_headers, json={}
    )
    assert response.status_code == 200, response.text
    assert response.json()["created"] is True
    content = await client.get(
        f"/api/backups/{response.json()['backup']['id']}/content",
        headers=admin_headers,
    )
    assert "via-ssh" in content.text


async def test_channels_crud_and_validation(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    invalid = await client.post(
        "/api/channels",
        headers=admin_headers,
        json={"name": "tg", "type": "telegram", "config": {}},
    )
    assert invalid.status_code == 400

    created = await client.post(
        "/api/channels",
        headers=admin_headers,
        json={
            "name": "hooks",
            "type": "webhook",
            "config": {
                "url": "https://example.com/hook",
                "headers": {"Authorization": "Bearer secret-token"},
            },
        },
    )
    assert created.status_code == 200, created.text
    channel = created.json()
    assert channel["config"] == {"url": "https://example.com/hook"}
    assert "headers" in channel["secrets_configured"]
    assert "secret-token" not in created.text

    listed = await client.get("/api/channels", headers=admin_headers)
    assert len(listed.json()) == 1
    assert "secret-token" not in listed.text

    patched = await client.patch(
        f"/api/channels/{channel['id']}",
        headers=admin_headers,
        json={"enabled": False},
    )
    assert patched.status_code == 200
    assert patched.json()["enabled"] is False
    assert "headers" in patched.json()["secrets_configured"]

    bad_events = await client.patch(
        f"/api/channels/{channel['id']}",
        headers=admin_headers,
        json={"events": ["unknown.event"]},
    )
    assert bad_events.status_code == 400

    # Duplicate name
    duplicate = await client.post(
        "/api/channels",
        headers=admin_headers,
        json={
            "name": "hooks",
            "type": "webhook",
            "config": {"url": "https://example.com/other"},
        },
    )
    assert duplicate.status_code == 409

    deleted = await client.delete(
        f"/api/channels/{channel['id']}", headers=admin_headers
    )
    assert deleted.status_code == 200
    assert (await client.get("/api/channels", headers=admin_headers)).json() == []


async def test_audit_log_records_actions(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    core_node: dict,
) -> None:
    await client.post(f"/api/nodes/{core_node['id']}/poll", headers=admin_headers)
    entries = (await client.get("/api/audit", headers=admin_headers)).json()
    actions = {e["action"] for e in entries}
    assert "auth.login" in actions
    assert "node.create" in actions
    assert "node.poll" in actions
