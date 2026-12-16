from __future__ import annotations

import httpx

from .conftest import login_headers


async def test_login_me_and_bad_password(client: httpx.AsyncClient) -> None:
    bad = await client.post(
        "/api/auth/login", json={"username": "admin", "password": "wrong"}
    )
    assert bad.status_code == 401
    headers = await login_headers(client)
    me = await client.get("/api/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["username"] == "admin"
    assert me.json()["role"] == "admin"
    no_token = await client.get("/api/nodes")
    assert no_token.status_code == 401


async def test_rbac_matrix(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    operator_headers: dict[str, str],
    viewer_headers: dict[str, str],
) -> None:
    node_payload = {
        "name": "Office",
        "base_url": "https://mock-edge.local",
        "api_key": "mock-edge-key",
        "verify_tls": False,
    }
    # viewer is read-only
    assert (await client.get("/api/nodes", headers=viewer_headers)).status_code == 200
    assert (
        await client.post("/api/nodes", headers=viewer_headers, json=node_payload)
    ).status_code == 403
    # operator can manage nodes, but cannot manage users or channels
    created = await client.post("/api/nodes", headers=operator_headers, json=node_payload)
    assert created.status_code == 200, created.text
    assert (await client.get("/api/users", headers=operator_headers)).status_code == 403
    assert (
        await client.post(
            "/api/channels",
            headers=operator_headers,
            json={"name": "x", "type": "webhook", "config": {"url": "https://example.com"}},
        )
    ).status_code == 403
    # admin can do everything
    assert (await client.get("/api/users", headers=admin_headers)).status_code == 200
    assert (await client.get("/api/audit", headers=admin_headers)).status_code == 200
    # only admin can delete nodes
    node_id = created.json()["id"]
    assert (
        await client.delete(f"/api/nodes/{node_id}", headers=operator_headers)
    ).status_code == 403
    assert (
        await client.delete(f"/api/nodes/{node_id}", headers=admin_headers)
    ).status_code == 200


async def test_last_admin_protection(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    users = (await client.get("/api/users", headers=admin_headers)).json()
    admin_id = next(u["id"] for u in users if u["username"] == "admin")
    response = await client.patch(
        f"/api/users/{admin_id}", headers=admin_headers, json={"role": "viewer"}
    )
    assert response.status_code == 400


async def test_change_password(client: httpx.AsyncClient) -> None:
    headers = await login_headers(client)
    response = await client.post(
        "/api/auth/change-password",
        headers=headers,
        json={"current_password": "admin", "new_password": "new-password-1"},
    )
    assert response.status_code == 200
    assert (
        await client.post(
            "/api/auth/login", json={"username": "admin", "password": "admin"}
        )
    ).status_code == 401
    await login_headers(client, "admin", "new-password-1")


async def test_login_rate_limit(client: httpx.AsyncClient) -> None:
    for _ in range(5):
        response = await client.post(
            "/api/auth/login",
            json={"username": "rate-limited-user", "password": "wrong"},
        )
        assert response.status_code == 401
    blocked = await client.post(
        "/api/auth/login",
        json={"username": "rate-limited-user", "password": "wrong"},
    )
    assert blocked.status_code == 429
