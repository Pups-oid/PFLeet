from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any, AsyncIterator

import httpx
import pytest
import pytest_asyncio

from app import mock_pfsense
from app.config import Settings
from app.main import create_app


def make_settings(workdir: Path) -> Settings:
    db_path = (workdir / "test.db").as_posix()
    return Settings(
        database_url=f"sqlite+aiosqlite:///{db_path}",
        secret_key="test-secret-key-0123456789abcdef0123456789",
        admin_username="admin",
        admin_password="admin",
        scheduler_enabled=False,
        demo_mode=False,
        environment="test",
        metrics_retention_days=7,
        access_token_expire_minutes=60,
    )


@pytest.fixture()
def workdir() -> Path:
    """Private workspace directory for a test run.

    We avoid pytest's tmp_path fixture: its cleanup relies on removing directories,
    which is unreliable in restricted Windows sandbox environments.
    """
    base = Path(__file__).resolve().parents[2] / ".tmp" / "tests"
    base.mkdir(parents=True, exist_ok=True)
    run_dir = base / f"run-{uuid.uuid4().hex[:12]}"
    run_dir.mkdir()
    return run_dir


@pytest.fixture()
def settings(workdir: Path) -> Settings:
    return make_settings(workdir)


@pytest_asyncio.fixture()
async def app(settings: Settings) -> AsyncIterator[Any]:
    mock_pfsense.reset_mock_state()
    transport = httpx.ASGITransport(app=mock_pfsense.app)
    application = create_app(settings, http_transport=transport)
    async with application.router.lifespan_context(application):
        yield application


@pytest_asyncio.fixture()
async def client(app: Any) -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as http_client:
        yield http_client


async def login_headers(
    client: httpx.AsyncClient, username: str = "admin", password: str = "admin"
) -> dict[str, str]:
    response = await client.post(
        "/api/auth/login", json={"username": username, "password": password}
    )
    assert response.status_code == 200, response.text
    token = response.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest_asyncio.fixture()
async def admin_headers(client: httpx.AsyncClient) -> dict[str, str]:
    return await login_headers(client)


async def _make_user(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    username: str,
    role: str,
) -> dict[str, str]:
    response = await client.post(
        "/api/users",
        headers=admin_headers,
        json={"username": username, "password": "secret123", "role": role},
    )
    assert response.status_code == 200, response.text
    return await login_headers(client, username, "secret123")


@pytest_asyncio.fixture()
async def operator_headers(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> dict[str, str]:
    return await _make_user(client, admin_headers, "operator", "operator")


@pytest_asyncio.fixture()
async def viewer_headers(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> dict[str, str]:
    return await _make_user(client, admin_headers, "viewer", "viewer")


@pytest_asyncio.fixture()
async def core_node(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> dict[str, Any]:
    response = await client.post(
        "/api/nodes",
        headers=admin_headers,
        json={
            "name": "Core",
            "base_url": "https://mock-core.local",
            "api_key": "mock-core-key",
            "verify_tls": False,
            "tags": ["core"],
        },
    )
    assert response.status_code == 200, response.text
    return response.json()
