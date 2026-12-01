"""Gateway v0 route and startup contracts."""

import ast
from pathlib import Path

import httpx
import pytest
from asgi_lifespan import LifespanManager

import hypermesh_gateway_service
from hypermesh_gateway_service.app import create_app


@pytest.mark.parametrize(("method", "path"), [
    ("POST", "/api/v1/internal/account-lifecycle/close-owner"),
    ("POST", "/api/v1/internal/account-lifecycle/owner-inventory"),
    ("POST", "/api/v1/internal/account-lifecycle/purge-owner"),
    ("POST", "/api/v1/internal/account-lifecycle/deny-grants"),
    ("POST", "/api/v1/internal/account-lifecycle/deny-principal"),
    ("PUT", "/v1/account/training-consent"),
    ("DELETE", "/v1/account/training-submissions"),
    ("POST", "/api/v1/hypermesh-gateway/phone-peers"),
    ("POST", "/api/v1/hypermesh-gateway/leases/2daf967d-b5e2-4d13-9b25-2bfdf151fdf5/meter-drain"),
    ("POST", "/api/v1/hypermesh-gateway/leases/2daf967d-b5e2-4d13-9b25-2bfdf151fdf5/meter-repair/81358bc6-af3a-4702-ac05-06a2c6faad46"),
])
async def test_retired_endpoints_return_not_found(method, path):
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app()), base_url="http://gateway.test",
    ) as client:
        assert (await client.request(method, path)).status_code == 404


@pytest.mark.parametrize("name", [
    "HYPERMESH_ACCOUNT_DENIAL_DATABASE", "HYPERMESH_DIGEST_QUEUE_PATH",
    "HYPERMESH_HISTORY_DATABASE_URL", "HYPERMESH_TRAINING_DATABASE_URL",
])
async def test_gateway_refuses_retired_store_settings(app, monkeypatch, name):
    monkeypatch.setenv(name, "obsolete")
    with pytest.raises(ValueError, match="retained data or local database"):
        async with LifespanManager(app):
            pytest.fail("Gateway started with a retired store")


def test_gateway_runtime_has_no_sqlite_import():
    root = Path(hypermesh_gateway_service.__file__).parent
    for path in root.rglob("*.py"):
        nodes = ast.walk(ast.parse(path.read_text()))
        for node in nodes:
            if isinstance(node, ast.Import):
                assert all(alias.name.split(".")[0] != "sqlite3" for alias in node.names), path
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "sqlite3", path


async def test_digest_meter_ticket_refuses_before_host_dispatch(http_client, app, tenant_id, tenant_headers, monkeypatch):
    from dataclasses import replace
    from unittest.mock import AsyncMock
    from uuid import uuid4

    from hypermesh_gateway_service import routes
    from test_hypermesh_gateway import _renter, _signed_ticket

    lease = uuid4()
    ticket = replace(_signed_ticket(lease), digest_meters=("token_digest_count",))
    app.state.ticket_cache.put(tenant_id, ticket)
    send = AsyncMock()
    monkeypatch.setattr(routes, "proxy_chat", send)
    result = await http_client.post(
        "/v1/chat/completions", headers=_renter(tenant_headers),
        json={"lease_id": str(lease), "messages": [{"role": "user", "content": "hello"}]},
    )
    assert result.status_code == 409
    assert result.json()["detail"] == "Digest meters are unavailable in v0"
    send.assert_not_awaited()
