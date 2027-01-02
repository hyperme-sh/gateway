import time

import pytest

from hypermesh_gateway_service import wireguard_host
from hypermesh_gateway_service.routes import refresh_known_tenants
from hypermesh_gateway_service.tickets import TicketCache


@pytest.mark.parametrize("path", ["/health/ready", "/api/v1/hypermesh-gateway/peer-sync-health"])
@pytest.mark.asyncio
async def test_idle_replica_requires_recent_plane_sync_and_host_identity(
    app, http_client, monkeypatch, control_plane, tenant_id, path,
):
    monkeypatch.setenv("GATEWAY_REPLICA_NAME", "edge-1")
    monkeypatch.setenv(wireguard_host.SOCKET_ENV, "/run/gateway/fixture.sock")
    monkeypatch.setenv("HYPERMESH_WG_EXPECTED_PUBLIC_KEY", "A" * 43 + "=")
    assert (await http_client.get("/health/live")).json() == {"status": "live"}
    app.state.last_peer_sync = None
    assert (await http_client.get(path)).status_code == 503
    cache = TicketCache()
    cache.watch(tenant_id)
    monkeypatch.setattr(wireguard_host, "identity", lambda expected: expected)
    assert await refresh_known_tenants(control_plane, cache)
    app.state.peer_sync_max_age = 30
    app.state.last_peer_sync = time.monotonic()
    monkeypatch.setattr(wireguard_host, "identity", lambda expected: expected)
    assert (await http_client.get(path)).status_code == 200

    def missing(expected):
        raise RuntimeError("interface unavailable")

    monkeypatch.setattr(wireguard_host, "identity", missing)
    # Public requests consume the cached result without calling the host helper.
    assert (await http_client.get(path)).status_code == 200
    assert not await refresh_known_tenants(control_plane, cache)
    app.state.last_peer_sync = None
    assert (await http_client.get(path)).status_code == 503
    monkeypatch.setattr(wireguard_host, "identity", lambda expected: expected)
    app.state.last_peer_sync = time.monotonic() - 31
    assert (await http_client.get(path)).status_code == 503


@pytest.mark.asyncio
async def test_failed_plane_pull_cannot_qualify_replica(control_plane, tenant_id, monkeypatch):
    async def unavailable(tenant):
        raise RuntimeError("assignments unavailable")

    monkeypatch.setattr(control_plane, "list_tunnels", unavailable)
    cache = TicketCache()
    cache.watch(tenant_id)
    assert not await refresh_known_tenants(control_plane, cache)


@pytest.mark.asyncio
async def test_standalone_health_needs_no_caller_lease_or_credentials(http_client, monkeypatch):
    monkeypatch.delenv("GATEWAY_REPLICA_NAME", raising=False)
    assert (await http_client.get("/health/live")).json() == {"status": "live"}
    assert (await http_client.get("/health/ready")).json() == {"status": "ready"}


@pytest.mark.asyncio
async def test_index_outage_preserves_known_peer_sync(control_plane, tenant_id, monkeypatch):
    from fastapi import HTTPException
    from unittest.mock import AsyncMock

    monkeypatch.setenv(wireguard_host.SOCKET_ENV, "/run/gateway/fixture.sock")
    monkeypatch.setenv("HYPERMESH_WG_EXPECTED_PUBLIC_KEY", "A" * 43 + "=")
    monkeypatch.setattr(wireguard_host, "identity", lambda expected: expected)
    cache = TicketCache()
    cache.watch(tenant_id)
    index = AsyncMock(side_effect=HTTPException(503, "Index unavailable"))
    monkeypatch.setattr(control_plane, "list_key_index", index)
    assert await refresh_known_tenants(control_plane, cache)
    index.assert_awaited_once()
    monkeypatch.setattr(control_plane, "list_tunnels", AsyncMock(side_effect=RuntimeError()))
    assert not await refresh_known_tenants(control_plane, cache)
