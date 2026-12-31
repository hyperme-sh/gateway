from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4, uuid5

import pytest
from hypermesh_ticket import TicketClaims, TicketNotReady, renter_key_fingerprint
from hypermesh_gateway_service.route_resolve import key_scope_allows
from hypermesh_gateway_service.tickets import (
    TEST_MARKET, TEST_RECIPIENTS, CachedTicket, TicketCache, TicketPull,
)
from conftest import sign_test_ticket


@pytest.fixture
def cache(monkeypatch):
    for flag in ("HYPERMESH_STARTUP_SCOPED_KEYS", "HYPERMESH_REQUIRE_KEY_VALIDATE",
                 "HYPERMESH_REQUIRE_KEY_SCOPE", "HYPERMESH_TEST_GATEWAY_DELEGATION"):
        monkeypatch.setenv(flag, "1")
    return TicketCache()


def grant(tenant, key=None):
    lease, device, gateway = uuid4(), uuid4(), uuid4()
    org, catalog = TEST_RECIPIENTS[tenant]
    claims = TicketClaims(lease_id=lease, device_id=device, gateway_id=gateway,
                          client_address="10.77.0.2/32", status="active",
                          exp=datetime.now(UTC) + timedelta(minutes=5),
                          tenant_id=tenant, purpose="renter", contract_id=uuid5(lease, str(device)))
    return CachedTicket(lease, sign_test_ticket(claims), claims.client_address, gateway, "active",
                        device_id=device, delegated_tenant_id=tenant, renter_organization_id=org,
                        delegated_key_fingerprints=(renter_key_fingerprint(key),) if key else (),
                        catalog_id=catalog)


def test_isolated_snapshot_and_revocation(cache):
    renter, control = TEST_RECIPIENTS
    keys = {tenant: str(uuid4()) for tenant in TEST_RECIPIENTS}
    one, two = grant(renter, keys[renter]), grant(control, keys[control])
    cache.replace_from_pull(TEST_MARKET, TicketPull([one, two], []))
    cache.replace_from_pull(renter, TicketPull([], []))
    assert cache.leases_for_tenant(TEST_MARKET) == []
    for tenant, expected in ((renter, one), (control, two)):
        assert cache.honoring_leases(tenant, purposes=frozenset({"renter"})) == [expected]
        assert not key_scope_allows(cache, None, expected)
        key = keys[tenant]
        assert not key_scope_allows(cache, key, expected)
        cache.remember_key_scope(renter_key_fingerprint(key), expected.renter_organization_id, "renter")
        assert key_scope_allows(cache, key, expected)
        assert not key_scope_allows(cache, key, replace(expected, delegated_key_fingerprints=()))
        assert not key_scope_allows(cache, key, two if expected == one else one)
    cache.replace_from_pull(TEST_MARKET, TicketPull([one, two], [one.lease_id]))
    assert cache.get(renter, one.lease_id) is None
    cache.replace_from_pull(TEST_MARKET, TicketPull([], []))
    assert cache.get(control, two.lease_id) is None


def test_signed_recipient_cannot_be_reassigned(cache, monkeypatch):
    renter, control = TEST_RECIPIENTS
    one = grant(renter)
    org, catalog = TEST_RECIPIENTS[control]
    swapped = replace(one, delegated_tenant_id=control, renter_organization_id=org, catalog_id=catalog)
    cache.replace_from_pull(TEST_MARKET, TicketPull([swapped], []))
    with pytest.raises(TicketNotReady):
        cache.honor(control, one.lease_id)
    cache.replace_from_pull(renter, TicketPull([one], []))
    assert cache.get(renter, one.lease_id) is None
    monkeypatch.delenv("HYPERMESH_REQUIRE_KEY_VALIDATE")
    cache.replace_from_pull(TEST_MARKET, TicketPull([one], []))
    assert cache.get(renter, one.lease_id) is None


def test_ticket_refresh_preserves_only_same_delegated_peer(cache):
    from types import SimpleNamespace

    tenant = next(iter(TEST_RECIPIENTS))
    ticket = grant(tenant)
    peer = SimpleNamespace(lease_id=ticket.lease_id, tunnel_id=uuid4(), peer_public_key="test-peer")
    pull = TicketPull([ticket], [])
    cache.replace_from_pull(TEST_MARKET, pull, tunnels=[peer])
    cache.replace_from_pull(TEST_MARKET, pull, retain_known_peers=True)
    current = cache.get(tenant, ticket.lease_id)
    assert (current.tunnel_id, current.peer_public_key) == (peer.tunnel_id, peer.peer_public_key)
    changed = replace(ticket, device_id=uuid4())
    cache.replace_from_pull(TEST_MARKET, TicketPull([changed], []), retain_known_peers=True)
    assert cache.get(tenant, ticket.lease_id).peer_public_key is None


@pytest.mark.parametrize("tenant", TEST_RECIPIENTS)
@pytest.mark.parametrize("unavailable", [False, True])
async def test_chat_checks_marketplace_run_state(cache, app, http_client, monkeypatch, tenant, unavailable):
    from unittest.mock import AsyncMock, call

    from hypermesh_gateway_service import routes
    from hypermesh_gateway_service.renter_auth import RenterGrant

    key = "pk_test.renter-key"
    ticket = replace(grant(tenant, key), path_b_state="green")
    cache.replace_from_pull(TEST_MARKET, TicketPull([ticket], []))
    cache.remember_key_scope(renter_key_fingerprint(key), ticket.renter_organization_id, "renter")
    app.state.ticket_cache = cache
    app.state.peer_up = True
    door = (RenterGrant("api_key", "test"), tenant, ticket.lease_id)
    monkeypatch.setattr(routes, "_open_door", AsyncMock(return_value=door))
    screen = AsyncMock()
    monkeypatch.setattr(routes, "_screen", screen)
    monkeypatch.setattr(routes, "_load_policies", AsyncMock(return_value=[]))
    read = AsyncMock(side_effect=[ValueError()] if unavailable else ["running", "paused"])
    monkeypatch.setattr(app.state.control_plane, "lease_run_state", read)
    proxy = AsyncMock()
    monkeypatch.setattr(routes, "proxy_chat", proxy)

    response = await http_client.post(
        "/v1/chat/completions", headers={"Authorization": f"Bearer {key}"},
        json={"messages": [{"role": "user", "content": "hi"}]},
    )
    assert response.status_code == (503 if unavailable else 409)
    assert response.json()["error"]["code"] == ("run_control_unavailable" if unavailable else "run_paused")
    assert read.await_args_list == [call(TEST_MARKET, ticket.lease_id)] * (1 if unavailable else 2)
    if unavailable:
        screen.assert_not_awaited()
    else:
        assert screen.await_args.kwargs["tenant_id"] == tenant
    proxy.assert_not_awaited()
