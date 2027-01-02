from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest

from hypermesh_gateway_service.control_plane import HttpControlPlane, startup_key_entries
from hypermesh_gateway_service.tickets import TicketCache


class Grant:
    async def request(self, *, audience, scopes, request_id, deadline, send):
        assert audience == "plane"
        assert scopes == frozenset({"plane.gateway.index"})
        assert request_id
        return await send("service-test", request_id)


FLAGS = ("HYPERMESH_STARTUP_SCOPED_KEYS", "HYPERMESH_REQUIRE_KEY_VALIDATE",
         "HYPERMESH_REQUIRE_KEY_SCOPE")


def entry():
    return dict(tenant_id=str(uuid4()), organization_id=str(uuid4()),
                fingerprint="a"*64, kind="renter")


@pytest.mark.parametrize("disabled", FLAGS)
def test_no_discovery_without_all_guards(monkeypatch, disabled):
    for flag in FLAGS:
        monkeypatch.setenv(flag, "1")
    monkeypatch.delenv(disabled)
    assert startup_key_entries({"organization_keys":[entry()]}) == []


async def test_scoped_discovery_does_not_supply_validation(monkeypatch):
    from controlplane_api.config import settings

    for flag in FLAGS:
        monkeypatch.setenv(flag, "1")
    monkeypatch.setattr("hypermesh_gateway_service.control_plane.service_client", Grant)
    monkeypatch.setattr(settings, "hypermesh_internal_token", "fixture")
    tenant = uuid4()
    own = dict(entry(), tenant_id=str(tenant))
    foreign = dict(entry(), fingerprint="b"*64)
    body = {"keys": [], "key_fingerprints": ["legacy"], "organization_keys": [
        own, foreign, dict(own, organization_id=None), dict(own, kind="other"),
        dict(own, fingerprint="invalid"), None,
    ]}
    response = httpx.Response(200, json=body, request=httpx.Request("GET", "https://plane.invalid"))
    monkeypatch.setattr(httpx.AsyncClient, "get", AsyncMock(return_value=response))
    client = HttpControlPlane("https://plane.invalid", "fixture")
    index = await client.list_key_index()
    assert [item.fingerprint for item in index] == ["a"*64, "b"*64]
    pull = await client.list_tickets(tenant)
    assert pull.key_fingerprints == ["legacy", "a"*64]
    cache = TicketCache()
    cache.replace_from_pull(tenant, pull)
    assert cache.tenant_for_fingerprint("a"*64) == tenant
    assert cache.key_scope_for("a"*64) is None
    assert not cache.key_is_fresh("a"*64)
    pull.revoked_key_fingerprints = ["a"*64]
    cache.replace_from_pull(tenant, pull)
    assert cache.tenant_for_fingerprint("a"*64) is None


@pytest.mark.parametrize("status", [401, 403, 503])
async def test_rejected_index_grant_is_unavailable(monkeypatch, status):
    from fastapi import HTTPException

    monkeypatch.setattr("hypermesh_gateway_service.control_plane.service_client", Grant)
    monkeypatch.setattr(httpx.AsyncClient, "get", AsyncMock(return_value=httpx.Response(status)))
    with pytest.raises(HTTPException) as error:
        await HttpControlPlane("https://plane.invalid", "fixture").list_key_index()
    assert error.value.status_code == 503


@pytest.mark.parametrize("status,detail,expected", [
    (503, "Missing or invalid KEYCLOAK_ISSUER", "Missing or invalid KEYCLOAK_ISSUER"),
    (503, "KEYCLOAK_JWKS_URL must match KEYCLOAK_ISSUER", "KEYCLOAK_JWKS_URL must match KEYCLOAK_ISSUER"),
    (503, "Invalid GATEWAY_PRIVATE_KEY", "Gateway key index unavailable"),
    (503, "private", "Gateway key index unavailable"),
    (403, "Missing or invalid KEYCLOAK_ISSUER", "Gateway key index unavailable"),
])
async def test_plane_index_error_is_bounded(monkeypatch, status, detail, expected):
    from fastapi import HTTPException

    monkeypatch.setattr("hypermesh_gateway_service.control_plane.service_client", Grant)
    reply = httpx.Response(status, json={"detail": detail})
    monkeypatch.setattr(httpx.AsyncClient, "get", AsyncMock(return_value=reply))
    with pytest.raises(HTTPException) as error:
        await HttpControlPlane("https://plane.invalid", "fixture").list_key_index()
    assert error.value.detail == expected
