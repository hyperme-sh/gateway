from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException
from starlette.requests import Request

from hypermesh_gateway_service import peer_routing


def chat_request(headers):
    async def receive():
        return {"type": "http.request", "body": b'{"messages":[]}', "more_body": False}

    return Request({"type": "http", "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()]}, receive)


async def test_chat_reaches_the_current_owner_once(monkeypatch):
    monkeypatch.setenv("GATEWAY_REPLICA_NAME", "spanogw000000")
    monkeypatch.setenv("GATEWAY_PEER_DNS_SUFFIX", "3b4f.internal.cloudapp.net")
    monkeypatch.setenv("GATEWAY_EDGE_HOSTNAME", "gateway.example.test")
    monkeypatch.setattr(peer_routing, "time", lambda: 1000)
    ticket = SimpleNamespace(lease_id=uuid4(), tunnel_id=uuid4(), peer_public_key="peer-key")
    tenant = uuid4()
    plane = AsyncMock()
    owner = {"replica": "spanogw000001", "handshake_epoch": 999, "peer_public_key": "peer-key"}
    plane.read_peer_owner.return_value = owner
    calls = []

    async def sink(req):
        calls.append(req)
        assert str(req.url) == "https://spanogw000001.3b4f.internal.cloudapp.net:8443/v1/ir/chat/completions"
        assert req.headers["host"] == req.extensions["sni_hostname"] == "gateway.example.test"
        assert req.headers["X-Gateway-Peer-Replica"] == owner["replica"]
        assert req.headers["X-Hypermesh-Lease-Id"] == str(ticket.lease_id)
        assert req.headers["Authorization"] == "Bearer fixture"
        assert "X-Forwarded-Host" not in req.headers
        return httpx.Response(200, content=b"streamed", headers={"Content-Type": "text/event-stream", "X-Accel-Buffering": "no"})

    client = httpx.AsyncClient(transport=httpx.MockTransport(sink))
    monkeypatch.setattr(peer_routing.httpx, "AsyncClient", lambda **kwargs: client)
    request = chat_request({"Authorization": "Bearer fixture", "X-Forwarded-Host": "unused.invalid"})
    response = await peer_routing.relay_to_owner(request, plane, tenant, ticket, ir=True)
    assert b"".join([chunk async for chunk in response.body_iterator]) == b"streamed"
    assert response.headers["x-accel-buffering"] == "no"
    assert client.is_closed
    received = chat_request({"X-Gateway-Peer-Replica": owner["replica"]})
    with pytest.raises(HTTPException) as changed:
        await peer_routing.relay_to_owner(received, plane, tenant, ticket, ir=True)
    assert changed.value.status_code == 409
    monkeypatch.setenv("GATEWAY_REPLICA_NAME", owner["replica"])
    assert await peer_routing.relay_to_owner(received, plane, tenant, ticket, ir=True) is None
    owner["handshake_epoch"] = 100
    with pytest.raises(HTTPException):
        await peer_routing.relay_to_owner(received, plane, tenant, ticket, ir=True)
    assert len(calls) == 1


async def test_reports_only_locally_observed_handshakes(monkeypatch):
    monkeypatch.setenv("GATEWAY_REPLICA_NAME", "spanogw000001")
    monkeypatch.setenv("HYPERMESH_WG_EXPECTED_PUBLIC_KEY", "assigned-gateway")
    monkeypatch.setattr(peer_routing, "time", lambda: 1000)
    monkeypatch.setattr(peer_routing, "peer_handshake_epoch", lambda key: 999 if key == "live" else 0)
    plane = AsyncMock()
    tenant, tunnel = uuid4(), uuid4()
    rows = [SimpleNamespace(tunnel_id=tunnel, status=status, server_public_key=gateway, peer_public_key=key)
            for status, gateway, key in (("allocated", "assigned-gateway", "live"),
                                         ("allocated", "assigned-gateway", "missing"),
                                         ("revoked", "assigned-gateway", "live"), ("allocated", "other", "live"))]
    await peer_routing.report_handshakes(plane, tenant, rows)
    plane.report_peer_owner.assert_awaited_once_with(tenant, tunnel, {
        "replica": "spanogw000001", "handshake_epoch": 999, "peer_public_key": "live",
    })
