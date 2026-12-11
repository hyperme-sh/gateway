import socket

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from hypermesh_gateway_service import wireguard_websocket as transport

PATH = "/v1/tunnels/wireguard"


@pytest.fixture
def client():
    app = FastAPI()
    app.include_router(transport.router)
    with TestClient(app) as client:
        yield client


@pytest.mark.parametrize("suffix,protocol,headers", [
    ("", [], {}),
    ("?target=192.0.2.1", [transport.SUBPROTOCOL], {}),
    ("", [transport.SUBPROTOCOL], {"origin": "https://example.org"}),
])
def test_rejects_invalid_upgrades(client, suffix, protocol, headers):
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(PATH + suffix, subprotocols=protocol, headers=headers):
            pytest.fail("unexpected upgrade")


def test_binary_wireguard_datagrams_round_trip(client, monkeypatch):
    monkeypatch.setattr(transport, "endpoint_peer_key", lambda *endpoint: "registered-peer")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(2)
        monkeypatch.setenv("HYPERMESH_WG_LISTEN_PORT", str(listener.getsockname()[1]))
        with client.websocket_connect(PATH, subprotocols=[transport.SUBPROTOCOL]) as ws:
            assert ws.accepted_subprotocol == transport.SUBPROTOCOL
            initiation = b"\x01" + bytes(147)
            ws.send_bytes(initiation)
            packet, source = listener.recvfrom(512)
            assert packet == initiation
            reply = b"\x02" + bytes(91)
            listener.sendto(reply, source)
            assert ws.receive_bytes() == reply
            assert client.app.state.wireguard_admission.established == {"registered-peer": 1}
            assert not client.app.state.wireguard_admission.pending
            ws.send_text("invalid")
            with pytest.raises(WebSocketDisconnect) as closed:
                ws.receive_bytes()
            assert closed.value.code == 1003
    assert client.app.state.wireguard_admission.established == {}


def test_pending_upgrades_have_separate_source_and_process_budgets(monkeypatch):
    monkeypatch.setattr(transport, "MAX_PENDING", 3)
    monkeypatch.setattr(transport, "MAX_PENDING_PER_SOURCE", 2)
    admission = transport.Admission()
    assert admission.reserve("client-a")
    assert admission.reserve("client-a")
    assert not admission.reserve("client-a")
    assert admission.reserve("client-b")
    assert not admission.reserve("client-c")
    assert admission.established == {}
    admission.release_pending("client-b")
    assert "client-b" not in admission.pending
    assert admission.reserve("client-c")


def test_established_capacity_is_limited_by_authenticated_key_across_sources(monkeypatch):
    monkeypatch.setattr(transport, "MAX_CONNECTIONS_PER_PEER", 1)
    admission = transport.Admission()
    assert admission.reserve("first")
    assert admission.promote("first", "key-a")
    assert admission.reserve("second")
    assert not admission.promote("second", "key-a")
    assert admission.promote("second", "key-b")
    admission.release_established("key-a")
    assert admission.reserve("third")
    assert admission.promote("third", "key-a")
