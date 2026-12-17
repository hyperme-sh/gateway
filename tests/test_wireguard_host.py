import base64
from dataclasses import replace
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
import uuid

import pytest

from hypermesh_gateway_service import wg, wg_identity, wireguard_host
from hypermesh_gateway_service.control_plane import GatewayTunnel
from hypermesh_gateway_service.routes import apply_allocated_tunnels


PUBLIC = base64.b64encode(bytes(range(32))).decode()
PEER = base64.b64encode(bytes(range(1, 33))).decode()
OTHER = base64.b64encode(bytes(range(2, 34))).decode()


def test_host_mode_never_opens_a_private_identity_file(monkeypatch):
    monkeypatch.setenv(wireguard_host.SOCKET_ENV, "/run/gateway/wireguard.sock")
    monkeypatch.setenv("HYPERMESH_WG_EXPECTED_PUBLIC_KEY", PUBLIC)
    monkeypatch.setenv("HYPERMESH_WG_APPLY", "1")
    monkeypatch.setattr(wireguard_host, "request", Mock(return_value={"ok": True, "public_key": PUBLIC}))
    monkeypatch.setattr(wg_identity, "read_private_key", Mock(side_effect=AssertionError("private key read")))
    assert wg_identity.local_identity([], registration_supported=True) == (None, PUBLIC)
    row = {"status": "allocated", "server_public_key": OTHER}
    with pytest.raises(ValueError, match="differs from assigned peers"):
        wg_identity.local_identity([row], registration_supported=True)
    with pytest.raises(ValueError, match="public-only Plane"):
        wg_identity.local_identity([], registration_supported=False)
    assert not Path(os.environ["HYPERMESH_WG_PRIVATE_KEY_FILE"]).exists()
    monkeypatch.setenv("HYPERMESH_WG_APPLY", "0")
    with pytest.raises(ValueError, match="requires peer enforcement"):
        wg_identity.retained_identity()


def test_host_mode_enforces_peer_health_even_without_tun(monkeypatch):
    monkeypatch.setenv(wireguard_host.SOCKET_ENV, "/run/gateway/wireguard.sock")
    monkeypatch.setattr(wg, "tun_available", lambda: False)
    stats = Mock(return_value=(0, 1, 2))
    monkeypatch.setattr(wireguard_host, "peer_stats", stats)
    assert not wg.peer_is_up(PEER, now=1000)
    stats.return_value = (995, 3, 4)
    assert wg.peer_is_up(PEER, now=1000)
    assert not wg.peer_is_up(PEER, now=2000)
    assert wg.peer_counters(PEER) == (3, 4, 1)
    stats.side_effect = RuntimeError("offline")
    assert not wg.peer_is_up(PEER, now=1000)


def test_host_mode_applies_only_its_public_assignments_without_key_material(monkeypatch):
    monkeypatch.setenv(wireguard_host.SOCKET_ENV, "/run/gateway/wireguard.sock")
    monkeypatch.setenv("HYPERMESH_WG_EXPECTED_PUBLIC_KEY", PUBLIC)
    request = Mock(return_value={"ok": True})
    monkeypatch.setattr(wireguard_host, "request", request)
    common = dict(lease_id=None, status="allocated", endpoint="", server_private_key=None,
                  allowed_ips="10.77.0.2/32", client_address="10.77.0.2/32")
    own = GatewayTunnel(tunnel_id=uuid.uuid4(), server_public_key=PUBLIC, peer_public_key=PEER, **common)
    foreign = GatewayTunnel(tunnel_id=uuid.uuid4(), server_public_key=OTHER, peer_public_key=OTHER, **common)
    assert apply_allocated_tunnels([own, foreign]) == 1
    request.assert_called_once_with("apply", peer=PEER, address="10.77.0.2")


def test_wireguard_host_refuses_outside_and_occupied_routes():
    commands = []

    def run(arguments, **kwargs):
        commands.append(arguments)
        output = {
            "public-key": PUBLIC,
            "allowed-ips": f"{OTHER}\t10.77.0.3/32, 10.77.0.4/32\n",
            "latest-handshakes": f"{PEER}\t120\n",
            "transfer": f"{PEER}\t340\t560\n",
            "endpoints": f"{PEER}\t127.0.0.1:54400\n",
        }.get(arguments[-1], "")
        return SimpleNamespace(stdout=output)

    service = wireguard_host.Interface("wg0", "10.77.0.0/24", PUBLIC, run=run)
    for address in ("10.77.1.2", "10.77.0.1", "10.77.0.3"):
        with pytest.raises(ValueError):
            service.handle({"operation": "apply", "peer": PEER, "address": address})
    assert all(command[1] == "show" for command in commands)
    assert service.handle({"operation": "apply", "peer": PEER, "address": "10.77.0.2"}) == {"ok": True}
    assert commands[-1] == ["/usr/bin/wg", "set", "wg0", "peer", PEER, "allowed-ips", "10.77.0.2/32"]
    assert service.handle({"operation": "stats", "peer": PEER}) == {"ok": True, "handshake": 120, "rx": 340, "tx": 560}
    assert service.handle({"operation": "endpoint-key", "address": "127.0.0.1", "port": 54400}) == {"ok": True, "peer": PEER}
    assert service.handle({"operation": "endpoint-key", "address": "127.0.0.1", "port": 54401}) == {"ok": True, "peer": None}
    with pytest.raises(ValueError, match="Unsupported"):
        service.handle({"operation": "private-key"})
    assert not any("dump" in command or "private-key" in command for command in commands)


def test_message_reader_caps_input_and_preserves_only_one_request():
    connection = Mock()
    connection.gettimeout.return_value = 2
    connection.recv.side_effect = [b'{"operation":', b'"identity"}\n']
    assert wireguard_host.read_message(connection) == {"operation": "identity"}
    connection.recv.side_effect = [b"x" * (wireguard_host.MAX_MESSAGE + 1)]
    with pytest.raises(ValueError, match="Invalid WireGuard host message"):
        wireguard_host.read_message(connection)


def test_scale_out_reconciles_each_replica_against_its_kernel():
    def replica():
        routes = {}
        writes = []

        def run(args, **kwargs):
            _, operation, _, *fields = args
            if operation == "show":
                output = PUBLIC if fields == ["public-key"] else "\n".join(
                    f"{peer}\t{route}" for peer, route in routes.items()
                )
            else:
                _, peer, verb, *values = fields
                if verb == "remove":
                    routes.pop(peer, None)
                else:
                    routes[peer], = values
                writes.append(fields)
                output = ""
            return SimpleNamespace(stdout=output)

        return wireguard_host.Interface("wg-hm", "10.77.0.0/24", PUBLIC, run=run), routes, writes

    allocation = GatewayTunnel(tunnel_id=uuid.uuid4(), lease_id=None, status="allocated",
                               endpoint="", server_public_key=PUBLIC, server_private_key=None,
                               peer_public_key=PEER, allowed_ips="10.77.0.2/32", client_address="10.77.0.2/32")
    for service, routes, writes in (replica(), replica()):
        def request(operation, **fields):
            return service.handle({"operation": operation, **fields})

        env = {wireguard_host.SOCKET_ENV: "/fixture", "HYPERMESH_WG_EXPECTED_PUBLIC_KEY": PUBLIC}
        with patch.dict(os.environ, env), patch.object(wireguard_host, "request", request):
            assert apply_allocated_tunnels([allocation]) == 1
            assert apply_allocated_tunnels([allocation]) == 1
            assert len(writes) == 1
            routes[PEER] = "10.77.0.3/32"
            assert apply_allocated_tunnels([allocation]) == 1
            assert routes[PEER] == "10.77.0.2/32"
            assert apply_allocated_tunnels([replace(allocation, status="revoked")]) == 0
            assert routes == {}

def test_direct_interface_identity_uses_its_live_wireguard_device(monkeypatch):
    monkeypatch.delenv(wireguard_host.SOCKET_ENV, raising=False)
    run = Mock()
    monkeypatch.setattr(wg.subprocess, "run", run)
    run.return_value.stdout = PUBLIC + "\n"
    assert wg.interface_identity_matches(PUBLIC)
    run.assert_called_once_with(
        ["wg", "show", wg.WG_IFACE, "public-key"], capture_output=True, text=True, check=True, timeout=3,
    )
    run.return_value.stdout = OTHER + "\n"
    assert not wg.interface_identity_matches(PUBLIC)
    run.side_effect = OSError()
    assert not wg.interface_identity_matches(PUBLIC)

@pytest.mark.parametrize("host_managed", [False, True])
def test_revoked_peer_removal_failure_cannot_qualify_a_replica(monkeypatch, host_managed):
    monkeypatch.setenv("GATEWAY_REPLICA_NAME", "edge-1")
    monkeypatch.setenv("HYPERMESH_WG_EXPECTED_PUBLIC_KEY", PUBLIC)
    monkeypatch.setattr(wireguard_host, "enabled", lambda: host_managed)
    monkeypatch.setattr("hypermesh_gateway_service.routes.remove_peer", lambda key: False)
    revoked = GatewayTunnel(
        tunnel_id=uuid.uuid4(), lease_id=None, status="revoked", endpoint="",
        server_private_key=None, server_public_key=PUBLIC, peer_public_key=PEER,
        allowed_ips="10.77.0.2/32", client_address="10.77.0.2/32",
    )
    with pytest.raises(RuntimeError, match="could not remove"):
        apply_allocated_tunnels([revoked])


@pytest.mark.parametrize("interfaces, removed", [
    ([(1, "lo")], True),
    ([(1, "lo"), (2, wg.WG_IFACE)], False),
    (OSError("unavailable"), False),
])
def test_direct_revocation_before_interface_creation(monkeypatch, interfaces, removed):
    monkeypatch.delenv(wireguard_host.SOCKET_ENV, raising=False)
    monkeypatch.setattr(wg, "should_apply", lambda: True)
    monkeypatch.setattr(wg, "_applied_host_peers", {PEER})
    monkeypatch.setattr(wg, "_run", Mock(side_effect=wg.subprocess.CalledProcessError(1, "wg")))
    devices = Mock(side_effect=interfaces) if isinstance(interfaces, OSError) else Mock(return_value=interfaces)
    monkeypatch.setattr(wg.socket, "if_nameindex", devices)
    assert wg.remove_peer(PEER) is removed
    assert (PEER in wg._applied_host_peers) is not removed
