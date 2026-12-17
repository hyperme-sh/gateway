"""Apply the gateway side of a real WireGuard host peer.

One WireGuard peer per HOST, not per lease. Reconcile that peer when missing. A standing
wg-hm iface still receives the peer. Do not add or drop a peer on
lease_start or lease_stop. remove_peer is host teardown only (failed certification /
device revoke).

The host-managed path uses a local peer API. The direct path configures the
interface itself and remains available for existing deployments and fixtures.
"""

from __future__ import annotations

import logging
import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from hypermesh_gateway_service import wireguard_host

logger = logging.getLogger(__name__)

WG_IFACE = os.environ.get("HYPERMESH_WG_IFACE", "wg-hm")
WG_LISTEN_PORT = int(os.environ.get("HYPERMESH_WG_LISTEN_PORT", "51820"))
WG_GATEWAY_ADDR = os.environ.get("HYPERMESH_WG_GATEWAY_ADDR", "10.77.0.1/24")
PEER_HANDSHAKE_STALE_S = int(os.environ.get("HYPERMESH_WG_HANDSHAKE_STALE_S", "180"))
_applied_host_peers: set[str] = set()


def tun_available() -> bool:
    return Path("/dev/net/tun").exists()


def should_apply() -> bool:
    if wireguard_host.enabled():
        return True
    if os.environ.get("HYPERMESH_WG_APPLY", "1") in {"0", "false", "no"}:
        return False
    return tun_available()


def interface_identity_matches(expected: str | None) -> bool:
    """Sample the configured interface's public identity during assignment refresh."""
    if not expected:
        return False
    try:
        if wireguard_host.enabled():
            return wireguard_host.identity(expected) == expected
        result = subprocess.run(
            ["wg", "show", WG_IFACE, "public-key"],
            capture_output=True, text=True, check=True, timeout=3,
        )
        return result.stdout.strip() == expected
    except (OSError, subprocess.SubprocessError, ValueError, RuntimeError):
        return False


def _run(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True, capture_output=True, text=True)


def _peer_has_route(peer_public_key: str, route: str) -> bool:
    try:
        result = subprocess.run(
            ["wg", "show", WG_IFACE, "allowed-ips"],
            check=True,
            capture_output=True,
            text=True,
        )
    except (FileNotFoundError, subprocess.CalledProcessError):
        return False
    return any(row.split() == [peer_public_key, route] for row in result.stdout.splitlines())


def apply_gateway(
    *,
    server_private_key: str | None,
    peer_public_key: str,
    client_address: str,
    listen_port: int = WG_LISTEN_PORT,
) -> bool:
    if wireguard_host.enabled():
        try:
            wireguard_host.request("apply", peer=peer_public_key, address=client_address.split("/", 1)[0])
            return True
        except RuntimeError:
            logger.warning("WireGuard host peer update refused")
            return False
    if not should_apply():
        logger.info("wireguard apply skipped (no tun or HYPERMESH_WG_APPLY=0)")
        return False
    if not server_private_key or not peer_public_key:
        logger.info("wireguard apply skipped (missing keys)")
        return False
    peer_ip = client_address.split("/", 1)[0]
    route = peer_ip + "/32"
    if peer_public_key in _applied_host_peers and _peer_has_route(peer_public_key, route):
        logger.info("wireguard host peer already applied")
        return True
    _applied_host_peers.discard(peer_public_key)
    with tempfile.NamedTemporaryFile("w", delete=False) as handle:
        handle.write(server_private_key + "\n")
        key_path = handle.name
    try:
        os.chmod(key_path, 0o600)
        _ensure_iface(listen_port, key_path)
        _run(
            [
                "wg",
                "set",
                WG_IFACE,
                "peer",
                peer_public_key,
                "allowed-ips",
                route,
            ]
        )
        _ensure_address()
        _run(["ip", "link", "set", WG_IFACE, "up"])
        _applied_host_peers.add(peer_public_key)
        logger.info("wireguard gateway applied on %s", WG_IFACE)
        return True
    except FileNotFoundError:
        logger.warning("wireguard tools not installed; gateway apply skipped")
    except subprocess.CalledProcessError as exc:
        logger.warning("wireguard apply failed: %s", exc.returncode)
    finally:
        try:
            os.unlink(key_path)
        except OSError:
            pass
    return False


def _ensure_iface(listen_port: int, key_path: str) -> None:
    """Create wg-hm once. A standing iface must still accept `wg set`."""

    try:
        _run(["ip", "link", "add", WG_IFACE, "type", "wireguard"])
    except subprocess.CalledProcessError:
        logger.info("wireguard iface %s already present", WG_IFACE)
    _run(["wg", "set", WG_IFACE, "listen-port", str(listen_port), "private-key", key_path])


def _ensure_address() -> None:
    try:
        _run(["ip", "address", "add", WG_GATEWAY_ADDR, "dev", WG_IFACE])
    except subprocess.CalledProcessError:
        logger.info("wireguard address already present on %s", WG_IFACE)


def remove_peer(peer_public_key: str) -> bool:
    """Host-level teardown only. Do not call on lease_start or lease_stop."""

    if not should_apply() or not peer_public_key:
        return False
    if wireguard_host.enabled():
        try:
            wireguard_host.request("remove", peer=peer_public_key)
        except RuntimeError:
            logger.warning("WireGuard host peer removal refused")
            return False
        return True
    try:
        _run(["wg", "set", WG_IFACE, "peer", peer_public_key, "remove"])
    except FileNotFoundError:
        return False
    except subprocess.CalledProcessError:
        # A direct replica can receive revocations before its first allocation
        # creates the interface. A missing interface contains no revoked peers.
        try:
            if any(name == WG_IFACE for _, name in socket.if_nameindex()):
                return False
        except OSError:
            return False
    _applied_host_peers.discard(peer_public_key)
    return True


def endpoint_peer_key(address: str, port: int) -> str | None:
    """Read the peer identity assigned to this relay socket by the kernel."""
    try:
        if wireguard_host.enabled():
            reply = wireguard_host.request("endpoint-key", address=address, port=port)
            return wireguard_host.public_key(reply["peer"]) if reply.get("peer") else None
        result = subprocess.run(
            ["wg", "show", WG_IFACE, "endpoints"], check=True, capture_output=True, text=True, timeout=2
        )
        return wireguard_host.endpoint_key(result.stdout, address, port)
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        return None


def peer_handshake_epoch(peer_public_key: str) -> int | None:
    """Last handshake unix time for a host peer. None if dump cannot be read.

    Does not add or drop a peer.
    """

    if not peer_public_key:
        return None
    if wireguard_host.enabled():
        try:
            epoch, _, _ = wireguard_host.peer_stats(peer_public_key)
            return epoch
        except RuntimeError:
            return None
    try:
        result = subprocess.run(
            ["wg", "show", WG_IFACE, "dump"],
            check=True,
            capture_output=True,
            text=True,
        )
    except (FileNotFoundError, subprocess.CalledProcessError):
        return None
    for line in result.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 6 and parts[0] == peer_public_key:
            try:
                return int(parts[4])
            except ValueError:
                return None
    return 0


def peer_counters(peer_public_key: str) -> tuple[int, int, int]:
    """Return (rx_bytes, tx_bytes, handshake_present). Does not flap the peer."""

    if not peer_public_key:
        return (0, 0, 0)
    if wireguard_host.enabled():
        try:
            epoch, rx, tx = wireguard_host.peer_stats(peer_public_key)
            return rx, tx, int(epoch > 0)
        except RuntimeError:
            return 0, 0, 0
    try:
        result = subprocess.run(
            ["wg", "show", WG_IFACE, "dump"],
            check=True,
            capture_output=True,
            text=True,
        )
    except (FileNotFoundError, subprocess.CalledProcessError):
        return (0, 0, 0)
    for line in result.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 8 and parts[0] == peer_public_key:
            try:
                handshake = int(parts[4])
                rx_bytes = int(parts[5])
                tx_bytes = int(parts[6])
            except ValueError:
                return (0, 0, 0)
            return (rx_bytes, tx_bytes, 1 if handshake > 0 else 0)
    return (0, 0, 0)


def peer_is_up(peer_public_key: str | None, *, now: int | None = None) -> bool:
    """Fail closed when the host peer is missing, never-handshaked, or stale.

    When WireGuard apply is off (unit tests / no tun), there is no kernel
    peer to read. Callers inject `app.state.peer_up` for those runs.
    """

    if not should_apply():
        return True
    if not peer_public_key:
        return False
    epoch = peer_handshake_epoch(peer_public_key)
    if epoch is None or epoch <= 0:
        return False
    clock = now if now is not None else int(time.time())
    return (clock - epoch) < PEER_HANDSHAKE_STALE_S

