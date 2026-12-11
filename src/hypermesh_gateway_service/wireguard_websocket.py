"""WebSocket transport for the Gateway's existing WireGuard listener."""

import asyncio
from collections import Counter
from collections.abc import Awaitable, Callable
import os
import socket
from ipaddress import IPv4Address, IPv4Network

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from hypermesh_gateway_service.wg import endpoint_peer_key

router = APIRouter()
SUBPROTOCOL = "wireguard.v1"
MAX_DATAGRAM = 65507
MAX_CONNECTIONS = 256
MAX_CONNECTIONS_PER_PEER = 2
MAX_PENDING = 32
MAX_PENDING_PER_SOURCE = 4
# These are RFC 1918 and loopback network boundaries, never remote peer destinations.
PRIVATE_NETWORKS = tuple(
    IPv4Network(cidr) for cidr in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def listener() -> tuple[str, int]:
    address = IPv4Address(os.environ.get("HYPERMESH_WG_WS_BACKEND_IPV4", "127.0.0.1"))
    if not any(address in network for network in PRIVATE_NETWORKS):
        raise ValueError("Expected the Gateway's private WireGuard listener")
    return str(address), int(os.environ.get("HYPERMESH_WG_LISTEN_PORT", "51820"))


def wireguard_packet(data: bytes) -> bool:
    kind = int.from_bytes(data[:4], "little")
    return (kind, len(data)) in {(1, 148), (2, 92), (3, 64)} or (
        kind == 4 and 32 <= len(data) <= MAX_DATAGRAM
    )


class Admission:
    """Partition sockets awaiting WireGuard proof from established peers."""

    def __init__(self) -> None:
        self.pending: Counter[str] = Counter()
        self.established: Counter[str] = Counter()

    def reserve(self, source: str) -> bool:
        if self.pending.total() >= MAX_PENDING or self.pending[source] >= MAX_PENDING_PER_SOURCE:
            return False
        self.pending[source] += 1
        return True

    def promote(self, source: str, key: str) -> bool:
        if self.established.total() >= MAX_CONNECTIONS or self.established[key] >= MAX_CONNECTIONS_PER_PEER:
            return False
        self.release_pending(source)
        self.established[key] += 1
        return True

    def release_established(self, key: str) -> None:
        self.established[key] -= 1
        if not self.established[key]:
            del self.established[key]

    def release_pending(self, source: str) -> None:
        self.pending[source] -= 1
        if self.pending[source] == 0:
            del self.pending[source]


async def relay(ws: WebSocket, peer: socket.socket, promote: Callable[[tuple[str, int]], Awaitable[bool]]) -> None:
    loop = asyncio.get_running_loop()

    async def to_wireguard() -> None:
        while True:
            event = await ws.receive()
            if event["type"] == "websocket.disconnect":
                return
            data = event.get("bytes")
            if data is None or not wireguard_packet(data):
                await ws.close(code=1003)
                return
            await loop.sock_sendall(peer, data)

    async def from_wireguard() -> None:
        # Only a response from the configured WireGuard listener extends the
        # initial deadline. Existing sessions can resume with a transport packet.
        established = False
        deadline = loop.time() + 20
        while True:
            async with asyncio.timeout_at(deadline):
                data = await loop.sock_recv(peer, MAX_DATAGRAM)
            # Cookie replies alone are reachable before peer authentication.
            if not established and data[:4] in (b"\x02\x00\x00\x00", b"\x04\x00\x00\x00"):
                if not await promote(peer.getsockname()):
                    await ws.close(code=1013)
                    return
                established = True
            await ws.send_bytes(data)
            if established:
                deadline = loop.time() + 180

    tasks = [asyncio.create_task(to_wireguard()), asyncio.create_task(from_wireguard())]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@router.websocket("/v1/tunnels/wireguard")
async def wireguard_websocket(ws: WebSocket) -> None:
    if (SUBPROTOCOL not in ws.scope["subprotocols"] or "origin" in ws.headers or ws.scope["query_string"]):
        await ws.close(code=1008)
        return

    state = ws.app.state
    if not hasattr(state, "wireguard_admission"):
        state.wireguard_admission = Admission()
    admission = state.wireguard_admission
    # Use the ASGI peer identity supplied by the server's trusted proxy policy.
    source = ws.client.host if ws.client else "unknown"
    if not admission.reserve(source):
        await ws.close(code=1013)
        return

    established_key = None

    async def promote(endpoint: tuple[str, int]) -> bool:
        nonlocal established_key
        key = await asyncio.to_thread(endpoint_peer_key, *endpoint)
        if key is None or not admission.promote(source, key):
            return False
        established_key = key
        return True

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.setblocking(False)
            await asyncio.get_running_loop().sock_connect(peer, listener())
            await ws.accept(subprotocol=SUBPROTOCOL)
            await relay(ws, peer, promote)
    except WebSocketDisconnect:
        # The peer has already closed the transport.
        return
    except (TimeoutError, OSError):
        await ws.close(code=1011)
    finally:
        if established_key is not None:
            admission.release_established(established_key)
        else:
            admission.release_pending(source)
