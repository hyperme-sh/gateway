"""WebSocket transport for the Gateway's existing WireGuard listener."""

import asyncio
import os
import socket
from ipaddress import IPv4Address, IPv4Network

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

router = APIRouter()
SUBPROTOCOL = "wireguard.v1"
MAX_DATAGRAM = 65507
MAX_CONNECTIONS = 256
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


async def relay(ws: WebSocket, peer: socket.socket) -> None:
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
        timeout = 20
        while True:
            async with asyncio.timeout(timeout):
                data = await loop.sock_recv(peer, MAX_DATAGRAM)
            await ws.send_bytes(data)
            timeout = 180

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
    active = getattr(state, "wireguard_websockets", 0)
    if active >= MAX_CONNECTIONS:
        await ws.close(code=1013)
        return
    state.wireguard_websockets = active + 1
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.setblocking(False)
            await asyncio.get_running_loop().sock_connect(peer, listener())
            await ws.accept(subprotocol=SUBPROTOCOL)
            await relay(ws, peer)
    except WebSocketDisconnect:
        # The peer has already closed the transport.
        return
    except (TimeoutError, OSError):
        await ws.close(code=1011)
    finally:
        state.wireguard_websockets -= 1
