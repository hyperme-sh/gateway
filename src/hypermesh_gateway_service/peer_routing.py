"""Move a chat once through the configured private edge to its handshake owner."""

import os
import re
from time import time
import ssl

import anyio
import httpx
from starlette.responses import StreamingResponse

from hypermesh_gateway_service.chat import chat_timeout
from hypermesh_gateway_service.errors import NOT_READY_REASON_HEADER, instance_not_ready
from hypermesh_gateway_service.wg import PEER_HANDSHAKE_STALE_S, peer_handshake_epoch

TARGET_HEADER = "X-Gateway-Peer-Replica"
REPLICA = re.compile(r"[a-z][a-z0-9-]{0,62}")
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def replica_name():
    value = os.environ.get("GATEWAY_REPLICA_NAME")
    if value is not None and not REPLICA.fullmatch(value):
        raise ValueError("Invalid Gateway replica name")
    return value


def edge_connection(replica):
    suffix = os.environ["GATEWAY_PEER_DNS_SUFFIX"]
    hostname = os.environ["GATEWAY_EDGE_HOSTNAME"]
    for name in (suffix, hostname):
        if len(name) > 253 or not all(DNS_LABEL.fullmatch(label) for label in name.split(".")):
            raise ValueError("Invalid Edge DNS binding")
    address = f"{replica}.{suffix}"
    context = ssl.create_default_context(cafile=os.environ.get("GATEWAY_EDGE_CA_FILE"))
    return address, hostname, context


async def report_handshakes(plane, tenant, tunnels):
    replica = replica_name()
    if replica is None:
        return
    expected = os.environ["HYPERMESH_WG_EXPECTED_PUBLIC_KEY"]
    for tunnel in tunnels:
        if tunnel.status != "allocated" or tunnel.server_public_key != expected or not tunnel.peer_public_key:
            continue
        epoch = await anyio.to_thread.run_sync(peer_handshake_epoch, tunnel.peer_public_key)
        if epoch and 0 <= time() - epoch < PEER_HANDSHAKE_STALE_S:
            await plane.report_peer_owner(tenant, tunnel.tunnel_id, {
                "replica": replica, "handshake_epoch": epoch, "peer_public_key": tunnel.peer_public_key,
            })


async def relay_to_owner(request, plane, tenant, ticket, *, ir):
    local = replica_name()
    if local is None:
        return None
    if not ticket or not ticket.tunnel_id or not ticket.peer_public_key:
        raise instance_not_ready("peer_owner_unavailable")
    try:
        owner = await plane.read_peer_owner(tenant, ticket.tunnel_id)
        target = owner["replica"]
        if (not REPLICA.fullmatch(target) or owner["peer_public_key"] != ticket.peer_public_key
                or not 0 <= time() - owner["handshake_epoch"] < PEER_HANDSHAKE_STALE_S):
            raise ValueError()
    except (httpx.HTTPError, KeyError, TypeError, ValueError):
        raise instance_not_ready("peer_owner_unavailable") from None
    if target == local:
        return None
    if request.headers.get(TARGET_HEADER):
        raise instance_not_ready("peer_owner_changed")
    path = "/v1/ir/chat/completions" if ir else "/v1/chat/completions"
    headers = {name: request.headers[name] for name in ("Authorization", "X-Api-Key") if name in request.headers}
    headers.update({TARGET_HEADER: target, "X-Tenant-ID": str(tenant), "Content-Type": "application/json",
                    "X-Hypermesh-Lease-Id": str(ticket.lease_id), "Accept-Encoding": "identity"})
    payload = await request.body()
    address, hostname, context = edge_connection(target)
    headers["Host"] = hostname
    client = httpx.AsyncClient(timeout=chat_timeout(), follow_redirects=False, trust_env=False, verify=context)
    try:
        outbound = client.build_request("POST", f"https://{address}:8443{path}", headers=headers,
                                        content=payload, extensions={"sni_hostname": hostname})
        response = await client.send(outbound, stream=True)
    except httpx.HTTPError:
        await client.aclose()
        raise instance_not_ready("peer_owner_unavailable") from None
    except BaseException:
        await client.aclose()
        raise

    closed = False

    async def close():
        nonlocal closed
        if not closed:
            closed = True
            with anyio.CancelScope(shield=True):
                try:
                    await response.aclose()
                finally:
                    await client.aclose()

    async def stream():
        try:
            async for block in response.aiter_bytes():
                yield block
        finally:
            await close()

    class OwnerResponse(StreamingResponse):
        async def __call__(self, scope, receive, send):
            try:
                await super().__call__(scope, receive, send)
            finally:
                await close()

    returned = {name: response.headers[name] for name in (
        "Content-Type", "Cache-Control", "Retry-After", "X-Accel-Buffering", NOT_READY_REASON_HEADER,
    ) if name in response.headers}
    return OwnerResponse(stream(), status_code=response.status_code, headers=returned)
