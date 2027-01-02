"""HTTPS hop to spanopticon with hm_gw_. Pull tickets/tunnels, post metrics.

Chat uses the cached signed ticket and standing WireGuard peer. It reads the
current lease run control from Plane before forwarding new work.
"""

from __future__ import annotations

import asyncio
import os
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

import httpx
from controlplane_identity.security.service_tokens import configured_client
from fastapi import HTTPException

from hypermesh_gateway_service.tickets import CachedTicket, TicketPull


INDEX_UNAVAILABLE = "Gateway key index unavailable"
ISSUER_ERRORS = (
    "Missing or invalid KEYCLOAK_ISSUER",
    "KEYCLOAK_JWKS_URL must match KEYCLOAK_ISSUER",
)
INDEX_ERRORS = (
    *ISSUER_ERRORS,
    "Supply exactly one of GATEWAY_PRIVATE_KEY or GATEWAY_PRIVATE_KEY_FILE",
    "Invalid GATEWAY_PRIVATE_KEY",
    "Missing or invalid KEYCLOAK_CLIENT_KEY_ID",
    "Missing or invalid KEYCLOAK_CLIENT_PRIVATE_KEY",
    "KEYCLOAK_CLIENT_PRIVATE_KEY must use P-384",
)


def plane_index_error(response: httpx.Response) -> str:
    """Only Plane's fixed verifier configuration errors may reach callers."""
    if response.status_code == 503 and len(response.content) <= 1024:
        try:
            body = response.json()
        except (ValueError, RecursionError):
            return INDEX_UNAVAILABLE
        for message in ISSUER_ERRORS:
            if body == {"detail": message}:
                return message
    return INDEX_UNAVAILABLE


@dataclass(frozen=True)
class KeyIndexEntry:
    fingerprint: str
    tenant_id: uuid.UUID
    kind: str = "renter"

def startup_key_entries(body, tenant_id=None):
    """Discover a tenant only. Validation supplies the authoritative organization."""
    flags = ("HYPERMESH_STARTUP_SCOPED_KEYS", "HYPERMESH_REQUIRE_KEY_VALIDATE",
             "HYPERMESH_REQUIRE_KEY_SCOPE")
    if any(os.environ.get(flag) != "1" for flag in flags):
        return []
    rows = body.get("organization_keys")
    if not isinstance(rows, list):
        return []
    entries = []
    for row in rows:
        if not isinstance(row, dict) or row.get("kind") not in ("renter", "ir"):
            continue
        try:
            tenant = uuid.UUID(str(row["tenant_id"]))
            organization = uuid.UUID(str(row["organization_id"]))
        except (ValueError, KeyError):
            continue
        if not organization.int or not tenant.int or (tenant_id is not None and tenant != tenant_id):
            continue
        fingerprint = row.get("fingerprint")
        if isinstance(fingerprint, str) and re.fullmatch("[0-9a-f]{64}", fingerprint):
            entries.append(KeyIndexEntry(fingerprint, tenant, row["kind"]))
    return entries


INSTANCE_NOT_READY = "instance not ready"


def _parse_dt(raw: object) -> datetime | None:
    if not raw:
        return None
    return datetime.fromisoformat(str(raw).replace("Z", "+00:00"))


@dataclass(frozen=True)
class LeaseView:
    id: uuid.UUID
    status: str
    kind: str
    catalog_id: str | None


@dataclass(frozen=True)
class GatewayTunnel:
    tunnel_id: uuid.UUID
    lease_id: uuid.UUID | None
    status: str
    endpoint: str
    server_private_key: str | None = field(repr=False)
    server_public_key: str
    peer_public_key: str | None
    allowed_ips: str
    client_address: str


class RunControlConflict(Exception):
    pass


RUN_ACTIONS = {"pause": "paused", "drain": "draining", "resume": "running", "cancel": "cancelled"}


class ControlPlane(Protocol):
    async def gateway_identity(self, tenant_id: uuid.UUID) -> uuid.UUID: ...

    async def lease_run_state(self, tenant_id: uuid.UUID, lease_id: uuid.UUID) -> str: ...

    async def apply_run_action(self, tenant_id: uuid.UUID, lease_id: uuid.UUID, action: str) -> str: ...


    async def list_tunnels(self, tenant_id: uuid.UUID) -> list[GatewayTunnel]: ...

    async def list_tickets(self, tenant_id: uuid.UUID) -> TicketPull: ...

    async def list_key_index(self) -> list[KeyIndexEntry]: ...

    async def post_metrics(
        self,
        tenant_id: uuid.UUID,
        *,
        tunnel_id: uuid.UUID | None,
        lease_id: uuid.UUID | None,
        bytes_in: int,
        bytes_out: int,
        handshake_count: int,
        metric_id: uuid.UUID | None = None,
    ) -> None: ...

    async def post_safety_flag(self, record: Any) -> None: ...


class HttpControlPlane:
    def __init__(self, base_url: str, service_secret: str) -> None:
        if not service_secret.strip():
            raise ValueError("Gateway service credential required")
        self._base = base_url.rstrip("/")
        self._secret = service_secret
        self._run_slots = asyncio.BoundedSemaphore(16)
        self._run_client: httpx.AsyncClient | None = None

    async def close(self):
        if self._run_client is not None:
            await self._run_client.aclose()
            self._run_client = None

    def _headers(self, tenant_id: uuid.UUID) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._secret}",
            "X-Tenant-ID": str(tenant_id),
        }

    async def _lease_run_control(self, tenant_id, lease_id, action=None):
        url = f"{self._base}/api/v1/hypermesh/gateway/leases/{lease_id}/control"
        headers = self._headers(tenant_id)
        if self._run_slots.locked():
            raise httpx.PoolTimeout("Plane lease run control is at capacity")
        async with self._run_slots:
            if self._run_client is None:
                self._run_client = httpx.AsyncClient(
                    timeout=5, trust_env=False, follow_redirects=False,
                    limits=httpx.Limits(max_connections=16, max_keepalive_connections=16),
                )
            client = self._run_client
            if action is None:
                response = await client.get(url, headers=headers)
            else:
                response = await client.put(url, headers=headers, json={"action": action})
        if action is not None and response.status_code == 409:
            raise RunControlConflict()
        response.raise_for_status()
        try:
            state = response.json()["state"]
        except (ValueError, KeyError, TypeError) as exc:
            raise ValueError("Plane lease run state is invalid") from exc
        if state not in RUN_ACTIONS.values() or (action is not None and state != RUN_ACTIONS[action]):
            raise ValueError("Plane lease run state is invalid")
        return state

    async def lease_run_state(self, tenant_id, lease_id):
        return await self._lease_run_control(tenant_id, lease_id)

    async def apply_run_action(self, tenant_id, lease_id, action):
        return await self._lease_run_control(tenant_id, lease_id, action)

    async def gateway_identity(self, tenant_id: uuid.UUID) -> uuid.UUID:
        async with httpx.AsyncClient(
            timeout=5, trust_env=False, follow_redirects=False
        ) as client:
            response = await client.get(
                f"{self._base}/api/v1/hypermesh/gateway/identity",
                headers=self._headers(tenant_id),
            )
        if response.status_code != 200:
            raise PermissionError("Gateway identity unavailable")
        body = response.json()
        if not isinstance(body, dict) or body.get("tenant_id") != str(tenant_id):
            raise PermissionError("Gateway identity scope mismatch")
        return uuid.UUID(body["gateway_id"])


    async def report_peer_owner(self, tenant_id, tunnel_id, observation):
        async with httpx.AsyncClient(timeout=5, trust_env=False) as client:
            response = await client.put(
                f"{self._base}/api/v1/hypermesh/gateway/tunnels/{tunnel_id}/peer-owner",
                headers=self._headers(tenant_id), json=observation,
            )
            response.raise_for_status()

    async def read_peer_owner(self, tenant_id, tunnel_id):
        async with httpx.AsyncClient(timeout=5, trust_env=False) as client:
            response = await client.get(
                f"{self._base}/api/v1/hypermesh/gateway/tunnels/{tunnel_id}/peer-owner",
                headers=self._headers(tenant_id),
            )
            response.raise_for_status()
            return response.json()

    async def read_router_document(self, tenant_id, key):
        url = f"{self._base}/api/v1/hypermesh/gateway/router-documents/{key}"
        async with httpx.AsyncClient(timeout=5, trust_env=False) as client:
            response = await client.get(url, headers=self._headers(tenant_id))
            response.raise_for_status()
            return response.json()

    async def write_router_document(self, tenant_id, key, revision, document):
        url = f"{self._base}/api/v1/hypermesh/gateway/router-documents/{key}"
        async with httpx.AsyncClient(timeout=5, trust_env=False) as client:
            response = await client.put(url, headers=self._headers(tenant_id),
                                        json={"revision": revision, "document": document})
            response.raise_for_status()

    async def list_tunnels(self, tenant_id: uuid.UUID) -> list[GatewayTunnel]:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(
                f"{self._base}/api/v1/hypermesh/gateway/tunnels",
                headers=self._headers(tenant_id),
            )
        if response.status_code == 401:
            raise PermissionError("Gateway service credential required")
        response.raise_for_status()
        rows = response.json()
        from hypermesh_gateway_service.wg_identity import local_identity
        supported = response.headers.get("X-Hypermesh-Gateway-Key-Custody") == "public-v1"
        import asyncio
        identity = await asyncio.to_thread(local_identity, rows, registration_supported=supported)
        if supported and identity:
            async with httpx.AsyncClient(timeout=15, trust_env=False, follow_redirects=False) as client:
                registered = await client.post(
                    f"{self._base}/api/v1/hypermesh/gateway/wireguard",
                    headers=self._headers(tenant_id), json={"public_key": identity[1]},
                )
            registered.raise_for_status()
            if registered.json() != {"public_key": identity[1]}:
                raise ValueError("Gateway public-key registration mismatch")
        out: list[GatewayTunnel] = []
        for row in rows:
            out.append(
                GatewayTunnel(
                    tunnel_id=uuid.UUID(str(row["tunnel_id"])),
                    lease_id=uuid.UUID(str(row["lease_id"])) if row.get("lease_id") else None,
                    status=str(row["status"]),
                    endpoint=str(row["endpoint"]),
                    server_private_key=identity[0] if identity and row.get("status") == "allocated" else None,
                    server_public_key=str(row["server_public_key"]),
                    peer_public_key=row.get("peer_public_key"),
                    allowed_ips=str(row["allowed_ips"]),
                    client_address=str(row["client_address"]),
                )
            )
        return out

    async def list_tickets(self, tenant_id: uuid.UUID) -> TicketPull:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(
                f"{self._base}/api/v1/hypermesh/gateway/tickets",
                headers=self._headers(tenant_id),
            )
        if response.status_code == 401:
            raise PermissionError("Gateway service credential required")
        response.raise_for_status()
        body = response.json()
        if not isinstance(body, dict):
            body = {}
        tickets: list[CachedTicket] = []
        for row in body.get("tickets", []):
            exp = _parse_dt(row.get("exp"))
            device_raw = row.get("device_id")
            tickets.append(
                CachedTicket(
                    lease_id=uuid.UUID(str(row["lease_id"])),
                    ticket=str(row["ticket"]),
                    client_address=str(row["client_address"]),
                    assigned_gateway_id=uuid.UUID(str(row["assigned_gateway_id"])),
                    status=str(row.get("status") or "active"),
                    exp=exp,
                    device_id=uuid.UUID(str(device_raw)) if device_raw else None,
                    path_b_state=str(row.get("path_b_state") or ""),
                    catalog_id=str(row["catalog_id"]).strip() if row.get("catalog_id") else None,
                    catalog_origin=(
                        str(row["catalog_origin"]).strip()
                        if row.get("catalog_origin")
                        else None
                    ),
                    catalog_admitted=bool(row.get("catalog_admitted")),
                    activated_at=_parse_dt(row.get("activated_at")),
                    digest_meters=tuple(row.get('digest_meters') or ()),
                    delegated_key_fingerprints=tuple(row.get("delegated_key_fingerprints") or ()),
                    delegated_tenant_id=(uuid.UUID(str(row["delegated_tenant_id"]))
                                         if row.get("delegated_tenant_id") is not None else None),
                    renter_organization_id=uuid.UUID(str(row['renter_organization_id'])) if row.get('renter_organization_id') else None,
                )
            )
        revoked = [uuid.UUID(str(item)) for item in body.get("revoked_lease_ids", [])]
        fingerprints = [
            str(item).strip().lower()
            for item in body.get("key_fingerprints") or []
            if str(item).strip()
        ]
        ir_fingerprints = [
            str(item).strip().lower()
            for item in body.get("ir_key_fingerprints") or []
            if str(item).strip()
        ]
        for entry in startup_key_entries(body, tenant_id):
            target = ir_fingerprints if entry.kind == "ir" else fingerprints
            target.append(entry.fingerprint)
        revoked_keys = [
            str(item).strip().lower()
            for item in body.get("revoked_key_fingerprints") or []
            if str(item).strip()
        ]
        return TicketPull(
            tickets=tickets,
            revoked_lease_ids=revoked,
            key_fingerprints=fingerprints,
            ir_key_fingerprints=ir_fingerprints,
            revoked_key_fingerprints=revoked_keys,
            closure_snapshot=body.get("closure_snapshot"),
        )

    async def list_key_index(self) -> list[KeyIndexEntry]:
        """Fetch the index independently of the per-tenant ticket credential."""
        tokens = service_client()
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                async def send(token, request_id):
                    return await client.get(
                        f"{self._base}/api/v1/hypermesh/internal/renter-key-index",
                        headers={"Authorization": "Bearer " + token, "X-Request-ID": request_id},
                    )

                response = await tokens.request(
                    audience="plane", scopes=frozenset({"plane.gateway.index"}),
                    request_id=str(uuid.uuid4()), deadline=asyncio.get_running_loop().time() + 15,
                    send=send,
                )
        except httpx.HTTPError:
            raise HTTPException(503, INDEX_UNAVAILABLE) from None
        if response.status_code in (401, 403, 503):
            raise HTTPException(503, plane_index_error(response))
        if response.status_code >= 400:
            return []
        body = response.json()
        rows = body.get("keys") if isinstance(body, dict) else None
        if not isinstance(rows, list):
            return []
        out: list[KeyIndexEntry] = startup_key_entries(body)
        for row in rows:
            if not isinstance(row, dict):
                continue
            fingerprint = str(row.get("fingerprint") or "").strip().lower()
            tenant_raw = row.get("tenant_id")
            if not fingerprint or not tenant_raw:
                continue
            try:
                tenant_id = uuid.UUID(str(tenant_raw))
            except ValueError:
                continue
            kind = "ir" if str(row.get("kind") or "") == "ir" else "renter"
            out.append(
                KeyIndexEntry(fingerprint=fingerprint, tenant_id=tenant_id, kind=kind)
            )
        return out

    async def post_metrics(
        self,
        tenant_id: uuid.UUID,
        *,
        tunnel_id: uuid.UUID | None,
        lease_id: uuid.UUID | None,
        bytes_in: int,
        bytes_out: int,
        handshake_count: int,
        metric_id: uuid.UUID | None = None,
    ) -> None:
        body: dict[str, Any] = {
            "tunnel_id": str(tunnel_id) if tunnel_id else None,
            "lease_id": str(lease_id) if lease_id else None,
            "bytes_in": bytes_in,
            "bytes_out": bytes_out,
            "handshake_count": handshake_count,
        }
        if metric_id is not None:
            body["id"] = str(metric_id)
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.post(
                f"{self._base}/api/v1/hypermesh/gateway/metrics",
                headers=self._headers(tenant_id),
                json=body,
            )
        if response.status_code == 401:
            raise PermissionError("Gateway service credential required")
        response.raise_for_status()

    async def post_safety_flag(self, record: Any) -> None:
        """One flagged request for operator review. Idempotent on record.id."""

        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(
                f"{self._base}/api/v1/hypermesh/gateway/safety-flags",
                headers=self._headers(record.tenant_id),
                json=record.as_body(),
            )
        if response.status_code == 401:
            raise PermissionError("Gateway service credential required")
        response.raise_for_status()


class FakeControlPlane:
    def __init__(
        self,
        *,
        leases: dict[uuid.UUID, LeaseView] | None = None,
        tunnels: list[GatewayTunnel] | None = None,
        service_secret: str = "hm_gw_test",
    ) -> None:
        self.run_states: dict[tuple[uuid.UUID, uuid.UUID], str] = {}
        self.gateway_id = None
        self.leases = leases or {}
        self.tunnels = tunnels or []
        self.ticket_pull = TicketPull(tickets=[], revoked_lease_ids=[])
        self.service_secret = service_secret
        self.metrics: list[dict[str, Any]] = []
        self.require_secret = True
        self.get_lease_calls = 0
        self.list_tunnels_calls = 0
        self.list_tickets_calls = 0
        self.list_key_index_calls = 0
        self.post_metrics_calls = 0
        self.fail_metrics = False
        self.key_index: list[KeyIndexEntry] = []
        self.safety_flags: list[Any] = []
        self.fail_safety_flags = False

    async def lease_run_state(self, tenant_id, lease_id):
        return self.run_states.get((tenant_id, lease_id), "running")

    async def apply_run_action(self, tenant_id, lease_id, action):
        current = await self.lease_run_state(tenant_id, lease_id)
        if current == "cancelled" and action in {"pause", "drain"}:
            raise RunControlConflict()
        state = RUN_ACTIONS[action]
        self.run_states[(tenant_id, lease_id)] = state
        return state

    async def gateway_identity(self, tenant_id: uuid.UUID) -> uuid.UUID:
        if self.gateway_id is None:
            raise PermissionError("Gateway identity unavailable")
        return self.gateway_id


    async def get_lease(self, tenant_id: uuid.UUID, lease_id: uuid.UUID) -> LeaseView | None:
        self.get_lease_calls += 1
        return self.leases.get(lease_id)

    async def list_tunnels(self, tenant_id: uuid.UUID) -> list[GatewayTunnel]:
        self.list_tunnels_calls += 1
        if self.require_secret and not self.service_secret:
            raise PermissionError("Gateway service credential required")
        return list(self.tunnels)

    async def list_tickets(self, tenant_id: uuid.UUID) -> TicketPull:
        self.list_tickets_calls += 1
        if self.require_secret and not self.service_secret:
            raise PermissionError("Gateway service credential required")
        return TicketPull(
            tickets=list(self.ticket_pull.tickets),
            revoked_lease_ids=list(self.ticket_pull.revoked_lease_ids),
            key_fingerprints=list(self.ticket_pull.key_fingerprints),
            ir_key_fingerprints=list(self.ticket_pull.ir_key_fingerprints),
            revoked_key_fingerprints=list(self.ticket_pull.revoked_key_fingerprints),
            closure_snapshot=self.ticket_pull.closure_snapshot,
        )

    async def list_key_index(self) -> list[KeyIndexEntry]:
        self.list_key_index_calls += 1
        return list(self.key_index)

    async def post_metrics(
        self,
        tenant_id: uuid.UUID,
        *,
        tunnel_id: uuid.UUID | None,
        lease_id: uuid.UUID | None,
        bytes_in: int,
        bytes_out: int,
        handshake_count: int,
        metric_id: uuid.UUID | None = None,
    ) -> None:
        self.post_metrics_calls += 1
        if self.require_secret and not self.service_secret:
            raise PermissionError("Gateway service credential required")
        if self.fail_metrics:
            raise RuntimeError("metrics plane down")
        recorded: dict[str, Any] = {
            "tenant_id": tenant_id,
            "tunnel_id": tunnel_id,
            "lease_id": lease_id,
            "bytes_in": bytes_in,
            "bytes_out": bytes_out,
            "handshake_count": handshake_count,
        }
        if metric_id is not None:
            recorded["metric_id"] = metric_id
        self.metrics.append(recorded)

    async def post_safety_flag(self, record: Any) -> None:
        if self.fail_safety_flags:
            raise RuntimeError("safety flag plane down")
        if all(existing.id != record.id for existing in self.safety_flags):
            self.safety_flags.append(record)


def resolve_control_plane(override: ControlPlane | None = None) -> ControlPlane:
    if override is not None:
        return override
    secret = os.environ.get("HYPERMESH_GATEWAY_SERVICE_SECRET", "").strip()
    base = os.environ.get("HYPERMESH_CONTROL_PLANE_URL", "http://hypermesh-service:8000")
    if not secret:
        return FakeControlPlane(service_secret="")
    return HttpControlPlane(base, secret)


def service_client():
    return configured_client("svc-gateway", "GATEWAY_PRIVATE_KEY")
