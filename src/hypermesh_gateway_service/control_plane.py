"""HTTPS hop to spanopticon with hm_gw_. Pull tickets/tunnels, post metrics.

Chat uses the cached signed ticket and standing WireGuard peer. It reads the
current lease run control from Plane before forwarding new work.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

import httpx

from hypermesh_gateway_service.digest_meters import selected as selected_digest_meters
from hypermesh_gateway_service.tickets import CachedTicket, TicketPull


@dataclass(frozen=True)
class KeyIndexEntry:
    fingerprint: str
    tenant_id: uuid.UUID
    kind: str = "renter"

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

    async def admit_batch(self, tenant_id, lease_id, batch_id, meters, *, gateway_id): ...

    async def post_reading(self, tenant_id, lease_id, payload): ...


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


    async def admit_batch(self, tenant_id, lease_id, batch_id, meters, *, gateway_id):
        payload={'batch_id':batch_id,'meters':list(meters)}
        async with httpx.AsyncClient(timeout=10,trust_env=False,follow_redirects=False) as client:
            response=await client.post(f'{self._base}/api/v1/hypermesh/leases/{lease_id}/meter-admissions',
                                      headers=self._headers(tenant_id),json=payload)
        if response.status_code!=200:raise RuntimeError('Count batch admission refused')
        body=response.json()
        if (not isinstance(body,dict) or body.get('tenant_id')!=str(tenant_id)
                or body.get('lease_id')!=str(lease_id) or body.get('batch_id')!=batch_id
                or body.get('gateway_id')!=str(gateway_id)
                or body.get('meters')!=sorted(meters)):
            raise RuntimeError('Count batch admission scope mismatch')

    async def trusted_meter(self, tenant_id, lease_id, operation, payload):
        from hypermesh_gateway_service.trusted_meter.authority import PATHS
        from hypermesh_gateway_service.trusted_meter.transport import decode
        from urllib.parse import urlsplit
        if urlsplit(self._base).scheme != 'https':
            raise ValueError('Trusted owner requires HTTPS')
        tenant_id, lease_id = uuid.UUID(str(tenant_id)), uuid.UUID(str(lease_id))
        async with httpx.AsyncClient(timeout=15, trust_env=False, follow_redirects=False) as client:
            async with client.stream('POST', f'{self._base}/api/v1/hypermesh/leases/{lease_id}/trusted-meter/{PATHS[operation]}',
                                     headers=self._headers(tenant_id), json=payload) as response:
                if response.status_code != 200:
                    raise RuntimeError('Trusted owner refused operation')
                raw = bytearray()
                async for chunk in response.aiter_bytes():
                    raw.extend(chunk)
                    if len(raw) > 4 * 1024 * 1024:
                        raise ValueError('Owner reply exceeds limit')
        return decode(raw)

    async def post_reading(self, tenant_id, lease_id, payload):
        async with httpx.AsyncClient(timeout=10, trust_env=False, follow_redirects=False) as client:
            response = await client.post(
                f"{self._base}/api/v1/hypermesh/leases/{lease_id}/usage",
                headers=self._headers(tenant_id), json=payload)
        if response.status_code != 200:
            raise RuntimeError('Named reading refused')
        result = response.json()
        if not isinstance(result, dict) or result.get('id') != str(lease_id) or result.get('tenant_id') != str(tenant_id):
            raise RuntimeError('Named reading acknowledgement mismatch')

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
                    digest_meters=selected_digest_meters(row.get('digest_meters', [])),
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
        """Cross-tenant fingerprint index. Empty when the internal token is unset."""

        from controlplane_api.config import settings

        token = (settings.hypermesh_internal_token or "").strip()
        if not token:
            return []
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                response = await client.get(
                    f"{self._base}/api/v1/hypermesh/internal/renter-key-index",
                    headers={"X-Internal-Token": token},
                )
        except httpx.HTTPError:
            return []
        if response.status_code >= 400:
            return []
        body = response.json()
        rows = body.get("keys") if isinstance(body, dict) else None
        if not isinstance(rows, list):
            return []
        out: list[KeyIndexEntry] = []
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


    async def admit_batch(self, tenant_id, lease_id, batch_id, meters, *, gateway_id):
        return None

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
