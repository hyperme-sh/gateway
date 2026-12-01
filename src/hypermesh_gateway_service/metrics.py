"""Tunnel/session metrics to spanopticon. No prompt body. Ever.

Completions stay on this gateway. Control plane gets ids and counters only.
A failed hop queues the counters on this door and retries. Chat still
returns; usage does not vanish.
"""

from __future__ import annotations

import asyncio
import logging
import os
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from hypermesh_gateway_service.control_plane import ControlPlane
from hypermesh_gateway_service.quota import ChatQuota

logger = logging.getLogger(__name__)

METRIC_KEYS = frozenset({"tunnel_id", "lease_id", "bytes_in", "bytes_out", "handshake_count"})
QUEUE_KEYS = frozenset(
    {
        "metric_id",
        "tenant_id",
        "tunnel_id",
        "lease_id",
        "bytes_in",
        "bytes_out",
        "handshake_count",
        "recorded_at",
    }
)
_FORBIDDEN = ("prompt", "message", "messages", "completion", "content", "weight")
_MAX_PENDING = 10_000


class MeterQueueFull(Exception):
    """Door cannot accept more unbilled usage. Routes map this to HTTP 429."""


@dataclass(frozen=True)
class PendingMetric:
    metric_id: uuid.UUID
    tenant_id: uuid.UUID
    tunnel_id: uuid.UUID | None
    lease_id: uuid.UUID | None
    bytes_in: int
    bytes_out: int
    handshake_count: int
    recorded_at: datetime

    def as_export(self) -> dict[str, Any]:
        return sanitize_queue_payload(
            {
                "metric_id": str(self.metric_id),
                "tenant_id": str(self.tenant_id),
                "tunnel_id": str(self.tunnel_id) if self.tunnel_id else None,
                "lease_id": str(self.lease_id) if self.lease_id else None,
                "bytes_in": self.bytes_in,
                "bytes_out": self.bytes_out,
                "handshake_count": self.handshake_count,
                "recorded_at": self.recorded_at.astimezone(UTC).isoformat().replace("+00:00", "Z"),
            }
        )


def sanitize_metric_payload(
    *,
    tunnel_id: uuid.UUID | None,
    lease_id: uuid.UUID | None,
    bytes_in: int,
    bytes_out: int,
    handshake_count: int,
) -> dict[str, Any]:
    """Session/tunnel counters only. Drop anything that looks like a prompt."""

    payload: dict[str, Any] = {
        "tunnel_id": tunnel_id,
        "lease_id": lease_id,
        "bytes_in": max(0, int(bytes_in)),
        "bytes_out": max(0, int(bytes_out)),
        "handshake_count": max(0, int(handshake_count)),
    }
    extra = set(payload) - METRIC_KEYS
    for key in extra:
        payload.pop(key, None)
    blob = str(payload).lower()
    if any(token in blob for token in _FORBIDDEN):
        logger.info("metrics dropped (payload not session-only)")
        return {
            "tunnel_id": tunnel_id,
            "lease_id": lease_id,
            "bytes_in": 0,
            "bytes_out": 0,
            "handshake_count": 0,
        }
    return payload


def sanitize_queue_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Lock fields only. Never copy prompt or completion bodies onto disk."""

    cleaned: dict[str, Any] = {}
    for key in (
        "metric_id",
        "tenant_id",
        "tunnel_id",
        "lease_id",
        "bytes_in",
        "bytes_out",
        "handshake_count",
        "recorded_at",
    ):
        if key not in payload:
            continue
        value = payload[key]
        if key in {"bytes_in", "bytes_out", "handshake_count"}:
            cleaned[key] = max(0, int(value))
        elif key in {"tunnel_id", "lease_id"} and value in (None, ""):
            cleaned[key] = None
        else:
            cleaned[key] = str(value)
    blob = str(cleaned).lower()
    if any(token in blob for token in _FORBIDDEN):
        return {}
    return cleaned


class MeterQueue:
    """Pending usage on this door. Pending counters are buffered in memory."""

    def __init__(
        self,
        *,
        max_pending: int = _MAX_PENDING,
    ) -> None:
        if max_pending < 1:
            raise ValueError("max_pending must be at least 1")
        self._max = max_pending
        self._rows: dict[uuid.UUID, PendingMetric] = {}
        self._reservations: set[uuid.UUID] = set()

    def is_full(self) -> bool:
        return len(self._rows) + len(self._reservations) >= self._max

    def reserve(self) -> uuid.UUID:
        if self.is_full():
            raise MeterQueueFull("usage queue is full")
        token = uuid.uuid4()
        self._reservations.add(token)
        return token

    def release(self, token: uuid.UUID) -> None:
        self._reservations.discard(token)

    def pending_count(self) -> int:
        return len(self._rows)

    def pending(self) -> list[PendingMetric]:
        return list(self._rows.values())

    def enqueue(
        self,
        *,
        tenant_id: uuid.UUID,
        tunnel_id: uuid.UUID | None,
        lease_id: uuid.UUID | None,
        bytes_in: int,
        bytes_out: int,
        handshake_count: int,
        metric_id: uuid.UUID | None = None,
        now: datetime | None = None,
        reservation: uuid.UUID | None = None,
    ) -> PendingMetric:
        if reservation is not None:
            if reservation not in self._reservations:
                raise ValueError("invalid usage reservation")
        elif self.is_full():
            raise MeterQueueFull("usage queue is full")
        item = PendingMetric(
            metric_id=metric_id or uuid.uuid4(),
            tenant_id=tenant_id,
            tunnel_id=tunnel_id,
            lease_id=lease_id,
            bytes_in=max(0, int(bytes_in)),
            bytes_out=max(0, int(bytes_out)),
            handshake_count=max(0, int(handshake_count)),
            recorded_at=now if now is not None else datetime.now(UTC),
        )
        if reservation is not None:
            self.release(reservation)
        self._rows[item.metric_id] = item
        return item

    def ack(self, metric_id: uuid.UUID) -> None:
        if metric_id in self._rows:
            del self._rows[metric_id]

def resolve_meter_queue() -> MeterQueue:
    raw_max = os.environ.get("HYPERMESH_METER_QUEUE_MAX", "").strip()
    max_pending = int(raw_max) if raw_max else _MAX_PENDING
    return MeterQueue(max_pending=max_pending)


async def flush_meter_queue(
    plane: ControlPlane, queue: MeterQueue, *, batch_size: int = 32, budget_s: float = 1.0
) -> int:
    """Deliver oldest pending first. Stop on the first hop failure."""

    sent = 0
    deadline = asyncio.get_running_loop().time() + budget_s
    for item in queue.pending()[:batch_size]:
        if asyncio.get_running_loop().time() >= deadline:
            break
        try:
            async with asyncio.timeout_at(deadline):
                await plane.post_metrics(
                    item.tenant_id,
                    tunnel_id=item.tunnel_id,
                    lease_id=item.lease_id,
                    bytes_in=item.bytes_in,
                    bytes_out=item.bytes_out,
                    handshake_count=item.handshake_count,
                    metric_id=item.metric_id,
                )
        except Exception:
            logger.info("metrics flush deferred")
            break
        queue.ack(item.metric_id)
        sent += 1
    return sent


async def report_session_metrics(
    plane: ControlPlane,
    tenant_id: uuid.UUID,
    queue: MeterQueue,
    *,
    tunnel_id: uuid.UUID | None,
    lease_id: uuid.UUID | None,
    bytes_in: int,
    bytes_out: int,
    handshake_count: int = 0,
    quota: ChatQuota | None = None,
    reservation: uuid.UUID | None = None,
) -> None:
    """Queue first, then POST. Chat callers ignore hop failures."""

    payload = sanitize_metric_payload(
        tunnel_id=tunnel_id,
        lease_id=lease_id,
        bytes_in=bytes_in,
        bytes_out=bytes_out,
        handshake_count=handshake_count,
    )
    item = queue.enqueue(tenant_id=tenant_id, reservation=reservation, **payload)
    if quota is not None and lease_id is not None:
        quota.add_bytes(lease_id, item.bytes_in + item.bytes_out)
    try:
        await plane.post_metrics(
            tenant_id,
            metric_id=item.metric_id,
            **payload,
        )
    except Exception:
        logger.info("metrics post queued")
        return
    queue.ack(item.metric_id)
    await flush_meter_queue(plane, queue)
