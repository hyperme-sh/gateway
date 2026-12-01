"""Failed meter hops must not drop usage. The door rate-limits the lease."""

from __future__ import annotations

import uuid

import pytest

from hypermesh_gateway_service.metrics import (
    MeterQueue,
    flush_meter_queue,
    sanitize_queue_payload,
)
from hypermesh_gateway_service.quota import ChatQuota, QuotaExceeded
from test_hypermesh_gateway import (
    TEST_RENTER_FINGERPRINTS,
    _mock_runtime,
    _renter,
    _signed_ticket,
)


@pytest.mark.asyncio
async def test_failed_metrics_post_is_queued_and_chat_still_succeeds(
    http_client, tenant_headers, control_plane, app, tenant_id
):
    lease_id = uuid.uuid4()
    app.state.ticket_cache.put(tenant_id, _signed_ticket(lease_id))
    _mock_runtime(app)
    control_plane.fail_metrics = True
    prompt = "secret prompt must never sit on the meter queue"
    chat = await http_client.post(
        "/v1/chat/completions",
        headers=_renter(tenant_headers),
        json={"lease_id": str(lease_id), "messages": [{"role": "user", "content": prompt}]},
    )
    assert chat.status_code == 200
    assert control_plane.post_metrics_calls == 1
    assert control_plane.metrics == []
    assert app.state.meter_queue.pending_count() == 1
    pending = app.state.meter_queue.pending()[0]
    assert pending.lease_id == lease_id
    dumped = str(pending.as_export())
    assert prompt not in dumped
    assert "messages" not in dumped


@pytest.mark.asyncio
async def test_flush_delivers_queued_metrics_once(
    http_client, tenant_headers, control_plane, app, tenant_id
):
    lease_id = uuid.uuid4()
    app.state.ticket_cache.put(tenant_id, _signed_ticket(lease_id))
    _mock_runtime(app)
    control_plane.fail_metrics = True
    chat = await http_client.post(
        "/v1/chat/completions",
        headers=_renter(tenant_headers),
        json={"lease_id": str(lease_id), "messages": [{"role": "user", "content": "hi"}]},
    )
    assert chat.status_code == 200
    queued_id = app.state.meter_queue.pending()[0].metric_id
    control_plane.fail_metrics = False
    sent = await flush_meter_queue(control_plane, app.state.meter_queue)
    assert sent == 1
    assert app.state.meter_queue.pending_count() == 0
    assert control_plane.post_metrics_calls == 2
    assert control_plane.metrics[-1]["metric_id"] == queued_id
    again = await flush_meter_queue(control_plane, app.state.meter_queue)
    assert again == 0
    assert control_plane.post_metrics_calls == 2


@pytest.mark.asyncio
async def test_refresh_flushes_queued_metrics(tenant_id, control_plane):
    from hypermesh_gateway_service.routes import refresh_known_tenants
    from hypermesh_gateway_service.tickets import TicketCache

    queue = MeterQueue()
    item = queue.enqueue(
        tenant_id=tenant_id,
        tunnel_id=None,
        lease_id=uuid.uuid4(),
        bytes_in=8,
        bytes_out=2,
        handshake_count=1,
    )
    cache = TicketCache()
    cache.watch(tenant_id)
    await refresh_known_tenants(control_plane, cache, queue)
    assert queue.pending_count() == 0
    assert control_plane.metrics[-1]["metric_id"] == item.metric_id




@pytest.mark.asyncio
async def test_full_queue_refuses_chat_without_dropping_pending(
    http_client, tenant_headers, control_plane, app, tenant_id
):
    held = uuid.uuid4()
    app.state.meter_queue = MeterQueue(max_pending=1)
    app.state.meter_queue.enqueue(
        tenant_id=tenant_id,
        tunnel_id=None,
        lease_id=held,
        bytes_in=3,
        bytes_out=1,
        handshake_count=0,
    )
    lease_id = uuid.uuid4()
    app.state.ticket_cache.put(tenant_id, _signed_ticket(lease_id))
    _mock_runtime(app)
    refused = await http_client.post(
        "/v1/chat/completions",
        headers=_renter(tenant_headers),
        json={"lease_id": str(lease_id), "messages": [{"role": "user", "content": "hi"}]},
    )
    assert refused.status_code == 429
    assert refused.json()["detail"] == "usage queue is full"
    assert app.state.meter_queue.pending_count() == 1
    assert app.state.meter_queue.pending()[0].lease_id == held
    assert control_plane.post_metrics_calls == 0


@pytest.mark.asyncio
async def test_lease_rate_limit_returns_429(
    http_client, tenant_headers, control_plane, app, tenant_id
):
    lease_id = uuid.uuid4()
    app.state.ticket_cache.put(tenant_id, _signed_ticket(lease_id))
    app.state.chat_quota = ChatQuota(rate_limit=1, window_s=60)
    _mock_runtime(app)
    first = await http_client.post(
        "/v1/chat/completions",
        headers=_renter(tenant_headers),
        json={"lease_id": str(lease_id), "messages": [{"role": "user", "content": "one"}]},
    )
    second = await http_client.post(
        "/v1/chat/completions",
        headers=_renter(tenant_headers),
        json={"lease_id": str(lease_id), "messages": [{"role": "user", "content": "two"}]},
    )
    assert first.status_code == 200
    assert second.status_code == 429
    assert second.json()["detail"] == "rate limited"
    assert control_plane.post_metrics_calls == 1


def test_byte_quota_refuses_before_host_hop(tenant_id):
    quota = ChatQuota(rate_limit=10, window_s=60, bytes_quota=10)
    lease_id = uuid.uuid4()
    quota.allow(lease_id, incoming_bytes=4)
    quota.add_bytes(lease_id, 8)
    with pytest.raises(QuotaExceeded, match="quota exceeded"):
        quota.allow(lease_id, incoming_bytes=4)
    other = uuid.uuid4()
    quota.allow(other, incoming_bytes=4)
