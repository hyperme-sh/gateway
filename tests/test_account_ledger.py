"""Plane denial snapshot authorization under replica restart and refresh."""

import uuid

import pytest

from controlplane_identity.account_lifecycle import subject_digest
from hypermesh_gateway_service.account_ledger import AccountLedger, LedgerUnavailable


def test_new_replica_requires_a_complete_owner_snapshot():
    tenant, other, lease = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    ledger = AccountLedger()
    claim = {"tenant_id": str(tenant), "sub": "fixture-account"}
    assert ledger.claims_blocked(claim)
    for invalid in (None, {"version": 1, "complete": False}):
        with pytest.raises(LedgerUnavailable):
            ledger.apply_snapshot(tenant, invalid)
        assert not ledger.tenant_ready(tenant)

    snapshot = {"version": 1, "complete": True, "subjects": [], "keys": [],
                "fingerprints": [], "leases": []}
    ledger.apply_snapshot(tenant, snapshot)
    assert not ledger.claims_blocked(claim)
    assert ledger.lease_blocked(other, lease)
    ledger.apply_snapshot(tenant, snapshot | {
        "subjects": [subject_digest(tenant, claim["sub"])], "leases": [str(lease)],
    })
    assert ledger.claims_blocked(claim)
    assert ledger.lease_blocked(tenant, lease)
    ledger.apply_snapshot(tenant, snapshot)
    assert ledger.lease_blocked(tenant, lease)
    assert AccountLedger().claims_blocked(claim)
