"""Replicated account denials read from the authenticated Plane snapshot."""

from __future__ import annotations

import re
import uuid
from threading import Lock

from controlplane_identity.account_lifecycle import (
    enforcement_enabled,
    key_digest,
    subject_digest,
)

_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_KINDS = {
    "subjects": "subject",
    "keys": "key",
    "fingerprints": "fingerprint",
    "leases": "lease",
}
_MAX_SNAPSHOT = 100_000


class LedgerUnavailable(RuntimeError):
    def __init__(self):
        super().__init__("Account denial authority unavailable")


class AccountLedger:
    def __init__(self):
        self._lock = Lock()
        self._denials: dict[uuid.UUID, set[tuple[str, str]]] = {}

    @staticmethod
    def _rows(tenant: uuid.UUID, snapshot: dict):
        if not isinstance(tenant, uuid.UUID) or not isinstance(snapshot, dict):
            raise LedgerUnavailable()
        if (
            type(snapshot.get("version")) is not int
            or snapshot["version"] != 1
            or snapshot.get("complete") is not True
        ):
            raise LedgerUnavailable()
        rows = []
        for field, kind in _KINDS.items():
            values = snapshot.get(field)
            if not isinstance(values, list) or len(rows) + len(values) > _MAX_SNAPSHOT:
                raise LedgerUnavailable()
            for value in values:
                if not isinstance(value, str):
                    raise LedgerUnavailable()
                if kind == "lease":
                    try:
                        if str(uuid.UUID(value)) != value:
                            raise ValueError()
                    except ValueError:
                        raise LedgerUnavailable() from None
                elif _DIGEST.fullmatch(value) is None:
                    raise LedgerUnavailable()
                rows.append((kind, value))
        return rows

    def apply_snapshot(self, tenant: uuid.UUID, snapshot: dict):
        rows = self._rows(tenant, snapshot)
        with self._lock:
            self._denials.setdefault(tenant, set()).update(rows)

    def tenant_ready(self, tenant: uuid.UUID) -> bool:
        with self._lock:
            return tenant in self._denials

    def _blocked(self, tenant: uuid.UUID, kind: str, value: str) -> bool:
        with self._lock:
            values = self._denials.get(tenant)
            return values is None or (kind, value) in values

    def claims_blocked(self, claims: dict) -> bool:
        try:
            tenant = uuid.UUID(
                str(
                    claims.get("https://spanopticon.dev/tenant_id")
                    or claims.get("tenant_id")
                )
            )
            subject = claims.get("sub")
            if not isinstance(subject, str) or not subject or len(subject) > 512:
                return True
            if subject.startswith("apikey:"):
                return self._blocked(
                    tenant, "key", key_digest(tenant, uuid.UUID(subject[7:]))
                )
            return self._blocked(tenant, "subject", subject_digest(tenant, subject))
        except (ValueError, TypeError, AttributeError):
            return True

    def key_blocked(self, tenant: uuid.UUID, fingerprint: str) -> bool:
        return self._blocked(tenant, "fingerprint", fingerprint)

    def lease_blocked(self, tenant: uuid.UUID, lease: uuid.UUID) -> bool:
        return self._blocked(tenant, "lease", str(lease))


def resolve_ledger() -> AccountLedger | None:
    return AccountLedger() if enforcement_enabled() else None
