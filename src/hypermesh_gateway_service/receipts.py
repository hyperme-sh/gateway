"""IR door receipts. Customer artifact. Not a Fyber product event.

Held on this door. Human-exportable into a ticket or SIEM.
Fields: who, why, what left, class, allow/hold/deny, time.
No prompt body. No completion body. Never publish on Azure Monitor,
Service Bus, or hypermesh.* events.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

Decision = Literal["allow", "hold", "deny"]

RECEIPT_KEYS = frozenset(
    {
        "receipt_id",
        "who",
        "why",
        "what_left",
        "class",
        "decision",
        "time",
        "lease_id",
        "tenant_id",
    }
)
_MAX_RECEIPTS = 10_000


@dataclass(frozen=True)
class Receipt:
    receipt_id: uuid.UUID
    who: str
    why: str
    what_left: str
    prompt_class: str
    decision: Decision
    time: datetime
    lease_id: uuid.UUID
    tenant_id: uuid.UUID
    organization_id: uuid.UUID | None = None

    def as_export(self) -> dict[str, str]:
        """Customer export row. No prompt or completion body."""

        return sanitize_receipt_payload(
            {
                "receipt_id": str(self.receipt_id),
                "who": self.who,
                "why": self.why,
                "what_left": self.what_left,
                "class": self.prompt_class,
                "decision": self.decision,
                "time": self.time.astimezone(UTC).isoformat().replace("+00:00", "Z"),
                "lease_id": str(self.lease_id),
                "tenant_id": str(self.tenant_id),
                **({'organization_id':str(self.organization_id)} if self.organization_id else {}),
            }
        )


def sanitize_receipt_payload(payload: dict[str, Any]) -> dict[str, str]:
    """Keep the lock fields only. Never copy prompt or completion bodies."""

    cleaned: dict[str, str] = {}
    for key in (
        "receipt_id",
        "who",
        "why",
        "what_left",
        "class",
        "decision",
        "time",
        "lease_id",
        "tenant_id",
    ):
        if key not in payload:
            continue
        cleaned[key] = str(payload[key])
    if payload.get('organization_id'):
        try:cleaned['organization_id']=str(uuid.UUID(str(payload['organization_id'])))
        except (ValueError,TypeError,AttributeError):pass
    return cleaned


class ReceiptStore:
    """Bounded in-memory IR audit rows scoped to the tenant."""

    def __init__(self) -> None:
        self._rows: dict[uuid.UUID, list[Receipt]] = {}

    def record(
        self,
        *,
        tenant_id: uuid.UUID,
        lease_id: uuid.UUID,
        who: str,
        why: str,
        what_left: str,
        prompt_class: str,
        decision: Decision,
        now: datetime | None = None,
        organization_id: uuid.UUID | None = None,
    ) -> Receipt:
        receipt = Receipt(
            receipt_id=uuid.uuid4(),
            who=who,
            why=why,
            what_left=what_left,
            prompt_class=prompt_class,
            decision=decision,
            time=now if now is not None else datetime.now(UTC),
            lease_id=lease_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
        )
        bucket = self._rows.setdefault(tenant_id, [])
        bucket.append(receipt)
        overflow = len(bucket) - _MAX_RECEIPTS
        if overflow > 0:
            del bucket[:overflow]
        return receipt

    def export_for(self, tenant_id: uuid.UUID, *, organization_id: uuid.UUID | None = None) -> list[dict[str, str]]:
        rows = [row for row in self._rows.get(tenant_id, ())
                if organization_id is None or row.organization_id==organization_id]
        return [row.as_export() for row in rows]

    def count_for(self, tenant_id: uuid.UUID) -> int:
        return len(self._rows.get(tenant_id, ()))
