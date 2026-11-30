"""Gateway startup and Ed25519-only lease ticket admission."""
import base64
import json
import os

from hypermesh_ticket import TicketNotReady, honor_ticket as honor_signed_ticket


def validate_verifier():
    if any(os.environ.get(name) for name in (
        "HYPERMESH_TICKET_ED25519_PRIVATE_KEY",
        "HYPERMESH_TICKET_ED25519_PRIVATE_KEY_FILE",
        "HYPERMESH_DEV",
    )):
        raise ValueError("Gateway must not hold a ticket signing key or development fallback")
    if any(name in os.environ for name in (
        "HYPERMESH_TICKET_HMAC_KEY",
        "HYPERMESH_TICKET_HMAC_ACCEPT_UNTIL",
    )):
        raise ValueError("Remove legacy ticket verification settings")
    public = os.environ.get("HYPERMESH_TICKET_ED25519_PUBLIC_KEY")
    if not public:
        raise ValueError("Ticket verification public key is required")
    try:
        if len(base64.b64decode(public, validate=True)) != 32:
            raise ValueError()
    except ValueError:
        raise ValueError("Invalid ticket verification public key") from None


def honor_ticket(token, *, gateway_id, revoked_lease_ids=(), now=None):
    # The installed ticket package still exposes overlap verification. Only
    # forward the Ed25519 wire form to it. The library verifies the signed body.
    parts = token.split(".")
    if len(parts) != 3:
        raise TicketNotReady()
    encoded = parts[1]
    try:
        body = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        payload = json.loads(body.decode("utf-8"))
    except (ValueError, RecursionError):
        raise TicketNotReady() from None
    if not isinstance(payload, dict) or payload.get("alg") != "Ed25519":
        raise TicketNotReady()
    return honor_signed_ticket(
        token, gateway_id=gateway_id, revoked_lease_ids=revoked_lease_ids, now=now,
    )
