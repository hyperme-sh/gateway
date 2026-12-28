# TEST organization key discovery

[Startup consumers](https://github.com/hyperme-sh/docs/blob/main/architecture/startup-consumers.md)
use [Plane organization keys](https://github.com/hyperme-sh/plane/pull/86).
Set HYPERMESH_STARTUP_SCOPED_KEYS, HYPERMESH_REQUIRE_KEY_VALIDATE and
HYPERMESH_REQUIRE_KEY_SCOPE to 1 on TEST Gateway. The default configuration
ignores organization_keys on ticket pulls and the renter key index.

The index resolves the tenant. Ticket pulls admit valid rows for that tenant
to the appropriate renter or IR lookup. Discovery never caches key validity or
grants an organization. Remote validation must supply current organization
authority for the presented key and ticket resolution compares that authority
with the ticket renter organization. Revoked fingerprints remain blocked.

## Marketplace delegation in TEST

With HYPERMESH_TEST_GATEWAY_DELEGATION and all three startup key settings
enabled, the marketplace ticket pull can carry a delegated_tenant_id from
[Plane](https://github.com/hyperme-sh/plane/pull/150). Each of the two fixed
recipients can see only its assigned model under a validated renter key for
its organization. Gateway verifies the signed tenant, lease, device, contract,
address and purpose when honoring a ticket. A replacement marketplace snapshot
removes absent and revoked grants. Recipient key refreshes cannot issue grants.

The validated renter fingerprint must also occur in the delegated ticket
row for that organization. It grants no access to marketplace tickets.
