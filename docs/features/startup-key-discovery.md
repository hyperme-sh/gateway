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
