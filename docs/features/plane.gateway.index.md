The caller requests only plane.gateway.index for this route. Supply GATEWAY_PRIVATE_KEY or GATEWAY_PRIVATE_KEY_FILE with KEYCLOAK_CLIENT_KEY_ID, KEYCLOAK_ISSUER and KEYCLOAK_JWKS_URL. The shared client retries one 401 within the original deadline and keeps the request ID. No static token fallback. Requires [Identity #81](https://github.com/hyperme-sh/controlplane-identity/pull/81). See [HM-044](https://github.com/hyperme-sh/docs/blob/main/planning/roadmap.md).

The package and its transitive dependencies resolve the same [Identity source](https://github.com/hyperme-sh/controlplane-identity/pull/81) through the root uv override. The lock records the exact revision for development builds.

The service and its transitive dependencies use the [Identity v0.16.2 Git tag](https://github.com/hyperme-sh/controlplane-identity/tree/v0.16.2). The Python distribution at that tag reports 0.16.1.
A final 401 or 403 from Plane reports index unavailability (503) to the caller.
An unavailable index leaves background peer readiness intact when assignment pulls and WireGuard synchronization succeed.
