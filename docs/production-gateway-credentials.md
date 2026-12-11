# Production Gateway credentials

Gateway owns its Plane service identity and a project-owned renter used by deployment CI. Their issuers have different authority.

| Credential | Issuer | Infra destination |
| --- | --- | --- |
| Gateway service credential | Plane, for a named Gateway in its registered tenant | Private production overlay setting `gateway_production_service_secret`, runtime vault secret `gateway-prod-service-secret`, and the Infra GitHub production environment secret `HYPERMESH_GATEWAY_SERVICE_SECRET` |
| Synthetic renter API key | API Keys, for the authorized project renter in its selected tenant | Direct custody in the existing `kv-fyber-cg47` secret `gateway-prod-synthetic-renter-key` and the Infra GitHub production environment secret `GATEWAY_SYNTHETIC_API_KEY` |

## Plane service identity

The Plane issuer calls `POST /api/v1/hypermesh/internal/gateways` with its existing internal authorization, the registered Gateway tenant in `X-Tenant-ID`, the deployment's registered Gateway name and the Gateway role. The response supplies the Gateway ID and a one-time `service_secret` with the `hm_gw_` prefix. Verify the tenant-bound identity using `GET /api/v1/hypermesh/gateway/identity` with that bearer credential before binding it to the production Gateway.

A call for an existing name and tenant preserves the Gateway ID and WireGuard identity but replaces its credential immediately. A routine credential sync reads the retained credential. Intentional rotation must capture the newly issued value into Infra's private production setting and update the runtime and GitHub destinations before verifying Gateway access using the new value. Plane's issuer authorization remains with Plane.

## Synthetic renter

The normal API Keys issuer takes an authorized User tenant session on `POST /api/v1/api-keys` with renter purpose and empty scopes. It returns the full `api_key` once, the key ID and its owning tenant ID. API Keys stores a verifier. The deployment registrar must use its granted production identity and take the tenant UUID from the issued key. The production scope catalog alone does not establish ownership of a key.

Store the issued key directly in the named vault secret with registration metadata `key-id`, `tenant`, `purpose=renter` and `state=active`. The API Keys value has a 16-character hexadecimal prefix, a dot, and the secret. The private CI validation route requires the same registered ID and tenant and checks renter purpose and empty scopes before the owning tenant is recorded in `config/deployments/gateway-production.json` under `api_keys_synthetic_tenant_id`.

For renter rotation, establish a replacement for the same project owner, confirm its ID and tenant through the private issuer, publish the named vault and GitHub destinations, and verify the normal Gateway synthetic uses the replacement. Revoke the exact retired key through API Keys. Re-running publication for an existing registration reuses its active key. Neither credential belongs in logs, shell arguments, PR comments or build artifacts.

The private validation workflow and scoped publication command are in [Infra's credential publication change](https://github.com/FyberLabs/infra/pull/4854). That change covers verification and publication of already-issued credentials. Production registrar authority and its initial registration are tracked in [Gateway #144](https://github.com/hyperme-sh/gateway/issues/144).
