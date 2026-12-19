## Standing rules and design docs

Hypermesh standing operating rules are maintained once in [FyberLabs/infra `AGENTS.md`](https://github.com/FyberLabs/infra/blob/main/AGENTS.md) (R1–R56, including work-item claims, CI boundaries, releases, and Terraform). Public design, architecture, the roadmap, and the feature-doc workflow in R56 live in [hyperme-sh/docs](https://github.com/hyperme-sh/docs). This file keeps gateway-only agent instructions; do not restate infra rules here.

# Hypermesh gateway development

Read README.md. Preserve ticket authorization, tenant boundaries, key revocation,
request limits and safety screening. Run bash scripts/check-package.sh.
Use fake control planes and mock hosts; do not apply WireGuard configuration or
contact live hosts/providers during package validation.

## Package publication permission boundary

Source/package validation keeps its existing runner policy and read-only contents.
The separate `.github/workflows/release.yml` publication job is the narrow exception:
it may use `contents: write` and `actions: read` on disposable `ubuntu-24.04` workers
solely through the exact-pinned shared package publisher. It must not check out or
execute this repository's code, install its packages, or receive private dependency
or deployment credentials. This hosted publication exception does not authorize
moving secret-bearing validation to another runner group. Stable runtime publication verifies the owner qualification run for the exact
version tag and source before publishing.

Main merges publish `vX.Y.Z` and `latest` per infra R10–R12; keep those workflows unchanged.

## Preparation PR lane

The preparation-only PR lane may run existing package consumers on disposable
hosted Ubuntu using exact dependency-wheel fixtures and no private credentials.
Keep its permissions read-only. Qualify in the job and do not upload package
or runtime-image Actions artifacts from pull requests. Do not tag,
publish releases or merge preparation PRs as part of qualification.

## Component dependencies

Components never call, pin or import workflows or code from their
parent/consumer repo. The parent pulls the component's version-tagged artifact.

## Payments: Connect only

Hosted Hypermesh payments follow [payments design in hyperme-sh/docs](https://github.com/hyperme-sh/docs/blob/main/design/payments-connect-fiat.md): Stripe Connect only, with no Stripe Checkout anywhere in Hypermesh's payment flow.

## Azure runtime publication

Publish the approved runtime version tag with the repository-scoped Writer.
Verify the digest that the version tag resolves to after publication.