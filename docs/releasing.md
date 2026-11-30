# Releasing hypermesh-gateway

Releases for this service are container images, tagged with channel or version tags only. There is no Python package, wheel, or prepared-snapshot distribution.

- TEST uses the `:test` channel tag.
- Production uses a version tag, and the `:prod` channel tag as the moving alias. Production release tags in Azure Container Registry stay write-protected, as described in [FyberLabs/infra#959](https://github.com/FyberLabs/infra/issues/959).

Public container publication and the remaining Apache repositories are tracked in [FyberLabs/infra#993](https://github.com/FyberLabs/infra/issues/993).

Pull-request and `main` checks still build and test the source, including any clean-source or secret scan already in those jobs, and then discard temporary distribution files. They do not retain or publish package artifacts.

Dispatch `release-publish.yml` from main with the existing authorized stable
Git tag and its successful main package-run ID. The workflow verifies that the
tag matches the Gateway source version and that the package run qualified the
image from the tagged source. An earlier build is eligible when the tag changed
only release metadata.

The publisher fetches that build's image by its source tag, verifies the
manifest and source revision, and copies the verified bytes to the GHCR version
tag. An optional `expected_digest` must match the qualified manifest. An
existing matching tag can be verified again. Spanopticon pulls and admits the
published version through its own pipeline. Production ACR publication follows
the existing Infra ownership and version-specific authorization.

After the owner authorizes the specific production version and digest, the
protected `publish-azure-runtime.yml` workflow on main uses the dedicated
Gateway publisher to mirror the immutable release to the existing ACR
repository. It verifies the stable source and image, then locks the ACR version
against writes and deletion. The deployment owner verifies the recorded digest
when preparing the VM rollout. TEST follows its moving channel.
