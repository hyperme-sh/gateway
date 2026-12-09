# Releasing hypermesh-gateway

Releases for this service are container images, tagged with channel or version tags only. There is no Python package, wheel, or prepared-snapshot distribution.

- TEST uses the `:test` channel tag.
- Production uses a version tag, and the `:prod` channel tag as the moving alias. The publisher verifies the version tag against the qualified digest.

Public container publication and the remaining Apache repositories are tracked in [FyberLabs/infra#993](https://github.com/FyberLabs/infra/issues/993).

Pull-request and `main` checks still build and test the source, including any clean-source or secret scan already in those jobs, and then discard temporary distribution files. They do not retain or publish package artifacts.

Dispatch `release-publish.yml` from main with the existing authorized stable
Git tag. The workflow checks the immutable release attachment, looks up the
source revision embedded in its image and verifies the original successful
main package run for that source and manifest. An earlier build is eligible
when the tag changed only release metadata.

The publisher fetches the qualified source image, verifies the manifest and
source revision, and copies those bytes to the GHCR version tag. An existing
matching tag can be verified again. Spanopticon pulls and admits the published
version through its own pipeline.

After the owner authorizes the specific production version, dispatch
`dispatch-azure-runtime.yml` on main with that version. Identity verification
is the default mode. In publication mode, the dedicated Gateway publisher
checks the GHCR version against the immutable release attachment, mirrors its
bytes to the existing ACR repository and verifies the ACR version and manifest.
TEST follows its moving channel.
