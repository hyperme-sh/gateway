# Gateway releases

Every main push reserves the next patch within the frozen major.minor in
`VERSION`. The package workflow builds from that revision, publishes the
immutable semver image and verifies the mirror in ACR. Both registries expose
`latest` as the TEST channel. Infra's scheduled TEST rollout resolves the
channel to a published semver tag.

Read the publication summary for the resolved manifest digest and source
revision. Production deployment requires explicit authorization for the
selected semver. Historical release records remain available in Git.

## Azure registry configuration

Set `ACR_NAME` as a GitHub Actions repository variable
before publishing. Use the registry name alone, without `.azurecr.io` or an image
path. Publication stops if the name is missing or malformed.
