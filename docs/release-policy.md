# Release compatibility

Gateway's release version comes from `pyproject.toml`. Patch releases keep the
accepted API contract. Gateway CI verifies the qualified build and publishes its
runtime under the authorized version tag. Spanopticon compares the published
runtime API against its own release inventory.

See [Releasing](releasing.md) for Gateway's publication inputs and
[Spanopticon's release policy](https://github.com/hyperme-sh/spanopticon/blob/main/docs/releases.md)
for consumer admission.
