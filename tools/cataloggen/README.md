# Catalog generator

Run `../regenerate-catalogs.sh --check` from this directory or
`tools/regenerate-catalogs.sh --check` from the repository root. See the
[SDK README](../../README.md#regenerating-the-catalogs) for usage.

The module graph is based on Lightning Node Connect's mobile module at
`785ec57e5d1d554cc4bf3fa5228dc61391e62edf`. The original mobile module's
sibling paths use versioned replacements here. The two generators were
imported from the Keychat repository at
`ccaa4cc085cc8b3da27587ce10655887291826b9`.

The generators and their launcher use [AGPL-3.0-only](LICENSE). The
module manifest preserves the pinned upstream module graph from
[Lightning Node Connect](../../licenses/Lightning-Node-Connect-MIT.txt).
The [SDK notices](../../LICENSES.md) cover the generated artifacts.
