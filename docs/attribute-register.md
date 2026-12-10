# Attribute Register and Lifecycle Rules

The platform's declarative policy files (`examples/config/policy.patreon.yaml` and `examples/config/policy.arkavo.yaml`) serve as the golden-source **Attribute Practice Statement** and controlled vocabulary for the OpenTDF platform PDP, Entity Resolution Service, and downstream Arkavo clients.

## What the register records

Each policy file declares structured register metadata alongside the policy objects the PDP evaluates:

- `lifecycle_policy`: the vocabulary governance rule for sealed data.
- `namespaces[]`: `authority`, `description`, and `status` (`active` | `inert` | `deprecated`).
- `attributes[]`: `description`, `status`, `dynamic`, `value_pattern` (RE2 regex validated at load time), `canonical_form`, `grantor` (single authoritative ERS source, or `none`), `actions`, `freshness` (`route`, `source`, `refresh`, `expiry`, `revocation_delay`), `values[]` (with per-value `status` and `description`), and `notes`.
- `policy_markers[]`: bound policy-level JSON members carried beside `uuid` and `body` outside `body.dataAttributes` (such as `arkavo:components`, `arkavo:fpsProfile`, and legacy `arkavo:classification`).

All register metadata fields are optional for minimal test fixtures in `filestore.NewStore`, while `policy register validate --strict` and the repository test suite enforce full register completeness on the committed platform policy files.

## Lifecycle rule for sealed TDF data

Attribute names and policy markers sit inside the cryptographically bound TDF policy and cannot be rewritten after sealing:

1. **Change by addition.** Never rename or delete a namespace, attribute definition, listed value, or policy marker that may appear on sealed data.
2. **Deprecate instead of deleting.** Set `status: deprecated` to stop sealers from emitting a name while keeping the definition present in the PDP snapshot (deprecated attributes remain active in `filestore.Store` so already-sealed items keep resolving).
3. **Never reuse a retired name.** Deprecation is terminal: transitioning any namespace, attribute, value, or marker out of `deprecated` (to `active` or `inert`) is rejected by lifecycle checks.
4. **Never mutate rules, patterns, or hierarchy order in place.** Changing `anyOf`/`allOf`/`hierarchy`, toggling `dynamic`, changing an established dynamic `value_pattern`, renaming a policy marker key (including case-only changes), or reordering existing hierarchy values retroactively alters access or breaks validation for sealed items; introduce a new definition instead.

## Discovery and export for downstream CI

- **Runtime discovery:** when running with `policy_file`, the platform serves a public discovery projection of the register at `GET /attributes/register` alongside `GET /attributes`, `GET /attr/{name}`, and `GET /attr/{name}/value/{value}` (precomputed once at startup from the exact snapshot the PDP evaluates). Because `/attributes/register` is unauthenticated, it intentionally omits internal operator metadata (`lifecycle_policy`, `authority`, `grantor`, `actions`, `freshness`, `notes`, `description`, and marker `owner`/`schema`/`notes`).
- **Static export for CI:** full deterministic JSON exports (including Attribute Practice Statement metadata) live next to the policy files at `examples/config/register.patreon.json` and `examples/config/register.arkavo.json`. Downstream repositories (SDKs, apps, identity, storage node) can verify their compiled attribute prefixes, value patterns, and marker keys against these files in CI.

## CLI commands (offline, no database)

From `service/`:

```sh
# Validate register completeness and syntax
go run . policy register validate --policy-file ../examples/config/policy.patreon.yaml

# Export deterministic register JSON
go run . policy register export \
  --policy-file ../examples/config/policy.patreon.yaml \
  --out ../examples/config/register.patreon.json

# Verify append-only / never-reuse rules against a baseline policy or JSON export
go run . policy register check-lifecycle \
  --baseline /path/to/baseline-policy.yaml \
  --candidate ../examples/config/policy.patreon.yaml

# Check compiled attribute value FQNs (sealer mode rejects deprecated/inert; pass --allow-deprecated for readers)
go run . policy register check-values \
  --register ../examples/config/register.patreon.json \
  https://patreon.arkavo.com/attr/campaign/value/12345678 \
  https://arkavo.net/attr/content-category/value/none
```
