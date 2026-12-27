# contracts/ — read-only dependency

Copied verbatim from the shared capstone GRC contracts
(`grc/contracts/` in this monorepo). **Do not edit here.** The
`finding.schema.json` is the source of truth for what Red POSTs to
`POST /api/v1/findings`.

If the upstream schema changes, re-copy — don't patch locally.

- `schemas/` — JSON Schema (finding, asset-profile, asset-update, incident, ingest-result)
- `mock/valid/`, `mock/invalid/` — round-trip fixtures for tests
- `mock/sarif/` — reference SARIF 2.1.0 output
- `openapi.json` — the GRC API surface Red consumes
