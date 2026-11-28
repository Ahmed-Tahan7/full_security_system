# capstone-contracts (P0 - Contract freeze)

Shared contract between **CNC 418 (Red)**, **CNC 411 (Blue)** and **CNC 419 (GRC)**.
Source of truth = the JSON Schemas; the proposals' Appendix A is the human-readable version.

```
openapi.json                  OpenAPI 3.1: assets, findings, incidents (refs ./schemas)
schemas/                      JSON Schema 2020-12
  asset-profile / asset-update / finding / incident / ingest-result
mock/valid/                   payloads that MUST pass
mock/invalid/                 payloads that MUST be rejected (file name says why)
mock/sarif/                   SARIF 2.1.0 example: a chain = ONE result + codeFlows
tests/test_contracts.py       contract tests (pytest + jsonschema)
```

## Rules taken from the proposals
- IDs: `AST-NNN`, `RUN-YYYY-NNN`, UUIDv4 for `finding_id` / `incident_id`.
- Timestamps are ISO 8601 UTC (`...Z`); durations are integer seconds; unavailable = `null`.
- `exploit_status`: confirmed / unconfirmed / disproved. A **confirmed** finding must carry a `verified_poc`.
- `incident_status`: suspected / confirmed / contained / recovered. `residual_status`: open / mitigated / retest_pending / closed.
- Duplicates ignored by ID, stale versions never overwrite newer state, unknown asset or malformed -> quarantine.

## PROPOSED by us - the three tracks must agree (not stated in the proposals)
1. `version` (int) and `timestamp` on findings and incidents ("events carry a version and timestamp").
2. HTTP codes for POST: 201 accepted, 200 identical duplicate, 202 quarantined (unknown asset), 409 stale version, 422 malformed.
3. Shape of `verified_poc` (free-form object for now) and of each `chain_steps` item
   (`step`, `domain`, `action`, `state`, `verified`) - Red decides the final shape; Blue replays it.
4. `stride_category` uses the six STRIDE names; `cvss_vector` accepts CVSS 3.0 / 3.1 / 4.0 strings.
5. `containment_action` is free text (e.g. `block_ip`); a fixed list can be added later.

Change a schema => bump `info.version` in `openapi.json`, update mock files, make the tests pass, tell the other two tracks.
