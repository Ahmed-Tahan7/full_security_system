# schemas/ — third-party schemas Red validates against

- `sarif-schema-2.1.0.json` — the official OASIS SARIF 2.1.0 schema (errata 01),
  from https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json.
  Used by tests/test_sarif_exporter.py so every SARIF export is checked against
  the standard, not just against GRC's ingest.

GRC's own contracts live in `contracts/` (a read-only copy of `grc/contracts`).
