# GRC Shared Asset Register API (CNC 419)

Implements `GET /api/v1/assets/profile` from the shared integration contract.
Red and Blue read asset profiles from here; only the GRC service account can change them.

## Run (Docker)
```bash
cp .env.example .env        # then change the three tokens
docker compose up --build
```
Docs: http://localhost:8000/docs (the 7 lab assets AST-001..AST-007 are seeded on first start).

## Try it
```bash
# all assets (Red / Blue / GRC token)
curl -H "Authorization: Bearer change-me-red" http://localhost:8000/api/v1/assets/profile

# one asset / filter by tier
curl -H "Authorization: Bearer change-me-red" "http://localhost:8000/api/v1/assets/profile?asset_id=AST-002"
curl -H "Authorization: Bearer change-me-blue" "http://localhost:8000/api/v1/assets/profile?criticality_tier=Critical"

# GRC fills in the real IP once the leads provide it
curl -X PUT -H "Authorization: Bearer change-me-grc" -H "Content-Type: application/json" \
  http://localhost:8000/api/v1/assets/profile/AST-002 \
  -d '{"ip_or_url":"http://10.10.0.12:3000","asset_type":"Web application","owner":"Red lead","authorized_scope":"Approved web tests only","criticality_tier":"High","mtd_minutes":240,"rpo_minutes":30,"applicable_standards":["PCI DSS"],"telemetry_sources":["Proxy logs"]}'
```

## Tests (local, uses SQLite)
```bash
pip install -r requirements.txt
pytest -q
```

## Notes
- Auth: bearer tokens, one per service account (`SERVICE_TOKENS`). Never commit `.env`.
- `registry.asset_exists()` is ready for the findings/incidents endpoints: an event whose
  `asset_id` is not in the register must be quarantined.
- `ip_or_url`, `authorized_scope`, `applicable_standards` start empty on purpose.

## Findings / incidents ingestion (step 4)
| Endpoint | Who may call | Result codes |
|---|---|---|
| `POST /api/v1/findings` | `red` token only | 201 accepted / 200 duplicate / 202 quarantined / 409 stale / 422 malformed |
| `POST /api/v1/incidents` | `blue` token only | same |
| `GET /api/v1/findings`, `/incidents`, `/quarantine` | `grc` token only | 200 |

Rules (see `app/ingest.py`): unknown `asset_id` -> quarantine (never used for scoring);
identical resend -> ignored; higher `version` -> update; same/lower version with different
content -> 409 and the stored state is kept. Every event is written to the append-only
`ingest_log` table. Payloads are validated by `app/schemas_events.py`, which mirrors the JSON
Schemas in the `capstone-contracts` repo (keep both in sync).

The risk engine (`app/risk_engine.py`) reads these tables: only a confirmed finding raises the
likelihood. The residual risk goes down only when a person closes a treatment with retest evidence.

## Decision features
Full GRC API: `docs/openapi.json` (generated from the code) or `/docs` on a running server.
The smaller Red/Blue shared contract stays in `contracts/openapi.json`.

| Endpoint under `/api/v1` | Token | What it does |
|---|---|---|
| `regulations/upload`, `regulations/search`, `regulations/{framework}/map/{number}` | grc | Upload a text PDF (no OCR), search it, map a clause. Framework names are case-sensitive |
| `mappings/run`, `mappings`, `mappings/{id}/review` | grc | Clause mapping with human review |
| `risks`, `bia/{asset_id}` | grc | Risk scores and BIA checks |
| `treatments`, `treatments/{id}/signoff`, `/close` | grc; signoff needs ciso | Governed treatment |
| `breaches`, `breaches/{id}/signoff`, `/sent` | grc or ciso to list; ciso signs; grc marks sent | GDPR/PDPL timers and drafts |
| `optimizer` | grc | Safeguards within a budget |
| `aar/{incident_id}` | grc | Draft After-Action Review |

Dashboard (view only): http://127.0.0.1:8000/dashboard

## Demo and evaluation
With the server running (`SERVICE_TOKENS` set the same in both windows):
```bash
python -m scripts.demo_data        # synthetic attack and incident; samples in demo_output/
python -m scripts.evaluate_mapping # dev split of data/mapping_reference*.csv
```
The mapping model is off by default. Set `MAPPING_LLM=ollama` and
`OLLAMA_MODEL` (for example `qwen2.5:3b`) to use it. In the full stack, `.env` in the project root sets both.
