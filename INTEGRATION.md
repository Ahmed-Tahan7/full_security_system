# Integrating the three parts

The platform has three parts that meet at **one seam: the GRC API**. There is
no direct Red↔Blue call — they correlate through a shared exercise run id.

```
        Red agent  ──POST /api/v1/findings (red token)──►┌─────────┐
     (red-team/,                                          │   GRC   │  asset register,
      host CLI)   ◄──GET /api/v1/assets/profile───────────│ (hub,   │  findings, incidents,
                                                           │  :8000) │  risk register
        Blue      ──POST /api/v1/incidents (blue token)──►└─────────┘
    (blue-team/,  ◄──GET /api/v1/assets/profile───────────
     container)
```

Every finding and every incident carries an `exercise_run_id` (`RUN-YYYY-NNN`).
Red stamps it (and the `X-Exercise-Run-ID` header on lab traffic); Blue puts
the same value on its incidents; GRC stores both, so a finding and the incident
it provoked line up in the register.

## Contracts (shared, enforced by GRC)
- `grc/contracts/schemas/finding.schema.json` — what Red POSTs
- `grc/contracts/schemas/incident.schema.json` — what Blue POSTs
- `grc/contracts/schemas/asset-profile.schema.json` — what both read
- Four service tokens: `grc`, `red`, `blue`, `ciso`. Red findings need the red
  token; Blue incidents need the blue token (GRC enforces both).

## Run the whole stack
```
cp .env.example .env            # set the four tokens; pick one EXERCISE_RUN_ID
docker compose up -d --build    # GRC :8000, Juice Shop :3000, Blue :8501
docker compose --profile llm up -d ollama   # optional: local model for Red's LLM check
```
- **GRC** seeds the 7-asset register and serves the API.
- **Juice Shop** is Red's web target (AST-002).
- **Blue** runs its detection pipeline on startup and posts the incidents it
  finds to the real GRC (not its bundled mock), then serves its dashboard.

## Drive a purple-team exercise
Pick one run id and use it on both sides so they correlate:
```
# Red (host CLI) — finds and reports vulnerabilities
cd red-team
python -m redteam.cli run --run-id RUN-2026-001 --no-llm \
    --target AST-002=http://127.0.0.1:3000
# Blue auto-posts incidents for EXERCISE_RUN_ID=RUN-2026-001 on container start;
# re-run its pipeline against new data with `docker compose exec blue sh docker/demo.sh`.
```
Then confirm GRC holds both, correlated:
```
python scripts/integration_smoke.py      # Red->GRC + Blue->GRC + correlation check
```

## The gotchas (all handled, worth knowing)
- **Tokens** are defined once in `.env` (`GRC_TOKEN_*`); the compose builds
  GRC's `SERVICE_TOKENS` from them and hands Blue the blue one. Keep
  `red-team/.env`'s `GRC_RED_TOKEN` equal to `GRC_TOKEN_RED`.
- **Asset ids** must come from GRC's register. Posting an `AST-NNN` GRC doesn't
  know → 422 quarantine. Both teams seed/read the same 7.
- **Networking**: Blue (in a container) reaches GRC at `http://grc:8000`; the
  Red agent (on the host) reaches it at `http://127.0.0.1:8000`. Red's OOB
  callback host differs for browser vs server checks — see `red-team/.env.example`.
- **Correlation is metadata, not a detector input**: Blue must detect
  independently; the run id only lines incidents up with runs afterward.
