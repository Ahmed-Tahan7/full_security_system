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
the same value on its incidents; GRC stores both.

## How a finding and an incident are linked
```
Red agent ──attack──► web-sensor (:3000) ──► Juice Shop
                          │ one log line per request
                          ▼
                        Blue: rules ──► incident ──► GRC ◄── finding ── Red agent
                          └── asks GRC for confirmed findings, adds related_finding_ids
```
1. `web-sensor/` is an nginx proxy in front of Juice Shop. It logs each request, but never
   passwords, login tokens or cookies. It does log email addresses that are typed in.
2. Blue (`blueteam/web.py`) reads that log every 5 seconds and detects attacks by their
   content. The run id is copied onto the incident as a label. It is never a reason to raise one.
3. Blue reads the confirmed findings from GRC (`GET /api/v1/remediation`) and names those with
   the same run, asset and weakness (CWE) in the incident's `related_finding_ids`. If Red
   reports later than Blue, the incident is sent again with the link.

The console shows the result per finding on the Exercises page.

**What Blue can't link.** In a full run with a lab account (29 checks, 2026-12-27) Red
confirmed 15 findings and Blue saw 9. The other six leave no attack in the web traffic:
- `xss`, `dom_xss`: the script runs in the browser and never reaches the server.
- `version_disclosure`, `weak_password`, `password_hash_leak`, `logging_gap`: weaknesses of the
  server itself. Finding them looks like normal use.

Blue also reports attacks that Red tried without success. Those have no finding to link to.

## Contracts (shared, enforced by GRC)
- `grc/contracts/schemas/finding.schema.json` — what Red POSTs
- `grc/contracts/schemas/incident.schema.json` — what Blue POSTs
- `grc/contracts/schemas/asset-profile.schema.json` — what both read
- Four service tokens: `grc`, `red`, `blue`, `ciso`. Red findings need the red
  token; Blue incidents need the blue token (GRC enforces both).

## Run the whole stack
```
cp .env.example .env            # set the four tokens; pick one EXERCISE_RUN_ID
docker compose up -d --build    # GRC :8000, Juice Shop (through the sensor) :3000, Blue :8501, Blue API :8502
python -m console               # one GUI for all three parts: http://127.0.0.1:8080
```
- **GRC** seeds the 7-asset register and serves the API.
- **Juice Shop** is Red's web target (AST-002). It has no port of its own: everything
  passes through **web-sensor**.
- **Blue** watches the web traffic and posts its incidents to GRC by itself. On the first
  start it also analyses its synthetic samples. Those reach GRC under run ids of their own
  (`RUN-0000-...`), so they never mix with a real exercise.

## Drive a purple-team exercise
Start a run on the console's Attack runs page, or from the command line:
```
# Red (host CLI) — finds and reports vulnerabilities
cd red-team
python -m redteam.cli run --run-id RUN-2026-001 --no-llm \
    --target AST-002=http://127.0.0.1:3000
```
Blue needs no command: it takes the run id from Red's requests. `EXERCISE_RUN_ID` is only used
for incidents that carry none. The two SSRF checks need an account: register one in Juice Shop
and set `LAB_EMAIL` and `LAB_PASSWORD` in `red-team/.env`.

To check that the whole loop works:
```
python scripts/integration_smoke.py      # real attack -> Blue detects it -> GRC holds the link
```
It leaves one finding and one incident in GRC under `EXERCISE_RUN_ID`.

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
  independently; the run id only lines incidents up with runs afterward and keeps two
  exercises in separate cases.
- **Use the root `docker-compose.yml`**: the one in `red-team/` starts Juice Shop without the
  sensor, so Blue sees nothing.
- **Blue's incidents now survive a rebuild** (volume `blue-data`). `docker compose down -v`
  erases them together with GRC's register.
