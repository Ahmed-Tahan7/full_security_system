# Full Security System — purple-team capstone

An AI-assisted security platform split into three parts that play the
attacker, the defender, and the governance layer, all exchanging structured
records through one hub.

- **Red team** (`red-team/`) — an autonomous offensive agent. Reads the asset
  register, plans bounded tests against an isolated lab (OWASP Juice Shop),
  runs checks across four domains (web, business-logic, LLM, mobile/API),
  proves each finding with a deterministic check, and ships verified findings
  to GRC as JSON + SARIF.
- **Blue team** (`blue-team/`) — detection and response. Ingests security
  logs, detects attacks, and posts incidents (with MTTD/MTTC/MTTR timings)
  to GRC.
- **GRC** (`grc/`) — governance, risk & compliance. The hub: owns the asset
  register, accepts findings from Red and incidents from Blue, validates every
  contract, and computes a risk register. Enforces who may post what via
  bearer tokens.

The three parts meet only at **GRC's API**. There is no direct Red↔Blue call;
they correlate through a shared `exercise_run_id` that both stamp on their
records, so a finding and the incident it provoked line up in GRC.

## Run the whole stack
```
cp .env.example .env            # set the four service tokens, pick one EXERCISE_RUN_ID
docker compose up -d --build    # GRC :8000, Juice Shop :3000, Blue dashboard :8501
docker compose --profile llm up -d ollama   # optional: local model for Red's LLM check
python scripts/integration_smoke.py          # cross-team flow + correlation check
```

## Drive the Red agent (host CLI)
```
cd red-team
pip install -r requirements.txt && playwright install chromium
python -m redteam.cli run --run-id RUN-2026-001 --no-llm --target AST-002=http://127.0.0.1:3000
```

## Read next
- `INTEGRATION.md` — how the three parts fit together and the gotchas
- `red-team/README.md`, `blue-team/README.md`, `grc/README.md` — each part
