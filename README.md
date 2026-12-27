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
records. Blue watches the traffic to Juice Shop through `web-sensor/`, detects
Red's attacks by itself, and names the matching Red finding in its incident.

## Run everything with one command (Windows, after the first setup below)
```
.\start-console.cmd             # Docker Desktop, all containers, the console, and the browser
docker compose stop             # stops the containers again
```

## Run the whole stack
```
cp .env.example .env            # set the four service tokens, pick one EXERCISE_RUN_ID
docker compose up -d --build    # GRC :8000, Juice Shop :3000, Blue :8501 (API :8502)
python scripts/integration_smoke.py          # real attack, detection and link
```

## Fix a weakness and prove it
After a run, start Juice Shop with its login fixed. Then retest the SQL injection (CWE-89) and the
error leak (CWE-209) from the console, under Attack runs. GRC marks both as disproved:
```
docker compose -f docker-compose.yml -f docker-compose.fixed.yml up -d --build --no-deps juice-shop
docker compose up -d --no-deps juice-shop    # back to the weak version
```

## Back up
```
python scripts/backup.py                     # GRC, Blue and Red's evidence, to backups/
python scripts/backup.py restore <folder>    # puts GRC and Blue back
```

## Local AI model (optional)
One model, `llama3.1` in Ollama, serves all three parts. Nothing leaves the computer.

| Part | Uses it to | Without it |
|---|---|---|
| Red | Plan a run and comment on results, and as the target of the prompt-injection check | Fixed rules plan, the check is skipped |
| Blue | Write a short summary of an incident, checked against the evidence | The plain explanation is shown |
| GRC | Compare clauses of two regulations, for a person to review | Likely pairs are still listed, but marked "insufficient evidence" for a person to judge |

Turn it on with the lines under "Local AI model" in `.env.example`, then download it once (4.9 GB):
`docker compose up -d && docker compose exec ollama ollama pull llama3.1`. It needs about 6 GB of
memory, on an NVIDIA card or in Docker. On a processor alone, Red's planning can time out, and
fixed rules then make the plan.

## Open the console (one GUI for everything)
```
pip install -r red-team/requirements.txt -r console/requirements.txt   # once, in .venv
python -m console                            # http://127.0.0.1:8080  (Windows: start-console.cmd)
```
Sign in with your name and `CONSOLE_PASSWORD` from `.env` for full access, or with one team's
token for only that team's actions. See `console/README.md`.

## Drive the Red agent (host CLI)
```
cd red-team
pip install -r requirements.txt && playwright install chromium
python -m redteam.cli run --run-id RUN-2026-001 --no-llm --target AST-002=http://127.0.0.1:3000
```

## Autonomous mode (no human in the loop)
One command drives the whole cycle — the model plans and runs the attacks, GRC
proposes and signs a treatment per risk, Blue detects and auto-responds, the
weaknesses we have a coded fix for are fixed, Red re-tests, and treatments whose
findings are all disproved are closed:
```
python -m autonomous                 # live lab, model plans the attacks
python -m autonomous --planner rules # deterministic planner instead of the model
python -m autonomous --no-fix        # attack + detect + govern, no code change
```
Guardrails still hold: it only attacks the lab (allowlist), **fixed checks decide
what is proven, never the model**, the step/time budgets and stop button apply,
and every action is recorded in GRC as `autonomous-agent`. This is a mode beside
the human-approval path, not a replacement; the console and `redteam.cli run`
(without `--auto`) still ask a person to approve.

## Read next
- `INTEGRATION.md` — how the three parts fit together and the gotchas
- `console/README.md` — the central GUI
- `red-team/README.md`, `blue-team/README.md`, `grc/README.md` — each part
