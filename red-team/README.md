# Track B — Red Team Transport & Verification

## Summary
32 checks (31 on web applications and one on an AI model), built and tested against a live
Docker lab (OWASP Juice Shop). 197 pytest tests; those that attack need the lab running.

## Bridge to Track A (Agent)
- `redteam/transport/target_action.py` — TargetAction interface the
  agent calls to run any check without knowing its internals.
- `redteam/report/finding.py` — converts any check result into a
  schema-shaped Finding object, ready for GRC export.

## Checks implemented
All checks are registered in `redteam/verify/registry.py` (name -> domain +
CWE/STRIDE/MITRE/CVSS). The agent can plan any of them via `--check`, and the
registry covers all four Red domains: web, business_logic, mobile_api (BOLA),
and llm_ml (prompt-injection with a canary-leak verifier). The multi-domain
`sqli_to_idor_chain` is run as one approved action (V3).

# Track A — Agent, GRC integration & reporting

## Run it
```
pip install -r requirements.txt
cp .env.example .env                 # set the tokens
docker compose up -d --build         # Juice Shop (AST-002) + GRC on 127.0.0.1
python -m redteam.cli profile        # GRC's register, ranked for Red
python -m redteam.cli hello          # exit gate: read profile, POST one mock finding
python -m redteam.cli run --run-id RUN-2026-001 --no-llm            # all applicable checks
python -m redteam.cli run --run-id RUN-2026-001 --check sqli --check idor   # scope to checks
python -m redteam.cli run --run-id RUN-2026-002 --check llm_prompt_injection # needs Ollama
python -m redteam.cli run --run-id RUN-2026-003 --check sqli_to_idor_chain   # approved chain (V3)
python -m redteam.cli report runs/RUN-2026-001 --ground-truth gt.json   # V4, optional
python -m redteam.cli retest runs/RUN-2026-001   # V5: after remediation
```
`run` shows the plan, asks for an approver and approval, then executes.
Ctrl+C stops it after the current action. Evidence goes to `runs/<run-id>/`
(events, run state, findings as GRC JSON and as SARIF, `technical_report.md`,
`executive_summary.md`). Every claim in the reports cites an `EV-NNNN` event;
a report that cites a missing event, or has a finding with no evidence, is refused.
`retest` re-runs the exact action behind each confirmed finding: fixed findings are
reposted to GRC as `disproved` at the next version; a timeout or error is recorded as
inconclusive and nothing is posted. GRC's posting ledger is kept in
`runs/grc_ledger.json`, so nothing is ever double-posted across runs. Drop `--no-llm`
after `docker compose --profile llm up -d` and pulling a model.

## Modules
- `redteam/agent/graph.py` — A1 LangGraph loop: recon, plan, approval gate, act, interpret, finish
- `redteam/agent/priority.py`, `state.py` — A2 target ranking, sessions, seen payloads, chains
- `redteam/integration/grc_client.py` — A3 the only code that talks to GRC
- `redteam/report/` — A4 Finding seam, GRC JSON, SARIF 2.1.0, chain_steps mapping,
  report generator (`generator.py`)
- `redteam/cli.py` — operator CLI
