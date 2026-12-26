# Track B — Red Team Transport & Verification

## Summary
31 verification checks covering full OWASP Top 10, built and tested
against a live Docker lab (OWASP Juice Shop). 41 passing pytest tests.

## Bridge to Track A (Agent)
- `redteam/transport/target_action.py` — TargetAction interface the
  agent calls to run any check without knowing its internals.
- `redteam/report/finding.py` — converts any check result into a
  schema-shaped Finding object, ready for GRC export.

## Checks implemented
See `redteam/verify/` for all 31 checks (one file per check).
