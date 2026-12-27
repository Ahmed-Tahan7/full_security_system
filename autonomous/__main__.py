"""Run the autonomous agent:

    python -m autonomous                        # against the live lab, LLM planner
    python -m autonomous --planner rules        # deterministic planner instead
    python -m autonomous --no-fix               # attack + detect + govern, no code fix
    python -m autonomous --run-id RUN-2026-900 --target AST-002=http://127.0.0.1:3000

Tokens come from the environment (SERVICE_TOKENS, or GRC_TOKEN_* ), read from
.env and red-team/.env. Nothing is printed except the plan of record.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

from .orchestrator import ROOT, Autonomous, http_request


def next_run_id(used) -> str:
    """Next free RUN-<year>-NNN, so an autonomous run never reuses an id."""
    year = time.strftime("%Y")
    nums = []
    for u in used:
        m = re.fullmatch(rf"RUN-{year}-(\d{{3}})", u or "")
        if m:
            nums.append(int(m.group(1)))
    return f"RUN-{year}-{(max(nums) + 1) if nums else 1:03d}"


def used_run_ids(grc_url: str, token) -> set[str]:
    used = {p.name for p in (ROOT / "red-team" / "runs").glob("RUN-*") if p.is_dir()}
    code, rows = http_request("GET", grc_url.rstrip("/") + "/api/v1/findings", token=token)
    if code == 200 and isinstance(rows, list):
        used |= {f.get("exercise_run_id", "") for f in rows}
    return used


def load_env(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        os.environ.setdefault(key.strip(), val.split("#", 1)[0].strip())


def read_tokens() -> dict[str, str]:
    tokens: dict[str, str] = {}
    for part in os.getenv("SERVICE_TOKENS", "").split(","):
        if ":" in part:
            name, value = part.split(":", 1)
            tokens[name.strip()] = value.strip()
    for role in ("grc", "red", "blue", "ciso"):
        env = os.getenv(f"GRC_TOKEN_{role.upper()}")
        if env and not tokens.get(role):
            tokens[role] = env.strip()
    return tokens


def main(argv=None) -> int:
    load_env(ROOT / ".env")
    load_env(ROOT / "red-team" / ".env")

    p = argparse.ArgumentParser(prog="autonomous", description="Autonomous Red/Blue/GRC agent")
    p.add_argument("--run-id", default=None, help="RUN-YYYY-NNN; default: the next free id")
    p.add_argument("--target", action="append", help="AST-NNN=url (repeatable); default RED_TARGET_URLS")
    p.add_argument("--grc-url", default=os.getenv("GRC_BASE_URL", "http://127.0.0.1:8000"))
    p.add_argument("--blue-url", default=os.getenv("BLUE_API_URL", "http://127.0.0.1:8502"))
    p.add_argument("--planner", choices=("llm", "rules"), default="llm",
                   help="llm: the model plans the attacks (default); rules: deterministic planner")
    p.add_argument("--no-fix", action="store_true", help="skip the auto-fix and retest steps")
    p.add_argument("--max-steps", type=int, default=32)
    p.add_argument("--max-seconds", type=float, default=600.0)
    p.add_argument("--wait-blue", type=float, default=60.0, help="seconds to wait for Blue to detect")
    args = p.parse_args(argv)

    targets = args.target or [t for t in re.split(r"[;\s]+", os.getenv("RED_TARGET_URLS", "").strip()) if t]
    if not targets:
        targets = ["AST-002=http://127.0.0.1:3000"]

    tokens = read_tokens()
    missing = [r for r in ("grc", "red", "blue", "ciso") if not tokens.get(r)]
    if missing:
        print(f"error: missing token(s) {missing}. Set SERVICE_TOKENS or GRC_TOKEN_* in .env.", file=sys.stderr)
        return 2

    run_id = args.run_id
    if run_id is None:
        run_id = next_run_id(used_run_ids(args.grc_url, tokens.get("grc")))
    elif not re.fullmatch(r"RUN-\d{4}-\d{3}", run_id):
        print(f"error: --run-id {run_id!r} is not RUN-YYYY-NNN", file=sys.stderr)
        return 2

    agent = Autonomous(
        run_id=run_id, targets=targets, tokens=tokens,
        grc_url=args.grc_url, blue_url=args.blue_url, planner=args.planner,
        apply_fixes=not args.no_fix, max_steps=args.max_steps,
        max_seconds=args.max_seconds, wait_blue=args.wait_blue,
    )
    print(f"Autonomous run {run_id}: {args.planner} planner, targets {targets}")
    print("Guardrails: lab allowlist, fixed checks decide verdicts, step/time budgets, "
          "stop button, every action recorded in GRC.\n")
    report = agent.run()
    print("\n=== summary ===")
    print(json.dumps({k: report[k] for k in report if k != "steps"}, indent=2))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
