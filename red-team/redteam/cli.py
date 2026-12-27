"""
Operator CLI for the Red agent. Run from red-team/:

  python -m redteam.cli profile                 show GRC's register, ranked
  python -m redteam.cli hello                   Sprint 0 exit gate: read the
                                                profile, POST one mock finding
  python -m redteam.cli run --run-id RUN-2026-001
                                                plan -> you approve -> run;
                                                Ctrl+C stops it mid-run
  python -m redteam.cli report runs/RUN-2026-001 [--ground-truth gt.json]
                                                rewrite the reports offline
  python -m redteam.cli retest runs/RUN-2026-001
                                                V5: re-run confirmed findings,
                                                repost as disproved if fixed

Settings come from the environment, or red-team/.env (see .env.example).
Every run writes its evidence to runs/<run-id>/: events, run state, the
findings as GRC JSON and SARIF, a technical report and an
executive summary.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import uuid
from pathlib import Path
from typing import Callable, Optional, TextIO

from redteam.agent.graph import RedTeamAgent, build_target_action
from redteam.agent.llm import OllamaLLM
from redteam.agent.priority import rank_targets
from redteam.integration.grc_client import (
    DEFAULT_BASE_URL, GRCAuthError, GRCClient, GRCError, GRCUnavailableError,
)
from redteam.report.finding import Finding, build_finding
from redteam.report.generator import TraceabilityError, write_reports
from redteam.report.json_exporter import to_grc_json
from redteam.report.sarif_exporter import to_sarif

RED_ROOT = Path(__file__).resolve().parents[1]


def load_dotenv(path: Path) -> None:
    """KEY=VALUE lines; real environment variables win. No extra dependency."""
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.split(" #", 1)[0].strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def run_id_arg(value: str) -> str:
    import re
    if not re.fullmatch(r"RUN-\d{4}-\d{3}", value):
        raise argparse.ArgumentTypeError(f"{value!r} is not RUN-YYYY-NNN")
    return value


def parse_targets(raw: str | list[str] | None) -> dict[str, str]:
    """'AST-002=http://127.0.0.1:3000,AST-001=...' -> {asset: url}."""
    items = raw if isinstance(raw, list) else (raw or "").split(",")
    out = {}
    for item in items:
        if "=" in item:
            asset, url = item.split("=", 1)
            out[asset.strip()] = url.strip()
    return out


# ------------------------------------------------------------------ commands

def cmd_profile(grc: GRCClient, out: TextIO) -> int:
    queue, excluded = rank_targets(grc.fetch_profiles())
    print(f"{'asset':8} {'tier':9} {'mtd':>5} {'score':>6}  domains", file=out)
    for i in queue:
        url = i.target_url or "(no ip_or_url in register)"
        print(f"{i.asset_id:8} {i.criticality_tier:9} {i.mtd_minutes:>5} {i.score:>6}  "
              f"{', '.join(i.domains)}  {url}", file=out)
    for e in excluded:
        print(f"{e.asset_id:8} excluded: {e.reason}", file=out)
    return 0


def cmd_hello(grc: GRCClient, run_id: str, out: TextIO) -> int:
    """Exit gate: read the profile, POST one hand-written mock finding."""
    profiles = grc.fetch_profiles()
    print(f"read {len(profiles)} assets from GRC", file=out)
    asset = "AST-002" if "AST-002" in profiles else sorted(profiles)[0]
    mock = json.loads((RED_ROOT / "contracts" / "mock" / "valid" / "finding_confirmed_chain.json").read_text())
    finding = Finding(**{k: mock[k] for k in Finding.__dataclass_fields__ if k in mock}
                      | {"finding_id": str(uuid.uuid4()), "exercise_run_id": run_id, "target_asset": asset})
    result = grc.post_finding(finding)
    print(f"POST /api/v1/findings -> HTTP {result.http_status} {result.status} "
          f"(finding {result.finding_id}, version {result.version})", file=out)
    return 0 if result.status == "accepted" else 1


def cmd_run(agent: RedTeamAgent, grc: Optional[GRCClient], out_dir: Path, approver: Optional[str],
            ask: Callable[[str], str], out: TextIO, auto: bool = False) -> int:
    pending = agent.start()
    if pending.get("status") != "awaiting_approval":
        print(f"run ended before approval: {pending.get('status')}", file=out)
        return 1

    print(f"\nRun {agent.run_id}: plan from {pending['planner']}", file=out)
    for a in pending["plan"]:
        target = a["base_url"] or "(model, no URL)"  # LLM checks have no target URL
        print(f"  {a['id']:4} {a['asset_id']}  {a['check']:20} {target:28} {a['rationale']}", file=out)
    for e in pending["excluded"]:
        print(f"  --   {e['asset_id']}  excluded: {e['reason']}", file=out)
    if not pending["plan"]:
        print("nothing to approve", file=out)
        agent.reject(approver or "cli", "empty plan")
        return 1

    if auto:
        approver = approver or "autonomous-agent"
        ids = "all"
        print(f"autonomous: {approver} approves all {len(pending['plan'])} actions (no prompt)", file=out)
    else:
        approver = approver or ask("Approver name: ").strip()
        answer = ask("Approve [a]ll, a list like A1,A3, or [r]eject: ").strip()
        if answer.lower() in ("r", "reject", ""):
            agent.reject(approver or "unknown", "rejected at CLI")
            print("rejected; nothing was run", file=out)
            return 1
        ids = "all" if answer.lower() in ("a", "all") else [x.strip() for x in answer.split(",")]

    print("running... Ctrl+C stops after the current action", file=out)
    result: dict = {}
    worker = threading.Thread(target=lambda: result.update(agent.approve(approver, ids)), daemon=True)
    worker.start()
    wait_with_stop(worker, agent, out)

    _write_evidence(agent, grc, result, out_dir)
    m = result.get("metrics", {})
    print(f"\n{result.get('status')}: {m.get('actions_executed', 0)} actions, "
          f"{m.get('confirmed_findings', 0)} confirmed, {m.get('inconclusive', 0)} inconclusive, "
          f"{m.get('total_seconds', 0)}s", file=out)
    for p in result.get("posts", []):
        print(f"  GRC: {p['finding_id']} -> {p['status']}", file=out)
    try:
        write_reports(out_dir)
    except TraceabilityError as exc:  # evidence is saved either way
        print(f"report NOT written, traceability check failed: {exc}", file=out)
    print(f"evidence written to {out_dir}", file=out)
    return 0


def cmd_retest(grc: GRCClient, run_dir: Path, finding_ids: list[str], executor,
               credentials: dict[str, str], out: TextIO) -> int:
    """V5: re-run each confirmed finding's exact action from a saved run.
    Fixed -> repost as "disproved" at the next version. Still vulnerable ->
    nothing posted. Errors/timeouts -> inconclusive, nothing posted."""
    summary = json.loads((run_dir / "summary.json").read_text())
    events = json.loads((run_dir / "events.json").read_text())
    findings = json.loads((run_dir / "findings.json").read_text())
    run_id = summary.get("run_id") or run_dir.name
    approved = {a["id"]: a for a in summary.get("approved") or []}
    action_for = {e["finding_id"]: approved.get(e["action"])
                  for e in events if e["type"] == "interpretation" and e.get("finding_id")}

    targets = [f for f in findings if f["exploit_status"] == "confirmed"
               and (not finding_ids or f["finding_id"] in finding_ids)]
    if not targets:
        print("no confirmed findings to retest in this run", file=out)
        return 1

    records, definite = [], True
    for f in targets:
        fid = f["finding_id"]
        rec = {"at": _now(), "finding_id": fid, "cwe_id": f["cwe_id"], "target_asset": f["target_asset"]}
        action = action_for.get(fid)
        if action is None:
            rec |= {"outcome": "inconclusive", "reason": "the run's evidence doesn't say which action found this"}
        else:
            rec["action"] = action["id"]
            try:
                target_action = build_target_action(action, run_id, credentials)

                def rerun(_poc, ta=target_action):
                    obs = executor(ta)
                    return obs.body if obs.status == "ok" else {"error": obs.error}

                result = grc.retest(fid, rerun)
                rec |= {"outcome": "still_vulnerable" if result.still_vulnerable else "fixed",
                        "posted": result.post.status, "version": result.post.version}
            except (GRCError, ValueError) as exc:  # inconclusive, no stored version, missing creds
                rec |= {"outcome": "inconclusive", "reason": str(exc)}
            except Exception as exc:  # the check itself blew up: still not proof of a fix
                rec |= {"outcome": "inconclusive", "reason": f"{type(exc).__name__}: {exc}"}
        definite &= rec["outcome"] != "inconclusive"
        records.append(rec)
        print(f"{fid}  {f['cwe_id']} on {f['target_asset']}: {rec['outcome']}"
              + (f" -> GRC {rec['posted']} v{rec['version']}" if rec.get("posted") not in (None, "skipped") else "")
              + (f" ({rec['reason']})" if rec.get("reason") else ""), file=out)

    path = run_dir / "retests.json"
    history = json.loads(path.read_text()) if path.exists() else []
    path.write_text(json.dumps(history + records, indent=2))
    try:
        write_reports(run_dir)
    except TraceabilityError as exc:
        print(f"report NOT rewritten: {exc}", file=out)
    return 0 if definite else 1


def _now() -> str:
    from redteam.report.json_exporter import utc_now_iso
    return utc_now_iso()


def cmd_report(run_dir: Path, ground_truth: Optional[Path], out: TextIO) -> int:
    try:
        paths = write_reports(run_dir, ground_truth)
    except TraceabilityError as exc:
        print(f"error: traceability check failed: {exc}", file=sys.stderr)
        return 1
    for path in paths.values():
        print(f"wrote {path}", file=out)
    return 0


def wait_with_stop(worker, agent, out: TextIO) -> None:
    """Wait for the run; Ctrl+C asks the agent to stop after the current
    action and keeps waiting, so evidence is still written. A second Ctrl+C
    is handled the same way rather than abandoning the run half-recorded."""
    while worker.is_alive():
        try:
            worker.join(0.2)
        except KeyboardInterrupt:
            agent.stop("operator pressed Ctrl+C")
            print("\nstopping after the current action...", file=out)


def _write_evidence(agent: RedTeamAgent, grc: Optional[GRCClient], result: dict, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    payloads = []
    for fd in result.get("findings", []):
        f = Finding(**{k: v for k, v in fd.items() if k in Finding.__dataclass_fields__})
        sent = (grc.ledger.get(f.finding_id, {}).get("sent") if grc else None) or {}
        payloads.append(to_grc_json(f, version=sent.get("version", 1), timestamp=sent.get("timestamp")))
    (out_dir / "events.json").write_text(json.dumps(result.get("events", []), indent=2, default=str))
    (out_dir / "findings.json").write_text(json.dumps(payloads, indent=2))
    (out_dir / "findings.sarif").write_text(json.dumps(to_sarif(payloads), indent=2))
    (out_dir / "summary.json").write_text(json.dumps(
        {"run_id": agent.run_id}
        | {k: result.get(k) for k in ("status", "halt_reason", "approver", "planner", "metrics",
                                      "posts", "inconclusive", "excluded", "queue", "plan", "approved")},
        indent=2, default=str))
    agent.run_state.save(out_dir / "run_state.json")


# ------------------------------------------------------------------ entry

def main(argv: Optional[list[str]] = None, *, http=None, executor=None, llm=None,
         ask: Callable[[str], str] = input, out: TextIO = sys.stdout) -> int:
    load_dotenv(RED_ROOT / ".env")
    p = argparse.ArgumentParser(prog="redteam", description="CNC 418 Red agent")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("profile", help="show GRC's asset register, ranked")
    h = sub.add_parser("hello", help="exit gate: read profile, POST one mock finding")
    h.add_argument("--run-id", type=run_id_arg, default="RUN-2026-001")
    r = sub.add_parser("run", help="plan, approve, execute")
    r.add_argument("--run-id", type=run_id_arg, required=True, help="RUN-YYYY-NNN")
    r.add_argument("--target", action="append", help="AST-NNN=url (repeatable); default RED_TARGET_URLS")
    r.add_argument("--approver", help="name recorded on the approval")
    r.add_argument("--auto", action="store_true",
                   help="autonomous: approve the whole plan with no prompt (actor: autonomous-agent). "
                        "The lab allowlist, step/time budgets and stop button still apply.")
    r.add_argument("--check", action="append", help="restrict to these checks (repeatable); default all")
    r.add_argument("--no-llm", action="store_true", help="deterministic planner, no Ollama")
    r.add_argument("--no-post", action="store_true", help="don't post findings to GRC")
    r.add_argument("--max-steps", type=int, default=10)
    r.add_argument("--max-seconds", type=float, default=600.0)
    r.add_argument("--out", type=Path, help="evidence dir (default runs/<run-id>)")
    rep = sub.add_parser("report", help="(re)write the reports for a saved run")
    rep.add_argument("run_dir", type=Path, help="runs/<run-id>")
    rep.add_argument("--ground-truth", type=Path, help="JSON list of {asset_id, cwe_id, description} (V4)")
    rt = sub.add_parser("retest", help="V5: re-run a saved run's confirmed findings, repost if fixed")
    rt.add_argument("run_dir", type=Path, help="runs/<run-id>")
    rt.add_argument("--finding", action="append", default=[], help="finding_id (repeatable); default all confirmed")
    args = p.parse_args(argv)

    if args.cmd == "report":  # offline: no GRC needed
        return cmd_report(args.run_dir, args.ground_truth, out)
    if not os.getenv("GRC_RED_TOKEN"):
        print("error: GRC_RED_TOKEN is not set (copy .env.example to .env)", file=sys.stderr)
        return 2
    # The posting ledger is kept on disk so a later process (a retest, a rerun
    # after a crash) knows what GRC already holds and never double-posts.
    ledger = Path(os.getenv("RED_GRC_LEDGER") or RED_ROOT / "runs" / "grc_ledger.json")
    grc = GRCClient.from_env(http=http, ledger_path=ledger)
    try:
        if args.cmd == "profile":
            return cmd_profile(grc, out)
        if args.cmd == "hello":
            return cmd_hello(grc, args.run_id, out)

        if executor is None:
            from redteam.transport.target_action import execute as executor
        creds = {k: v for k, v in (("email", os.getenv("LAB_EMAIL")), ("password", os.getenv("LAB_PASSWORD"))) if v}
        if args.cmd == "retest":
            return cmd_retest(grc, args.run_dir, args.finding, executor, creds, out)
        if llm is None and not args.no_llm:
            llm = OllamaLLM()
        agent = RedTeamAgent(
            args.run_id, executor=executor, llm=None if args.no_llm else llm,
            grc=grc if not args.no_post else None,
            profiles=grc.fetch_profiles() if args.no_post else None,
            target_urls=parse_targets(args.target or os.getenv("RED_TARGET_URLS")),
            credentials=creds, checks=args.check, max_steps=args.max_steps, max_seconds=args.max_seconds,
        )
        out_dir = args.out or RED_ROOT / "runs" / args.run_id
        return cmd_run(agent, None if args.no_post else grc, out_dir, args.approver, ask, out, auto=args.auto)
    except GRCError as exc:
        hint = {GRCAuthError: " (check GRC_RED_TOKEN matches the red: token GRC was started with)",
                GRCUnavailableError: f" (is GRC running at {os.getenv('GRC_BASE_URL', DEFAULT_BASE_URL)}?)"}
        print(f"error: {exc}{hint.get(type(exc), '')}", file=sys.stderr)
        return 2
    finally:
        grc.close()


if __name__ == "__main__":
    sys.exit(main())
