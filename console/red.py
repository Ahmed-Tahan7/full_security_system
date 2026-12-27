"""Runs the Red agent for the console: plan, approval by a person, execution, evidence.

The agent is the same one redteam.cli drives, with the same allowlist, budgets and
evidence files. It runs in this process because it needs the host's browser and lab.
Only one job (a run or a retest) exists at a time.
"""
from __future__ import annotations

import io
import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path

from urllib.parse import urlparse

from redteam.agent.graph import RedTeamAgent
from redteam.agent.llm import OllamaLLM
from redteam.cli import _write_evidence, cmd_retest, parse_targets
from redteam.integration.grc_client import GRCClient
from redteam.report.generator import TraceabilityError, write_reports
from redteam.transport import allowlist
from redteam.verify.registry import CHECKS

RUN_ID = re.compile(r"RUN-\d{4}-\d{3}")
ACTIVE = {"planning", "awaiting_approval", "running", "stopping"}
REPORTS = {"technical": "technical_report.md", "executive": "executive_summary.md", "sarif": "findings.sarif"}


class RedError(Exception):
    """A request the Red side refuses. The message is shown to the operator."""


def lab_credentials() -> dict[str, str]:
    pairs = (("email", os.getenv("LAB_EMAIL")), ("password", os.getenv("LAB_PASSWORD")))
    return {k: v for k, v in pairs if v}


def _read(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


class RedRuns:
    def __init__(self, runs_dir: Path, *, http=None, executor=None, llm_factory=OllamaLLM,
                 scope_file: Path | None = None):
        self.runs_dir = Path(runs_dir)
        self._http, self._executor, self._llm_factory = http, executor, llm_factory
        self._lock = threading.Lock()
        self._job: dict | None = None
        self.scope_file = Path(scope_file) if scope_file else self.runs_dir / "scope.json"
        for host in _read(self.scope_file, {}).get("hosts", []):
            allowlist.allow_host(host)

    # ------------------------------------------------------------ scope (authorized targets)

    @staticmethod
    def host_of(value: str) -> str:
        """The hostname from a URL or bare host the operator typed. Raises on nonsense."""
        text = (value or "").strip()
        if not text:
            raise RedError("Type a host or URL first")
        parsed = urlparse(text if "//" in text else f"//{text}")
        host = (parsed.hostname or "").strip().lower()
        if not host or " " in host or "/" in host:
            raise RedError(f"That is not a valid host: {value!r}")
        return host

    def scope(self) -> dict:
        """The lab (always in scope) and the hosts the operator has authorized here."""
        lab = sorted(allowlist.ALLOWED_HOSTS) + [str(n) for n in allowlist.ALLOWED_SUBNETS]
        return {"lab": lab, "authorized": sorted(allowlist.runtime_hosts())}

    def _save_scope(self) -> None:
        self.scope_file.parent.mkdir(parents=True, exist_ok=True)
        self.scope_file.write_text(
            json.dumps({"hosts": sorted(allowlist.runtime_hosts())}, indent=2), encoding="utf-8")

    def authorize(self, value: str) -> dict:
        """Add a host the operator confirms they may test. The confirmation is the UI's job."""
        host = self.host_of(value)
        if host in allowlist.ALLOWED_HOSTS:
            raise RedError(f"{host} is already in the lab scope")
        allowlist.allow_host(host)
        self._save_scope()
        return self.scope()

    def deauthorize(self, value: str) -> dict:
        allowlist.disallow_host(self.host_of(value))
        self._save_scope()
        return self.scope()

    # ------------------------------------------------------------ what exists

    def options(self, used_in_grc: set[str] = frozenset()) -> dict:
        year = datetime.now(timezone.utc).year
        shared = os.getenv("EXERCISE_RUN_ID", "")
        used = {p.name for p in self.runs_dir.glob("RUN-*")} | set(used_in_grc)
        numbers = [int(n[-3:]) for n in used if n.startswith(f"RUN-{year}-") and RUN_ID.fullmatch(n)]
        following = f"RUN-{year}-{min(max(numbers, default=0) + 1, 999):03d}"
        return {
            "checks": [{"name": n, "domain": s.domain, "cwe": s.cwe, "needs_creds": s.needs_creds,
                        "chain": s.call == "chain"} for n, s in CHECKS.items()],
            "suggested_run_id": shared if RUN_ID.fullmatch(shared) and shared not in used else following,
            "shared_run_id": shared,
            "targets": os.getenv("RED_TARGET_URLS", ""),
            "has_credentials": len(lab_credentials()) == 2,
        }

    def saved(self) -> list[dict]:
        rows = []
        for path in sorted(self.runs_dir.glob("RUN-*"), reverse=True):
            summary = _read(path / "summary.json", None)
            if summary and RUN_ID.fullmatch(path.name):
                rows.append({"run_id": path.name, "status": summary.get("status"),
                             "approver": summary.get("approver"), "metrics": summary.get("metrics") or {}})
        return rows

    def folder(self, run_id: str) -> Path:
        if not RUN_ID.fullmatch(run_id) or not (self.runs_dir / run_id / "summary.json").exists():
            raise RedError(f"No saved run {run_id}")
        return self.runs_dir / run_id

    def detail(self, run_id: str) -> dict:
        path = self.folder(run_id)
        return {"run_id": run_id, "summary": _read(path / "summary.json", {}),
                "events": _read(path / "events.json", []), "findings": _read(path / "findings.json", []),
                "retests": _read(path / "retests.json", []),
                "reports": [k for k, name in REPORTS.items() if (path / name).exists()]}

    def report(self, run_id: str, kind: str) -> str:
        path = self.folder(run_id) / REPORTS.get(kind, "")
        if kind not in REPORTS or not path.exists():
            raise RedError(f"No {kind} report for {run_id}")
        return path.read_text(encoding="utf-8")

    # ------------------------------------------------------------ the active job

    def job(self) -> dict | None:
        job = self._job
        if job is None:
            return None
        agent = job.get("agent")
        if agent is not None:
            try:
                job["events"] = agent.state.get("events", job["events"])
            except RuntimeError:
                pass  # the agent wrote a checkpoint while we read; the next poll gets it
        return {k: v for k, v in job.items() if k not in ("agent", "grc")}

    def _begin(self, **job) -> dict:
        with self._lock:
            if self._job and self._job["status"] in ACTIVE:
                raise RedError(f"{self._job['run_id']} is still {self._job['status'].replace('_', ' ')}. "
                               "Finish or stop it first.")
            self._job = {"message": "", "events": [], "plan": [], "excluded": [], "metrics": {}, "posts": [], **job}
            return self._job

    def _move(self, before: str, after: str) -> dict:
        """Changes the status once, so two clicks can't both approve."""
        with self._lock:
            if self._job is None or self._job["status"] != before:
                raise RedError(f"No run is {before.replace('_', ' ')}")
            self._job["status"] = after
            return self._job

    def _client(self) -> GRCClient:
        ledger = Path(os.getenv("RED_GRC_LEDGER") or self.runs_dir / "grc_ledger.json")
        return GRCClient.from_env(http=self._http, ledger_path=ledger)

    def _execute(self, action):
        if self._executor is not None:
            return self._executor(action)
        from redteam.transport.target_action import execute
        return execute(action)

    @staticmethod
    def _in_background(work, job: dict) -> None:
        def guarded():
            try:
                work(job)
            except Exception as exc:  # shown to the operator, never lost in a thread
                job["message"] = f"{type(exc).__name__}: {exc}"
                job["status"] = "error"
            finally:
                if job["status"] not in ACTIVE and job.get("grc"):
                    job["grc"].close()

        threading.Thread(target=guarded, daemon=True).start()

    def start(self, run_id: str, checks: list[str], targets: str, use_llm: bool, post: bool,
              max_steps: int, max_seconds: float, auto: bool = False) -> None:
        if not RUN_ID.fullmatch(run_id):
            raise RedError("The run ID must look like RUN-2026-001")
        if (self.runs_dir / run_id).exists():
            raise RedError(f"{run_id} already has saved evidence. Choose a new run ID.")
        unknown = sorted(set(checks) - set(CHECKS))
        if unknown:
            raise RedError(f"Unknown checks: {', '.join(unknown)}")
        job = self._begin(kind="run", run_id=run_id, status="planning")

        def plan(job):
            grc = job["grc"] = self._client()
            agent = job["agent"] = RedTeamAgent(
                run_id, executor=self._execute, llm=self._llm_factory() if use_llm else None,
                grc=grc if post else None, profiles=None if post else grc.fetch_profiles(),
                target_urls=parse_targets(targets), credentials=lab_credentials(),
                checks=checks or None, max_steps=max_steps, max_seconds=max_seconds)
            job["post"] = post
            pending = agent.start()
            job |= {"plan": pending.get("plan", []), "excluded": pending.get("excluded", []),
                    "planner": pending.get("planner")}
            if not job["plan"]:
                agent.reject("console", "empty plan")
                job["message"] = "The plan is empty: no check fits a target that has a URL."
                job["status"] = "rejected"
            elif auto:
                # Autonomous: approve the whole plan with no person. The lab allowlist,
                # budgets and stop button still apply; fixed checks still decide verdicts.
                job["approver"] = "autonomous-agent"
                job["status"] = "running"
                self._run_job(job, "autonomous-agent", [a["id"] for a in job["plan"]])
            else:
                job["status"] = "awaiting_approval"

        self._in_background(plan, job)

    def approve(self, approver: str, action_ids: list[str]) -> None:
        job = self._job or {}
        if not approver.strip():
            raise RedError("An approval needs a name")
        if not action_ids or not set(action_ids) <= {a["id"] for a in job.get("plan", [])}:
            raise RedError("Choose at least one action from the plan")
        job = self._move("awaiting_approval", "running")
        job["approver"] = approver.strip()
        self._in_background(lambda j: self._run_job(j, approver.strip(), action_ids), job)

    def _run_job(self, job: dict, approver: str, action_ids: list[str]) -> None:
        """Execute an approved plan, write evidence and reports, record the result.
        Used both by a person's approval and by the autonomous path."""
        result = job["agent"].approve(approver, action_ids)
        out_dir = self.runs_dir / job["run_id"]
        _write_evidence(job["agent"], job["grc"] if job["post"] else None, result, out_dir)
        try:
            write_reports(out_dir)
        except TraceabilityError as exc:  # the evidence is saved either way
            job["message"] = f"Reports not written, the traceability check failed: {exc}"
        job |= {"metrics": result.get("metrics", {}), "posts": result.get("posts", [])}
        job["status"] = result.get("status", "completed")

    def reject(self, approver: str) -> None:
        job = self._move("awaiting_approval", "rejected")
        job["agent"].reject(approver.strip() or "unknown", "rejected in the console")
        job["message"] = "Plan rejected. Nothing was run."
        job["grc"].close()

    def stop(self) -> None:
        job = self._move("running", "stopping")
        if job["kind"] != "run":
            job["status"] = "running"
            raise RedError("A retest can't be stopped")
        job["agent"].stop("stopped in the console")

    def retest(self, run_id: str, finding_ids: list[str]) -> None:
        path = self.folder(run_id)
        job = self._begin(kind="retest", run_id=run_id, status="running")

        def run(job):
            grc, out = self._client(), io.StringIO()
            job["grc"] = grc
            grc.fetch_profiles()
            code = cmd_retest(grc, path, finding_ids, self._execute, lab_credentials(), out)
            job["message"] = out.getvalue().strip()
            job["status"] = "completed" if code == 0 else "inconclusive"

        self._in_background(run, job)
