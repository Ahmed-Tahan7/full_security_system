"""The autonomous orchestrator. See autonomous/__init__.py for the guardrails.

Flow (one command, no human in the loop):
  1. guardrail  every target is checked against the lab allowlist; abort if not
  2. attack     Red plans and runs the attacks (auto-approved) and posts findings to GRC
  3. treatments GRC proposes + machine-signs a treatment for each affected risk
  4. respond    Blue auto-decides its response actions, then sends incidents to GRC
  5. secure     for weaknesses we have a coded fix for, apply the fix
  6. retest     Red re-runs the confirmed findings; fixed ones are reposted as disproved
  7. close      a treatment is closed only when ALL its risk's findings are disproved
A machine readable report is returned and written to the run directory.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

ROOT = Path(__file__).resolve().parent.parent
RED = ROOT / "red-team"
if str(RED) not in sys.path:
    sys.path.insert(0, str(RED))
from redteam.transport.allowlist import OutOfScopeError, check_allowed  # noqa: E402  single source of truth

ACTOR = "autonomous-agent"


# ---------------------------------------------------------------- fixes we can apply
@dataclass(frozen=True)
class Fix:
    """A code fix the agent may apply to the lab on its own. Only weaknesses
    listed here get an automatic fix; everything else gets a treatment but no
    code change."""

    name: str
    cwes: tuple[str, ...]
    cmd: tuple[str, ...]


FIXES: tuple[Fix, ...] = (
    Fix(
        name="parameterised Juice Shop login",
        cwes=("CWE-89", "CWE-209"),  # the SQL injection and the stack trace share the login code
        cmd=("docker", "compose", "-f", "docker-compose.yml", "-f", "docker-compose.fixed.yml",
             "up", "-d", "--build", "--no-deps", "juice-shop"),
    ),
)


def fix_for(cwe: str) -> Optional[Fix]:
    return next((f for f in FIXES if cwe in f.cwes), None)


# ---------------------------------------------------------------- small helpers
def http_request(method: str, url: str, *, token: Optional[str] = None,
                 body: Optional[dict] = None, timeout: float = 20.0) -> tuple[int, object]:
    """Minimal JSON HTTP, stdlib only. Returns (status_code, parsed_body)."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 localhost only
            text = resp.read().decode()
            return resp.status, (json.loads(text) if text else None)
    except urllib.error.HTTPError as exc:
        text = exc.read().decode()
        try:
            return exc.code, json.loads(text)
        except json.JSONDecodeError:
            return exc.code, text
    except urllib.error.URLError as exc:
        return 0, str(exc)


def run_cmd(args, *, cwd: str, log: Callable[[str], None], env: Optional[dict] = None) -> tuple[int, str]:
    log("$ " + " ".join(args))
    proc = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True)  # noqa: S603
    if proc.stdout:
        log(proc.stdout.rstrip())
    if proc.returncode != 0 and proc.stderr:
        log(proc.stderr.rstrip())
    return proc.returncode, proc.stdout


# ---------------------------------------------------------------- the orchestrator
class Autonomous:
    def __init__(
        self,
        *,
        run_id: str,
        targets: list[str],
        tokens: dict[str, str],
        grc_url: str = "http://127.0.0.1:8000",
        blue_url: str = "http://127.0.0.1:8502",
        planner: str = "llm",
        apply_fixes: bool = True,
        max_steps: int = 32,
        max_seconds: float = 600.0,
        wait_blue: float = 60.0,
        python: str = sys.executable,
        run_dir: Optional[Path] = None,
        http: Callable = http_request,
        runner: Callable = run_cmd,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        log: Callable[[str], None] = print,
    ) -> None:
        self.run_id = run_id
        self.targets = targets
        self.tokens = tokens
        self.grc_url = grc_url.rstrip("/")
        self.blue_url = blue_url.rstrip("/")
        self.planner = planner
        self.apply_fixes = apply_fixes
        self.max_steps = max_steps
        self.max_seconds = max_seconds
        self.wait_blue = wait_blue
        self.python = python
        self.run_dir = run_dir or (RED / "runs" / run_id)
        self.http = http
        self.runner = runner
        self.sleep = sleep
        self.clock = clock
        self.log = log
        self.affected: set[str] = set()
        self.confirmed_cwes: set[str] = set()
        self.report: dict = {"run_id": run_id, "actor": ACTOR, "planner": planner, "steps": []}

    # -- logging / http wrappers -------------------------------------------------
    def _log(self, msg: str) -> None:
        self.log(f"[auto] {msg}")

    def _subenv(self) -> dict:
        env = dict(os.environ)
        env["GRC_BASE_URL"] = self.grc_url
        if self.tokens.get("red"):
            env["GRC_RED_TOKEN"] = self.tokens["red"]
        return env

    def _grc(self, method: str, path: str, *, role: str = "grc", body: Optional[dict] = None):
        return self.http(method, self.grc_url + path, token=self.tokens.get(role), body=body)

    def _blue(self, method: str, path: str, *, body: Optional[dict] = None):
        return self.http(method, self.blue_url + path, token=self.tokens.get("blue"), body=body)

    def _finding_status(self) -> dict[str, str]:
        """finding_id -> exploit_status of its latest version, from GRC."""
        code, rows = self._grc("GET", "/api/v1/findings")
        latest: dict[str, tuple[int, str]] = {}
        if code == 200 and isinstance(rows, list):
            for f in rows:
                fid, ver = f["finding_id"], f.get("version", 1)
                if fid not in latest or ver >= latest[fid][0]:
                    latest[fid] = (ver, f.get("exploit_status", ""))
        return {fid: status for fid, (_, status) in latest.items()}

    # -- steps -------------------------------------------------------------------
    def guardrail(self) -> None:
        checked = []
        for spec in self.targets:
            url = spec.split("=", 1)[1] if "=" in spec else spec
            check_allowed(url)  # raises OutOfScopeError -> aborts the whole run
            checked.append(url)
        for name, url in (("GRC", self.grc_url), ("Blue", self.blue_url)):
            check_allowed(url)
        self._log(f"guardrail: {len(checked)} target(s) inside the lab allowlist")

    def attack(self) -> None:
        cmd = [self.python, "-m", "redteam.cli", "run", "--run-id", self.run_id, "--auto",
               "--max-steps", str(self.max_steps), "--max-seconds", str(self.max_seconds)]
        if self.planner == "rules":
            cmd.append("--no-llm")
        for t in self.targets:
            cmd += ["--target", t]
        rc, _ = self.runner(cmd, cwd=str(RED), log=self._log, env=self._subenv())
        if rc != 0:
            raise RuntimeError(f"Red attack run exited {rc}")

    def collect_findings(self) -> None:
        path = self.run_dir / "findings.json"
        findings = json.loads(path.read_text()) if path.exists() else []
        confirmed = [f for f in findings if f.get("exploit_status") == "confirmed"]
        self.affected = {f["target_asset"] for f in confirmed}
        self.confirmed_cwes = {f["cwe_id"] for f in confirmed}
        self.report["attack"] = {
            "confirmed": len(confirmed),
            "assets": sorted(self.affected),
            "cwes": sorted(self.confirmed_cwes),
        }
        self._log(f"attack proved {len(confirmed)} finding(s) on {sorted(self.affected)}")

    def grc_treatments(self) -> None:
        _, risks = self._grc("GET", "/api/v1/risks")
        _, existing = self._grc("GET", "/api/v1/treatments")
        open_risk_ids = {t["risk_id"] for t in (existing or []) if t.get("status") != "closed"}
        status = self._finding_status()
        proposed = []
        for r in risks or []:
            if r["asset_id"] not in self.affected or r["id"] in open_risk_ids:
                continue
            if not any(status.get(fid) == "confirmed" for fid in r.get("source_finding_ids", [])):
                continue
            code, body = self._grc("POST", "/api/v1/treatments", role="grc", body={
                "risk_id": r["id"], "strategy": "mitigate", "owner": ACTOR,
                "justification": (f"Auto-proposed from {self.run_id}: {r['stride_category']} on "
                                  f"{r['asset_id']} (risk score {r['risk_score']})."),
            })
            if code != 201:
                self._log(f"could not propose treatment for risk {r['id']}: {code} {body}")
                continue
            tid = body["id"]
            sc, sb = self._grc("POST", f"/api/v1/treatments/{tid}/signoff", role="ciso", body={
                "ciso_name": ACTOR,
                "rationale": "Machine-signed in autonomous mode (separation of duties deliberately waived).",
            })
            proposed.append({"treatment_id": tid, "risk_id": r["id"], "asset": r["asset_id"],
                             "category": r["stride_category"], "signed": sc == 200})
        self.report["treatments"] = proposed
        self._log(f"GRC: proposed and signed {len(proposed)} treatment(s)")

    def blue_respond(self) -> None:
        deadline = self.clock() + self.wait_blue
        incidents: list = []
        while True:
            code, state = self._blue("GET", "/state")
            incidents = state.get("incidents", []) if code == 200 and isinstance(state, dict) else []
            if incidents or self.clock() >= deadline:
                break
            self.sleep(3)
        decided = []
        for inc in incidents:
            for a in inc.get("actions", []):
                if not a.get("can_decide"):
                    continue
                code, res = self._blue("POST", f"/actions/{a['action_id']}/decide",
                                       body={"approve": True, "person": ACTOR, "password": ""})
                decided.append({"incident": inc["incident_id"], "action": a["action_id"],
                                "kind": a.get("kind"),
                                "status": res.get("status") if isinstance(res, dict) else code})
        code, sent = self._blue("POST", "/send")
        self.report["blue"] = {"incidents": len(incidents), "responses": decided,
                               "sent_ok": code == 200}
        self._log(f"Blue: {len(incidents)} incident(s), {len(decided)} response(s) taken, "
                  f"sent to GRC: {code == 200}")

    def secure(self) -> None:
        applied, done = [], set()
        for cwe in sorted(self.confirmed_cwes):
            fx = fix_for(cwe)
            if fx is None or fx.name in done:
                continue
            rc, _ = self.runner(list(fx.cmd), cwd=str(ROOT), log=self._log)
            applied.append({"fix": fx.name, "cwes": list(fx.cwes), "ok": rc == 0})
            done.add(fx.name)
        unfixable = sorted(c for c in self.confirmed_cwes if fix_for(c) is None)
        self.report["fixes"] = {"applied": applied, "no_fix_available": unfixable}
        self._log(f"secure: applied {len(applied)} fix(es); {len(unfixable)} weakness(es) have no coded fix")

    def retest(self) -> None:
        rc, out = self.runner([self.python, "-m", "redteam.cli", "retest", f"runs/{self.run_id}"],
                              cwd=str(RED), log=self._log, env=self._subenv())
        self.report["retest"] = {"ok": rc == 0}

    def close_treatments(self) -> None:
        for asset in self.affected:
            self._grc("POST", f"/api/v1/risks/recalculate/{asset}", role="grc", body={})
        status = self._finding_status()
        _, risk_rows = self._grc("GET", "/api/v1/risks")
        risks = {r["id"]: r for r in (risk_rows or [])}
        _, treatments = self._grc("GET", "/api/v1/treatments")
        closed = []
        for t in treatments or []:
            if t.get("status") == "closed":
                continue
            r = risks.get(t["risk_id"])
            if not r:
                continue
            if all(status.get(fid) != "confirmed" for fid in r.get("source_finding_ids", [])):
                code, _ = self._grc("POST", f"/api/v1/treatments/{t['id']}/close", role="grc",
                                    body={"reviewer": ACTOR, "evidence_ref": f"retest {self.run_id}"})
                if code == 200:
                    closed.append({"treatment_id": t["id"], "risk_id": t["risk_id"], "asset": r["asset_id"]})
        self.report["closed_treatments"] = closed
        self._log(f"close: {len(closed)} treatment(s) closed (all findings disproved)")

    # -- orchestration -----------------------------------------------------------
    def _step(self, name: str, fn: Callable) -> bool:
        """Run one step; record and log the outcome. Returns True on success."""
        self._log(f"--- {name} ---")
        try:
            fn()
            self.report["steps"].append({"step": name, "ok": True})
            return True
        except Exception as exc:  # noqa: BLE001
            self.report["steps"].append({"step": name, "ok": False, "error": f"{type(exc).__name__}: {exc}"})
            self._log(f"{name} FAILED: {exc}")
            return False

    def run(self) -> dict:
        # The first three steps are critical: a failure there (e.g. a target
        # outside the lab) aborts the run before any attack or governance action.
        for name, fn in (("guardrail", self.guardrail), ("attack", self.attack),
                         ("collect-findings", self.collect_findings)):
            if not self._step(name, fn):
                return self._finalize()
        self._step("grc-treatments", self.grc_treatments)
        self._step("blue-respond", self.blue_respond)
        if self.apply_fixes:
            self._step("secure", self.secure)
            self._step("retest", self.retest)
            self._step("close-treatments", self.close_treatments)
        return self._finalize()

    def _finalize(self) -> dict:
        self.report["ok"] = all(s["ok"] for s in self.report["steps"])
        try:
            self.run_dir.mkdir(parents=True, exist_ok=True)
            (self.run_dir / "autonomous.json").write_text(json.dumps(self.report, indent=2))
        except OSError:
            pass
        return self.report
