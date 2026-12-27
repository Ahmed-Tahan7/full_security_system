"""The full autonomous cycle, driven against an in-memory GRC + Blue.

No network, no docker, no Ollama: the attack and retest subprocesses and the
fix command are replaced by a fake runner, and GRC/Blue by a fake backend.
"""
import json

import pytest

from autonomous.orchestrator import ACTOR, Autonomous, OutOfScopeError, fix_for


class FakeBackend:
    """A tiny GRC + Blue. The retest subprocess flips CWE-89 to disproved."""

    def __init__(self):
        # f1 (CWE-89) will be fixed; f2 (CWE-347) has no coded fix and stays confirmed.
        self.findings = [
            {"finding_id": "f1", "version": 1, "exploit_status": "confirmed",
             "target_asset": "AST-002", "cwe_id": "CWE-89"},
            {"finding_id": "f2", "version": 1, "exploit_status": "confirmed",
             "target_asset": "AST-002", "cwe_id": "CWE-347"},
        ]
        self.risks = [
            {"id": 1, "asset_id": "AST-002", "stride_category": "Tampering",
             "risk_score": 20, "source_finding_ids": ["f1"]},
            {"id": 2, "asset_id": "AST-002", "stride_category": "Spoofing",
             "risk_score": 20, "source_finding_ids": ["f2"]},
        ]
        self.treatments = []
        self._tid = 0
        self.blue_decisions = []
        self.blue_sent = False
        self.recalculated = []
        self.incidents = [{
            "incident_id": "INC-1",
            "actions": [{"action_id": "a1", "kind": "block_ip", "status": "pending", "can_decide": True}],
        }]

    def http(self, method, url, *, token=None, body=None, timeout=20.0):
        path = url.split("8000", 1)[-1].split("8502", 1)[-1]
        # ---- GRC ----
        if path == "/api/v1/findings":
            return 200, self.findings
        if path == "/api/v1/risks":
            return 200, self.risks
        if path == "/api/v1/treatments" and method == "GET":
            return 200, self.treatments
        if path == "/api/v1/treatments" and method == "POST":
            self._tid += 1
            t = {"id": self._tid, "risk_id": body["risk_id"], "status": "proposed",
                 "strategy": body["strategy"], "owner": body["owner"]}
            self.treatments.append(t)
            return 201, t
        if path.endswith("/signoff"):
            tid = int(path.split("/")[-2])
            next(t for t in self.treatments if t["id"] == tid)["status"] = "signed"
            return 200, {"status": "signed"}
        if path.endswith("/close"):
            tid = int(path.split("/")[-2])
            next(t for t in self.treatments if t["id"] == tid)["status"] = "closed"
            return 200, {"status": "closed"}
        if path.startswith("/api/v1/risks/recalculate/"):
            self.recalculated.append(path.rsplit("/", 1)[-1])
            return 200, {}
        # ---- Blue ----
        if path == "/state":
            return 200, {"incidents": self.incidents}
        if path.startswith("/actions/") and path.endswith("/decide"):
            self.blue_decisions.append(body)
            return 200, {"status": "done"}
        if path == "/send":
            self.blue_sent = True
            return 200, {"lines": ["INC-1: sent"]}
        raise AssertionError(f"unexpected {method} {path}")


@pytest.fixture
def agent(tmp_path):
    back = FakeBackend()
    run_dir = tmp_path / "RUN-TEST"
    run_dir.mkdir()
    (run_dir / "findings.json").write_text(json.dumps(back.findings))

    def runner(args, *, cwd, log, env=None):
        if "retest" in args:            # the retest "fixes" CWE-89
            back.findings.append({"finding_id": "f1", "version": 2, "exploit_status": "disproved",
                                  "target_asset": "AST-002", "cwe_id": "CWE-89"})
        return 0, ""                    # attack + docker fix are no-ops here

    a = Autonomous(
        run_id="RUN-TEST", targets=["AST-002=http://127.0.0.1:3000"],
        tokens={"grc": "g", "red": "r", "blue": "b", "ciso": "c"},
        run_dir=run_dir, http=back.http, runner=runner,
        sleep=lambda s: None, clock=lambda: 0.0, log=lambda m: None,
    )
    return a, back


def test_full_cycle(agent):
    a, back = agent
    report = a.run()

    assert report["ok"] is True
    assert [s["step"] for s in report["steps"]][:3] == ["guardrail", "attack", "collect-findings"]

    # attack results read from the run dir
    assert report["attack"]["confirmed"] == 2
    assert report["attack"]["assets"] == ["AST-002"]

    # a treatment was proposed AND machine-signed for each affected risk
    assert len(report["treatments"]) == 2
    assert all(t["signed"] for t in report["treatments"])
    assert {t["status"] for t in back.treatments} >= {"signed", "closed"}

    # Blue auto-responded and sent to GRC
    assert report["blue"]["responses"][0]["kind"] == "block_ip"
    assert back.blue_decisions[0] == {"approve": True, "person": ACTOR, "password": ""}
    assert back.blue_sent is True

    # only the weakness with a coded fix was fixed; the other is reported as unfixable
    assert report["fixes"]["applied"][0]["cwes"] == ["CWE-89", "CWE-209"]
    assert report["fixes"]["no_fix_available"] == ["CWE-347"]

    # the risk recalculated, and ONLY the fully-disproved risk's treatment closed
    assert "AST-002" in back.recalculated
    closed = report["closed_treatments"]
    assert len(closed) == 1 and closed[0]["risk_id"] == 1


def test_fixed_checks_decide_not_the_model():
    # the agent never asks the model whether something is proven: it reads exploit_status
    assert fix_for("CWE-89").name == "parameterised Juice Shop login"
    assert fix_for("CWE-999") is None


def test_guardrail_blocks_targets_outside_the_lab(tmp_path):
    a = Autonomous(
        run_id="RUN-X", targets=["AST-009=http://example.com/"],
        tokens={"grc": "g", "red": "r", "blue": "b", "ciso": "c"},
        run_dir=tmp_path, http=lambda *x, **k: (200, {}),
        runner=lambda *x, **k: (0, ""), log=lambda m: None,
    )
    with pytest.raises(OutOfScopeError):
        a.guardrail()
    # and the full run records the abort instead of attacking
    report = a.run()
    assert report["ok"] is False
    assert report["steps"][0]["step"] == "guardrail" and report["steps"][0]["ok"] is False
    assert len(report["steps"]) == 1  # never reached the attack step
