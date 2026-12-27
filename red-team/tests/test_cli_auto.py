"""The --auto approve path: no prompt, approves the whole plan, actor is autonomous-agent."""
from pathlib import Path

from redteam import cli


class FakeAgent:
    run_id = "RUN-AUTO-TEST"

    def __init__(self):
        self.approved_with = None
        self.rejected = False

    def start(self):
        return {"status": "awaiting_approval", "planner": "rules",
                "plan": [{"id": "A1", "asset_id": "AST-002", "check": "sqli",
                          "base_url": "http://127.0.0.1:3000", "rationale": "login"}],
                "excluded": []}

    def approve(self, approver, ids):
        self.approved_with = (approver, ids)
        return {"status": "completed", "metrics": {"actions_executed": 1, "confirmed_findings": 1},
                "posts": []}

    def reject(self, approver, reason):
        self.rejected = True
        return {"status": "rejected"}


def _no_prompt(_msg):
    raise AssertionError("ask() must not be called in --auto mode")


def test_auto_approves_all_without_prompting(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_write_evidence", lambda *a, **k: None)
    monkeypatch.setattr(cli, "write_reports", lambda *a, **k: None)
    monkeypatch.setattr(cli, "wait_with_stop", lambda worker, agent, out: worker.join())

    agent = FakeAgent()
    out = open(tmp_path / "log.txt", "w", encoding="utf-8")
    rc = cli.cmd_run(agent, None, tmp_path, None, _no_prompt, out, auto=True)
    out.close()

    assert rc == 0
    assert agent.approved_with == ("autonomous-agent", "all")
    assert agent.rejected is False
    assert "autonomous" in Path(tmp_path / "log.txt").read_text(encoding="utf-8")


def test_auto_keeps_an_explicit_approver(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_write_evidence", lambda *a, **k: None)
    monkeypatch.setattr(cli, "write_reports", lambda *a, **k: None)
    monkeypatch.setattr(cli, "wait_with_stop", lambda worker, agent, out: worker.join())

    agent = FakeAgent()
    with open(tmp_path / "log.txt", "w", encoding="utf-8") as out:
        cli.cmd_run(agent, None, tmp_path, "night-shift", _no_prompt, out, auto=True)
    assert agent.approved_with == ("night-shift", "all")
