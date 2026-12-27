"""Operator CLI against the real GRC app (in-process), with Track B faked."""
import io
import json
import os
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from conftest import RED_TOKEN
from redteam.cli import load_dotenv, main, parse_targets
from redteam.transport.target_action import Observation

SCHEMA = json.loads((Path(__file__).resolve().parents[1] / "contracts" / "schemas" / "finding.schema.json").read_text())


@pytest.fixture(autouse=True)
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("GRC_RED_TOKEN", RED_TOKEN)
    monkeypatch.setenv("RED_GRC_LEDGER", str(tmp_path / "ledger" / "grc_ledger.json"))
    monkeypatch.setenv("RED_TARGET_URLS", "AST-002=http://127.0.0.1:3000")
    monkeypatch.delenv("LAB_EMAIL", raising=False)
    monkeypatch.delenv("LAB_PASSWORD", raising=False)


def _run(grc_app, argv, answers=(), executor=None):
    # Scope `run` to the classic three checks so plans stay deterministic in
    # tests (the full registry is covered in test_registry.py); callers that
    # pass their own --check are left as-is.
    if argv and argv[0] == "run" and "--check" not in argv:
        argv = argv + ["--check", "xss", "--check", "sqli", "--check", "idor"]
    out, replies = io.StringIO(), list(answers)
    code = main(argv, http=grc_app, executor=executor, ask=lambda prompt: replies.pop(0), out=out)
    return code, out.getvalue()


def _executor(calls):
    def ex(action):
        calls.append(action.request["check"])
        return Observation("ok", body={"confirmed": action.request["check"] == "sqli", "evidence_ref": "EV-1"})
    return ex


def test_profile_lists_ranked_and_excluded(grc_app):
    code, text = _run(grc_app, ["profile"])
    assert code == 0
    lines = text.splitlines()
    assert lines[1].startswith("AST-001") and "Critical" in lines[1]
    assert "AST-005  excluded" in text


def test_hello_is_the_sprint0_exit_gate(grc_app):
    code, text = _run(grc_app, ["hello", "--run-id", "RUN-2026-001"])
    assert code == 0, text
    assert "read 7 assets from GRC" in text
    assert "HTTP 201 accepted" in text


def test_run_approve_all_writes_evidence_and_posts(grc_app, tmp_path):
    calls = []
    code, text = _run(grc_app, ["run", "--run-id", "RUN-2026-050", "--no-llm", "--out", str(tmp_path)],
                      answers=["ahmed", "a"], executor=_executor(calls))
    assert code == 0, text
    assert calls == ["xss", "sqli", "idor"]  # AST-001 has no URL, so only AST-002 runs
    assert "GRC:" in text and "accepted" in text

    findings = json.loads((tmp_path / "findings.json").read_text())
    assert len(findings) == 1
    Draft202012Validator(SCHEMA).validate(findings[0])
    sarif = json.loads((tmp_path / "findings.sarif").read_text())
    assert sarif["runs"][0]["results"][0]["properties"]["finding_id"] == findings[0]["finding_id"]
    summary = json.loads((tmp_path / "summary.json").read_text())
    assert summary["approver"] == "ahmed" and summary["status"] == "completed"
    assert (tmp_path / "events.json").exists() and (tmp_path / "run_state.json").exists()


def test_evidence_version_matches_what_grc_stored(grc_app, tmp_path):
    code, _ = _run(grc_app, ["run", "--run-id", "RUN-2026-051", "--no-llm", "--out", str(tmp_path)],
                   answers=["ahmed", "A2"], executor=_executor([]))
    finding = json.loads((tmp_path / "findings.json").read_text())[0]
    assert finding["version"] == 1


def test_run_reject_runs_nothing(grc_app, tmp_path):
    calls = []
    code, text = _run(grc_app, ["run", "--run-id", "RUN-2026-052", "--no-llm", "--out", str(tmp_path)],
                      answers=["ahmed", "r"], executor=_executor(calls))
    assert code == 1 and calls == [] and "nothing was run" in text


def test_run_no_post_keeps_findings_local(grc_app, tmp_path):
    code, text = _run(grc_app, ["run", "--run-id", "RUN-2026-053", "--no-llm", "--no-post", "--out", str(tmp_path)],
                      answers=["ahmed", "a"], executor=_executor([]))
    assert code == 0 and "GRC:" not in text
    assert len(json.loads((tmp_path / "findings.json").read_text())) == 1


def test_bad_run_id_is_refused(grc_app):
    with pytest.raises(SystemExit):
        _run(grc_app, ["run", "--run-id", "run-1"])


def test_parse_targets():
    assert parse_targets("AST-002=http://127.0.0.1:3000, AST-001=http://127.0.0.1:8888") == {
        "AST-002": "http://127.0.0.1:3000", "AST-001": "http://127.0.0.1:8888"}
    assert parse_targets(["AST-004=http://127.0.0.1:8080"]) == {"AST-004": "http://127.0.0.1:8080"}


def test_dotenv_never_overrides_real_env(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("RT_A=from-file  # comment\nRT_B=from-file\n# RT_C=x\n")
    monkeypatch.setenv("RT_A", "from-env")
    monkeypatch.delenv("RT_B", raising=False)
    load_dotenv(tmp_path / ".env")
    assert os.environ["RT_A"] == "from-env" and os.environ["RT_B"] == "from-file"
    assert "RT_C" not in os.environ
    monkeypatch.delenv("RT_B")


def test_run_writes_both_reports(grc_app, tmp_path):
    code, _ = _run(grc_app, ["run", "--run-id", "RUN-2026-054", "--no-llm", "--out", str(tmp_path)],
                   answers=["ahmed", "a"], executor=_executor([]))
    assert code == 0
    assert "# Technical report — RUN-2026-054" in (tmp_path / "technical_report.md").read_text(encoding="utf-8")
    assert "Approved by ahmed" in (tmp_path / "executive_summary.md").read_text(encoding="utf-8")


def test_report_command_needs_no_grc_token(grc_app, tmp_path, monkeypatch):
    _run(grc_app, ["run", "--run-id", "RUN-2026-055", "--no-llm", "--out", str(tmp_path)],
         answers=["ahmed", "a"], executor=_executor([]))
    (tmp_path / "technical_report.md").unlink()
    monkeypatch.delenv("GRC_RED_TOKEN")
    out = io.StringIO()
    assert main(["report", str(tmp_path)], out=out) == 0
    assert (tmp_path / "technical_report.md").exists()


# ----------------------------------------------------------- V5 retest

def _first_run(grc_app, tmp_path, run_id="RUN-2026-070", extra=()):
    code, _ = _run(grc_app, ["run", "--run-id", run_id, "--no-llm", "--out", str(tmp_path), *extra],
                   answers=["ahmed", "a"], executor=_executor([]))
    assert code == 0
    return json.loads((tmp_path / "findings.json").read_text())[0]


def _retest(grc_app, tmp_path, executor):
    out = io.StringIO()
    code = main(["retest", str(tmp_path)], http=grc_app, executor=executor, out=out)
    return code, out.getvalue()


def _fixed(action):
    return Observation("ok", body={"confirmed": False})


def test_retest_fixed_reposts_disproved_in_a_new_process(grc_app, tmp_path):
    finding = _first_run(grc_app, tmp_path)
    reran = []
    code, text = _retest(grc_app, tmp_path, lambda a: reran.append(a) or _fixed(a))
    assert code == 0, text
    assert "fixed -> GRC accepted v2" in text
    assert [(a.target_asset, a.request["check"], a.exercise_run_id) for a in reran] == [
        ("AST-002", "sqli", "RUN-2026-070")]  # the exact action that found it
    records = json.loads((tmp_path / "retests.json").read_text())
    assert records[0]["finding_id"] == finding["finding_id"] and records[0]["outcome"] == "fixed"
    assert "## Retests" in (tmp_path / "technical_report.md").read_text(encoding="utf-8")
    assert "1 fixed" in (tmp_path / "executive_summary.md").read_text(encoding="utf-8")


def test_retest_still_vulnerable_posts_nothing(grc_app, tmp_path):
    _first_run(grc_app, tmp_path, "RUN-2026-071")
    code, text = _retest(grc_app, tmp_path, lambda a: Observation("ok", body={"confirmed": True}))
    assert code == 0 and "still_vulnerable" in text and "GRC accepted" not in text


@pytest.mark.parametrize("executor", [
    lambda a: Observation("error", error="lab timeout"),
    lambda a: (_ for _ in ()).throw(RuntimeError("playwright crashed")),
])
def test_retest_error_is_inconclusive_never_disproved(grc_app, tmp_path, executor):
    _first_run(grc_app, tmp_path, "RUN-2026-072")
    code, text = _retest(grc_app, tmp_path, executor)
    assert code == 1 and "inconclusive" in text and "GRC accepted" not in text


def test_retest_of_a_run_never_posted_is_inconclusive(grc_app, tmp_path):
    _first_run(grc_app, tmp_path, "RUN-2026-073", extra=("--no-post",))
    code, text = _retest(grc_app, tmp_path, _fixed)
    assert code == 1 and "no stored version in GRC" in text


def test_second_retest_history_accumulates(grc_app, tmp_path):
    _first_run(grc_app, tmp_path, "RUN-2026-074")
    _retest(grc_app, tmp_path, lambda a: Observation("ok", body={"confirmed": True}))
    _retest(grc_app, tmp_path, _fixed)
    outcomes = [r["outcome"] for r in json.loads((tmp_path / "retests.json").read_text())]
    assert outcomes == ["still_vulnerable", "fixed"]


# ----------------------------------------------------------- Ctrl+C

def test_ctrl_c_stops_the_agent_and_keeps_waiting():
    from redteam.cli import wait_with_stop

    class Worker:
        def __init__(self):
            self.joins = 0

        def is_alive(self):
            return self.joins < 3

        def join(self, timeout):
            self.joins += 1
            if self.joins == 1:
                raise KeyboardInterrupt

    class Agent:
        reasons = []

        def stop(self, reason):
            self.reasons.append(reason)

    out, agent, worker = io.StringIO(), Agent(), Worker()
    wait_with_stop(worker, agent, out)
    assert agent.reasons == ["operator pressed Ctrl+C"]
    assert worker.joins == 3  # kept waiting until the run finished and wrote evidence
    assert "stopping after the current action" in out.getvalue()
