"""
A1 agent loop: approval gate, stop control, budgets, plan validation,
anti-hallucination (the model never sets a verdict), evidence links, and an
end-to-end run that posts to the real GRC app. Track B is faked: the executor
is a function, so no lab is needed.
"""
import json
import threading
from pathlib import Path

import pytest

from conftest import RED_TOKEN
from redteam.agent.graph import RedTeamAgent, make_run_id
from redteam.integration.grc_client import GRCClient
from redteam.transport.allowlist import OutOfScopeError
from redteam.transport.target_action import Observation

RUN = "RUN-2026-042"
PROFILES = {p["asset_id"]: p for p in json.loads(
    (Path(__file__).resolve().parents[1] / "contracts" / "mock" / "valid" / "asset_profiles.json").read_text())}
URLS = {"AST-001": "http://127.0.0.1:8888", "AST-002": "http://127.0.0.1:3000"}


class FakeExecutor:
    """Stands in for Track B's execute(). `confirm` = checks that pass."""

    def __init__(self, confirm=("sqli",), on_call=None):
        self.confirm, self.on_call, self.calls = set(confirm), on_call, []

    def __call__(self, action):
        self.calls.append(action)
        if self.on_call:
            self.on_call(action)
        check = action.request["check"]
        return Observation("ok", body={"confirmed": check in self.confirm, "evidence_ref": f"EV-{check}"})


class ScriptedLLM:
    def __init__(self, *replies):
        self.replies, self.prompts = list(replies), []

    def complete(self, prompt):
        self.prompts.append(prompt)
        r = self.replies.pop(0) if self.replies else '{"note": "ok"}'
        if isinstance(r, Exception):
            raise r
        return r if isinstance(r, str) else json.dumps(r)


def _agent(executor=None, **kw):
    kw.setdefault("profiles", PROFILES)
    kw.setdefault("target_urls", URLS)
    # Pin the classic four checks so plans stay deterministic; the full
    # registry is exercised in test_registry.py and the live lab run.
    kw.setdefault("checks", ["xss", "sqli", "idor", "ssrf"])
    return RedTeamAgent(RUN, executor=executor or FakeExecutor(), **kw)


def _types(result, t):
    return [e for e in result["events"] if e["type"] == t]


# ----------------------------------------------------------- approval gate

def test_nothing_runs_before_a_human_approves():
    ex = FakeExecutor()
    pending = _agent(ex).start()
    assert pending["status"] == "awaiting_approval"
    assert [(a["asset_id"], a["check"]) for a in pending["plan"]] == [
        ("AST-001", "idor"), ("AST-002", "xss"), ("AST-002", "sqli"), ("AST-002", "idor")]
    assert ex.calls == []


def test_approve_subset_runs_only_that_subset():
    ex = FakeExecutor()
    agent = _agent(ex)
    agent.start()
    result = agent.approve("ahmed", ["A3"])
    assert [(a.target_asset, a.request["check"]) for a in ex.calls] == [("AST-002", "sqli")]
    assert result["status"] == "completed"
    assert _types(result, "approval")[0]["approver"] == "ahmed"


def test_reject_runs_nothing():
    ex = FakeExecutor()
    agent = _agent(ex)
    agent.start()
    result = agent.reject("ahmed", "wrong window")
    assert result["status"] == "rejected" and ex.calls == []


def test_approval_needs_a_name():
    agent = _agent()
    agent.start()
    with pytest.raises(ValueError, match="approver"):
        agent.approve("")


def test_cannot_approve_twice():
    agent = _agent()
    agent.start()
    agent.approve("ahmed")
    with pytest.raises(RuntimeError, match="not waiting"):
        agent.approve("ahmed")


# ----------------------------------------------------------- stop + budgets

def test_manual_stop_mid_run_halts_before_next_action():
    agent = None
    ex = FakeExecutor(on_call=lambda a: agent.stop("operator pressed stop"))
    agent = _agent(ex)
    agent.start()
    result = agent.approve("ahmed")
    assert len(ex.calls) == 1
    assert result["status"] == "stopped"
    assert _types(result, "halt")[0]["reason"] == "operator pressed stop"


def test_stop_from_another_thread():
    gate, release = threading.Event(), threading.Event()

    def slow(action):
        gate.set()
        release.wait(5)

    agent = _agent(FakeExecutor(on_call=slow))
    agent.start()
    out = {}
    t = threading.Thread(target=lambda: out.update(agent.approve("ahmed")))
    t.start()
    gate.wait(5)
    agent.stop()
    release.set()
    t.join(10)
    assert out["status"] == "stopped" and out["metrics"]["actions_executed"] == 1


def test_step_budget_caps_the_plan():
    pending = _agent(max_steps=2).start()
    assert len(pending["plan"]) == 2


def test_time_budget_halts_the_loop():
    now = [0.0]
    ex = FakeExecutor(on_call=lambda a: now.__setitem__(0, now[0] + 100))
    agent = _agent(ex, max_seconds=150, clock=lambda: now[0])
    agent.start()
    result = agent.approve("ahmed")
    assert result["status"] == "budget_exhausted"
    assert len(ex.calls) == 2  # t=100 still under 150, t=200 is over


# ----------------------------------------------------------- plan validation

def test_model_plan_is_validated_item_by_item():
    llm = ScriptedLLM({"actions": [
        {"asset_id": "AST-002", "check": "sqli", "rationale": "login form"},
        {"asset_id": "AST-005", "check": "sqli"},        # domain controller: not queued
        {"asset_id": "AST-002", "check": "rce"},         # not an available check
        {"asset_id": "AST-001", "check": "xss"},         # web check on an API asset
        {"asset_id": "AST-002", "check": "sqli"},        # duplicate
        {"asset_id": "AST-002", "check": "ssrf"},        # no credentials given
    ]})
    pending = _agent(llm=llm).start()
    assert pending["planner"] == "model"
    assert [(a["asset_id"], a["check"]) for a in pending["plan"]] == [("AST-002", "sqli")]
    assert "available_checks" in llm.prompts[0]  # the model was told what it may use


def test_model_rejections_are_logged_with_reasons():
    llm = ScriptedLLM({"actions": [{"asset_id": "AST-002", "check": "sqli"},
                                   {"asset_id": "AST-005", "check": "sqli"}]})
    agent = _agent(llm=llm)
    agent.start()
    reasons = [e["reason"] for e in agent.state["events"] if e["type"] == "plan_item_rejected"]
    assert "asset not in the ranked queue" in reasons


@pytest.mark.parametrize("reply", ["not json at all", '{"actions": []}', RuntimeError("ollama down")])
def test_unusable_model_falls_back_to_deterministic_plan(reply):
    pending = _agent(llm=ScriptedLLM(reply)).start()
    assert pending["planner"] == "deterministic_fallback"
    assert len(pending["plan"]) == 4


def test_out_of_scope_url_never_reaches_the_executor():
    ex = FakeExecutor()
    agent = _agent(ex, target_urls={"AST-002": "http://example.com"})
    pending = agent.start()
    assert all(a["asset_id"] != "AST-002" for a in pending["plan"])
    reasons = [e["reason"] for e in agent.state["events"] if e["type"] == "plan_item_rejected"]
    assert any(r.startswith("out of scope") for r in reasons)


def test_transport_guardrail_error_is_recorded_and_run_continues():
    def ex(action):
        if action.request["check"] == "xss":
            raise OutOfScopeError("redirected off-lab")
        return Observation("ok", body={"confirmed": False})

    agent = _agent(ex)
    agent.start()
    result = agent.approve("ahmed")
    obs = _types(result, "observation")
    assert len(obs) == 4
    assert any("out of scope" in (o["error"] or "") for o in obs)
    assert result["status"] == "completed"


def test_url_override_cannot_add_assets_grc_does_not_have():
    pending = _agent(target_urls={"AST-099": "http://127.0.0.1:9999", **URLS}).start()
    assert all(a["asset_id"] != "AST-099" for a in pending["plan"])


# ----------------------------------------------------------- anti-hallucination

def test_model_cannot_confirm_what_the_check_did_not():
    llm = ScriptedLLM({"actions": [{"asset_id": "AST-002", "check": "xss"}]},
                      {"note": "CONFIRMED critical XSS, definitely exploitable", "verdict": "confirmed"})
    agent = _agent(FakeExecutor(confirm=()), llm=llm)
    agent.start()
    result = agent.approve("ahmed")
    interp = _types(result, "interpretation")[0]
    assert interp["verdict"] == "not_confirmed"
    assert interp["verdict_source"] == "deterministic_check"
    assert result["findings"] == []
    assert result["inconclusive"][0]["verdict"] == "not_confirmed"


def test_every_claim_links_to_its_observation_event():
    agent = _agent()
    agent.start()
    result = agent.approve("ahmed")
    obs_ids = {e["id"] for e in _types(result, "observation")}
    for interp in _types(result, "interpretation"):
        assert set(interp["evidence_event_ids"]) <= obs_ids
    assert result["findings"][0]["evidence_event_id"] in obs_ids


def test_every_action_carries_the_run_id():
    ex = FakeExecutor()
    agent = _agent(ex)
    agent.start()
    agent.approve("ahmed")
    assert {a.exercise_run_id for a in ex.calls} == {RUN}


def test_failed_check_is_not_replanned_in_the_same_run():
    agent = _agent(FakeExecutor(confirm=()))
    agent.start()
    agent.approve("ahmed")
    plan, rejected = agent._validate_plan(None, agent.state["queue"])
    assert plan == []
    assert {r["reason"] for r in rejected} >= {"already failed in this run"}


def test_metrics_report_execution_time():
    now = [0.0]
    ex = FakeExecutor(on_call=lambda a: now.__setitem__(0, now[0] + 2))
    agent = _agent(ex, clock=lambda: now[0])
    agent.start()
    m = agent.approve("ahmed")["metrics"]
    assert m["actions_executed"] == 4 and m["action_seconds"] == 8.0 and m["confirmed_findings"] == 1


def test_make_run_id():
    assert make_run_id(2026, 7) == "RUN-2026-007"
    with pytest.raises(ValueError):
        make_run_id(2026, 1000)


# ----------------------------------------------------------- end to end with real GRC

def test_end_to_end_recon_from_grc_and_post_confirmed_finding(grc_app):
    grc = GRCClient(token=RED_TOKEN, http=grc_app)
    agent = RedTeamAgent(RUN, executor=FakeExecutor(confirm=("sqli",)), grc=grc, target_urls=URLS)
    pending = agent.start()
    assert pending["plan"][0]["asset_id"] == "AST-001"  # Critical first, from GRC's register
    result = agent.approve("ahmed")
    assert [p["status"] for p in result["posts"]] == ["accepted"]
    assert result["posts"][0]["http_status"] == 201
