"""A2: priority ordering and run state (sessions, seen payloads, chains)."""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from redteam.agent.priority import applicable_domains, rank_targets
from redteam.agent.state import RunState, SessionKey, fingerprint
from redteam.report.finding import build_finding
from redteam.report.json_exporter import to_grc_json
from redteam.transport.target_action import ActionKind, Observation, TargetAction

CONTRACTS = Path(__file__).resolve().parents[1] / "contracts"
PROFILES = {p["asset_id"]: p for p in json.loads((CONTRACTS / "mock" / "valid" / "asset_profiles.json").read_text())}
VALIDATOR = Draft202012Validator(json.loads((CONTRACTS / "schemas" / "finding.schema.json").read_text()))
RUN = "RUN-2026-001"


# ----------------------------------------------------------- priority

def test_only_red_domain_assets_are_queued():
    queue, excluded = rank_targets(PROFILES)
    assert [i.asset_id for i in queue] == ["AST-001", "AST-002", "AST-004"]
    assert {e.asset_id for e in excluded} == {"AST-003", "AST-005", "AST-006", "AST-007"}
    assert all("outside Red's four domains" in e.reason for e in excluded)


def test_critical_beats_high_even_with_max_surfaces_on_high():
    queue, _ = rank_targets(PROFILES, surfaces={"AST-002": 50})
    assert queue[0].asset_id == "AST-001"


def test_fully_tested_asset_drops_behind_untested():
    queue, _ = rank_targets(PROFILES, tested_domains={"AST-001": {"mobile_api", "business_logic"}})
    assert queue[0].asset_id == "AST-002"


def test_shorter_mtd_ranks_higher_at_same_tier():
    profiles = {
        "AST-010": {**PROFILES["AST-002"], "asset_id": "AST-010", "mtd_minutes": 60},
        "AST-011": {**PROFILES["AST-002"], "asset_id": "AST-011", "mtd_minutes": 1440},
    }
    queue, _ = rank_targets(profiles)
    assert [i.asset_id for i in queue] == ["AST-010", "AST-011"]


def test_item_explains_itself_and_lists_untested_domains_first():
    queue, _ = rank_targets(PROFILES, tested_domains={"AST-002": {"web"}})
    item = next(i for i in queue if i.asset_id == "AST-002")
    assert set(item.components) == {"criticality", "urgency", "surfaces", "coverage"}
    assert item.domains == ["business_logic", "web"]
    assert item.targetable is False  # ip_or_url not provisioned in the register yet


@pytest.mark.parametrize("asset_type,expected", [
    ("API (backend)", {"mobile_api", "business_logic"}),
    ("Web application", {"web", "business_logic"}),
    ("AI / LLM chatbot", {"llm_ml"}),
    ("Domain controller", set()),
])
def test_applicable_domains(asset_type, expected):
    assert applicable_domains(asset_type) == expected


# ----------------------------------------------------------- sessions

def test_session_key_tuple_and_namedtuple_are_the_same_session():
    run = RunState(RUN)
    run.sessions.get(("AST-002", "alice", RUN)).tokens["jwt"] = "eyJsecret"
    assert run.sessions.get(SessionKey("AST-002", "alice", RUN)).tokens["jwt"] == "eyJsecret"


def test_session_snapshot_never_contains_raw_secrets():
    run = RunState(RUN)
    s = run.sessions.get(("AST-002", "alice", RUN))
    s.tokens["jwt"], s.cookies["sid"], s.csrf["form"] = "eyJsecret", "cookie-secret", "csrf-secret"
    text = json.dumps(run.sessions.snapshot())
    for secret in ("eyJsecret", "cookie-secret", "csrf-secret"):
        assert secret not in text
    assert fingerprint("eyJsecret") in text


# ----------------------------------------------------------- seen payloads

def test_failed_payload_is_skipped_but_confirmed_is_not():
    run = RunState(RUN)
    run.seen.record("AST-002", "search.q", "' OR 1=1--", "failed")
    run.seen.record("AST-002", "search.q", "<img src=x>", "confirmed")
    assert run.seen.should_skip("AST-002", "search.q", "' OR 1=1--")
    assert not run.seen.should_skip("AST-002", "search.q", "<img src=x>")
    assert not run.seen.should_skip("AST-002", "login.email", "' OR 1=1--")  # other sink


def test_planner_view_has_no_raw_payloads():
    run = RunState(RUN)
    run.seen.record("AST-002", "search.q", "' OR 1=1--", "failed")
    view = run.seen.for_planner("AST-002")
    assert view == [{"hash": view[0]["hash"], "sink": "search.q", "outcome": "failed"}]
    assert run.seen.for_planner("AST-001") == []


# ----------------------------------------------------------- chains

def _action(check, **extra):
    return TargetAction(kind=ActionKind.VERIFY_CHECK, target_asset="AST-002",
                        exercise_run_id=RUN, session_key=("AST-002", "anon", RUN),
                        request={"check": check, "base_url": "http://127.0.0.1:3000", **extra})


def _two_step_chain(run):
    c = run.chain("CH-1")
    c.add_step("web_session", "SQLi login bypass", _action("sqli"), True,
               state={"session": "anonymous"}, observation=Observation("ok", body={"confirmed": True}))
    c.add_step("business_logic", "IDOR on basket", _action("idor"), True,
               state={"session": "admin"}, observation=Observation("ok", body={"confirmed": True}))
    return c


def test_cannot_continue_past_unverified_step():
    c = RunState(RUN).chain("CH-1")
    c.add_step("web", "probe", _action("sqli"), verified=False)
    with pytest.raises(ValueError, match="did not verify"):
        c.add_step("business_logic", "pivot", _action("idor"), verified=True)


def test_replay_runs_the_exact_stored_action():
    c = _two_step_chain(RunState(RUN))
    ran = []
    obs = c.replay(2, lambda a: ran.append(a) or Observation("ok", body={"confirmed": True}))
    assert ran == [c.steps[1].target_action] and obs.body["confirmed"]


def test_chain_feeds_a_schema_valid_finding():
    c = _two_step_chain(RunState(RUN))
    f = build_finding("sqli", "AST-002", RUN,
                      {"confirmed": True, "evidence_ref": "EV-1", "chain_steps": c.to_chain_steps()})
    payload = to_grc_json(f)
    VALIDATOR.validate(payload)
    assert payload["chain_steps"][1]["state"] == {"session": "admin"}


def test_run_state_save_load_roundtrip_without_secrets(tmp_path):
    run = RunState(RUN)
    c = run.chain("CH-1")
    c.add_step("web", "login", _action("ssrf", email="a@b.c", password="hunter2",
                                       headers={"Authorization": "Bearer eyJsecret"}), True)
    run.sessions.get(("AST-002", "alice", RUN)).tokens["jwt"] = "eyJsecret"
    run.seen.record("AST-002", "q", "x", "failed")
    path = tmp_path / "run.json"
    run.save(path)

    text = path.read_text()
    assert "hunter2" not in text and "eyJsecret" not in text

    loaded = RunState.load(path)
    step = loaded.chains["CH-1"].steps[0]
    assert step.target_action.kind is ActionKind.VERIFY_CHECK
    assert step.target_action.session_key == ("AST-002", "anon", RUN)
    assert loaded.seen.should_skip("AST-002", "q", "x")
