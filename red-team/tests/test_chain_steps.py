"""
Shared B->A chain test: real ChainTracker output -> build_finding ->
to_grc_json -> finding.schema.json. If Track B's labels or shape drift,
this fails before V3 does. No lab needed (steps are built directly).
"""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from redteam.report.chain_steps import normalize_chain_steps, normalize_domain
from redteam.report.finding import build_finding
from redteam.report.json_exporter import to_grc_json
from redteam.report.sarif_exporter import to_sarif
from redteam.verify.chain_tracker import ChainTracker

SCHEMA = json.loads(
    (Path(__file__).resolve().parents[1] / "contracts" / "schemas" / "finding.schema.json").read_text()
)
VALIDATOR = Draft202012Validator(SCHEMA)


def _chain_result(second_verified=True):
    """Same shape run_sqli_to_idor_chain() returns, built without the lab."""
    t = ChainTracker()
    t.add_step(domain="web_session", action="SQLi auth bypass on /rest/user/login",
               verified=True, evidence={"token": "secret-ish"})
    t.add_step(domain="business_logic", action="IDOR on another user's basket",
               verified=second_verified, evidence={"diff": "basket 1 vs 2"})
    return {"chain_complete": t.is_complete_chain, "steps": t.to_chain_steps()}


def test_real_tracker_chain_roundtrips_to_valid_schema():
    finding = build_finding("sqli", "AST-002", "RUN-2026-001", _chain_result())
    assert finding.exploit_status == "confirmed"
    payload = to_grc_json(finding)
    VALIDATOR.validate(payload)
    assert [s["domain"] for s in payload["chain_steps"]] == ["web", "business_logic"]


def test_incomplete_chain_is_unconfirmed_and_still_valid():
    finding = build_finding("sqli", "AST-002", "RUN-2026-001", _chain_result(second_verified=False))
    assert finding.exploit_status == "unconfirmed"
    payload = to_grc_json(finding)
    VALIDATOR.validate(payload)
    assert payload["chain_steps"][1]["verified"] is False


def test_chain_flows_into_sarif_codeflow():
    payload = to_grc_json(build_finding("sqli", "AST-002", "RUN-2026-001", _chain_result()))
    locs = to_sarif(payload)["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"]
    assert "Step 1 (web)" in locs[0]["location"]["message"]["text"]


def test_extra_keys_like_evidence_are_dropped():
    steps = normalize_chain_steps([
        {"step": 1, "domain": "web", "action": "x", "verified": True, "evidence": {"a": 1}},
    ])
    assert set(steps[0]) == {"step", "domain", "action", "verified"}


@pytest.mark.parametrize("label,expected", [
    ("web_session", "web"), ("auth", "web"), ("llm", "llm_ml"), ("mobile", "mobile_api"),
])
def test_domain_aliases(label, expected):
    assert normalize_domain(label) == expected


def test_unknown_domain_fails_loudly():
    with pytest.raises(ValueError, match="unknown chain domain"):
        normalize_domain("crypto")


def test_out_of_order_steps_rejected():
    with pytest.raises(ValueError, match="numbered 1..n"):
        normalize_chain_steps([{"step": 2, "domain": "web", "action": "x", "verified": True}])


def test_confirmed_chain_with_unverified_step_refused():
    # Hand-built: claims confirmed but step 2 never verified.
    finding = build_finding("sqli", "AST-002", "RUN-2026-001", {
        "confirmed": True, "evidence_ref": "EV-1",
        "chain_steps": [
            {"step": 1, "domain": "web", "action": "a", "verified": True},
            {"step": 2, "domain": "business_logic", "action": "b", "verified": False},
        ],
    })
    with pytest.raises(ValueError, match="unverified step"):
        to_grc_json(finding)


# --- chain carries per-step evidence (so Blue can replay the whole chain) ---

def test_chain_tracker_puts_evidence_in_step_state_and_poc():
    t = ChainTracker()
    t.add_step(domain="web_session", action="SQLi", verified=True, evidence={"delay_s": 3.1})
    t.add_step(domain="business_logic", action="IDOR", verified=True, evidence={"diff": "b1 vs b2"})
    steps = t.to_chain_steps()
    assert steps[0]["state"] == {"delay_s": 3.1}      # evidence travels in state
    assert [e["evidence"] for e in t.step_evidence()] == [{"delay_s": 3.1}, {"diff": "b1 vs b2"}]


def test_chain_finding_keeps_every_step_evidence_through_serialization():
    result = {
        "chain_complete": True, "confirmed": True,
        "step_evidence": [{"step": 1, "domain": "web", "evidence": {"delay_s": 3.1}},
                          {"step": 2, "domain": "business_logic", "evidence": {"diff": "b1 vs b2"}}],
        "steps": [
            {"step": 1, "domain": "web_session", "action": "SQLi", "verified": True, "state": {"delay_s": 3.1}},
            {"step": 2, "domain": "business_logic", "action": "IDOR", "verified": True, "state": {"diff": "b1 vs b2"}},
        ],
    }
    f = build_finding("sqli_to_idor_chain", "AST-002", "RUN-2026-001", result)
    payload = to_grc_json(f)
    VALIDATOR.validate(payload)
    # Blue can replay each step: evidence survives in verified_poc and in state.
    assert payload["verified_poc"]["step_evidence"][1]["evidence"] == {"diff": "b1 vs b2"}
    assert payload["chain_steps"][0]["state"] == {"delay_s": 3.1}
    assert [s["domain"] for s in payload["chain_steps"]] == ["web", "business_logic"]
