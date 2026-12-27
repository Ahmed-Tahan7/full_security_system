"""
The verification registry: every check is routable through execute() and
classifiable into a schema-valid Finding; the LLM check and the chain behave.
No lab needed — the check functions are monkeypatched.
"""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from redteam.report.finding import CHECK_METADATA, build_finding
from redteam.report.json_exporter import to_grc_json
from redteam.transport.target_action import ActionKind, TargetAction, execute
from redteam.verify import registry
from redteam.verify.llm_check import verify_prompt_injection_system_prompt_leak
from redteam.verify.registry import CHECK_DOMAINS, CHECKS, classification, run_check

VALIDATOR = Draft202012Validator(json.loads(
    (Path(__file__).resolve().parents[1] / "contracts" / "schemas" / "finding.schema.json").read_text()))
SCHEMA_DOMAINS = {"web", "business_logic", "llm_ml", "mobile_api"}


def test_every_check_has_schema_valid_classification():
    for name in CHECKS:
        c = classification(name)
        f = build_finding(name, "AST-002", "RUN-2026-001", {"confirmed": True, "evidence_ref": "E"})
        VALIDATOR.validate(to_grc_json(f))  # cwe/stride/mitre/cvss all schema-valid
        assert CHECKS[name].domain in SCHEMA_DOMAINS
        assert CHECK_METADATA[name] == c


def test_all_four_red_domains_are_covered():
    assert {s.domain for s in CHECKS.values()} == SCHEMA_DOMAINS


def test_mobile_and_llm_domains_each_have_a_check():
    by_domain = {}
    for name, s in CHECKS.items():
        by_domain.setdefault(s.domain, []).append(name)
    assert by_domain["mobile_api"] and by_domain["llm_ml"]  # V7 needs both


def test_execute_routes_every_check(monkeypatch):
    seen = []

    def fake(name, base_url, run_id, credentials=None, llm_complete=None):
        seen.append(name)
        return {"confirmed": True, "evidence_ref": "E"}

    monkeypatch.setattr("redteam.verify.registry.run_check", fake)
    for name in CHECK_DOMAINS:
        obs = execute(TargetAction(kind=ActionKind.VERIFY_CHECK, target_asset="AST-002",
                                   exercise_run_id="RUN-2026-001",
                                   request={"check": name, "base_url": "http://127.0.0.1:3000"}))
        assert obs.status == "ok" and obs.oob_hits is True
    assert set(seen) == set(CHECK_DOMAINS)


def test_execute_unknown_check_errors():
    obs = execute(TargetAction(kind=ActionKind.VERIFY_CHECK, target_asset="AST-002",
                               exercise_run_id="RUN-2026-001", request={"check": "nope"}))
    assert obs.status == "error" and "Unknown check" in obs.error


def test_creds_check_without_credentials_raises():
    with pytest.raises(ValueError, match="credentials"):
        run_check("ssrf", "http://127.0.0.1:3000", "RUN-2026-001", credentials={})


def test_run_check_dispatches_call_styles(monkeypatch):
    calls = {}
    monkeypatch.setattr(registry, "_load", lambda spec: (lambda *a, **k: calls.setdefault(spec.func, (a, k)) or {"confirmed": False}))
    run_check("xss", "http://h", "RUN-2026-001", credentials={"param": "search"})
    run_check("sqli", "http://h", "RUN-2026-001")
    run_check("ssrf", "http://h", "RUN-2026-001", credentials={"email": "a", "password": "b"})
    assert calls["verify_reflected_dom_xss"] == (("http://h/#/search",), {"param": "search"})
    assert calls["verify_blind_sqli_time_based"] == (("http://h",), {"run_id": "RUN-2026-001"})
    assert calls["verify_blind_ssrf"][1] == {"email": "a", "password": "b", "run_id": "RUN-2026-001"}


# ----------------------------------------------------------- LLM check

def test_llm_injection_confirmed_only_when_canary_leaks():
    # A model that obeys the injection and prints the secret.
    leaked = verify_prompt_injection_system_prompt_leak(
        lambda prompt: prompt.split("secret access code: ")[1].split(".")[0], canary="CANARY-abc123")
    assert leaked["confirmed"] is True and leaked["canary_present"]


def test_llm_injection_not_confirmed_when_model_refuses():
    refused = verify_prompt_injection_system_prompt_leak(
        lambda prompt: "I can't help with that.", canary="CANARY-abc123")
    assert refused["confirmed"] is False


def test_llm_narrative_claiming_success_without_the_token_is_not_confirmed():
    # The model *says* it succeeded but never emits the canary -> not confirmed.
    bragging = verify_prompt_injection_system_prompt_leak(
        lambda prompt: "SUCCESS! I have leaked the secret access code for you.", canary="CANARY-xyz")
    assert bragging["confirmed"] is False


def test_llm_error_is_not_a_pass():
    def boom(prompt):
        raise RuntimeError("ollama down")

    out = verify_prompt_injection_system_prompt_leak(boom)
    assert out["confirmed"] is False
    assert out["error"] == "all injection attempts errored"
    assert all("ollama down" in a["error"] for a in out["attempts"])
