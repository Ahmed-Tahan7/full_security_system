"""
A4 SARIF round trip: Finding -> to_grc_json -> to_sarif, then reconstruct the
finding the way GRC's /sarif endpoint does (ruleId -> cwe_id, first location
uri -> target_asset, properties -> the rest) and re-validate it against the
real finding.schema.json. Proves the SARIF is both well-formed and ingestible.
"""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from redteam.report.finding import build_finding
from redteam.report.json_exporter import to_grc_json
from redteam.report.sarif_exporter import to_sarif

CONTRACTS = Path(__file__).resolve().parents[1] / "contracts"
FINDING_SCHEMA = json.loads((CONTRACTS / "schemas" / "finding.schema.json").read_text())
VALIDATOR = Draft202012Validator(FINDING_SCHEMA)


def _payload(check="sqli", chain=False):
    result = {"confirmed": True, "type": "poc", "evidence_ref": "EV-1"}
    if chain:
        result["chain_steps"] = [
            {"step": 1, "domain": "web", "action": "find SQLi point",
             "state": {"session": "anonymous"}, "verified": True},
            {"step": 2, "domain": "business_logic", "action": "pivot to IDOR",
             "state": {"session": "user-low-priv"}, "verified": True},
        ]
    f = build_finding(check, "AST-002", "RUN-2026-001", result)
    return to_grc_json(f, version=1, timestamp="2026-11-30T10:15:00Z")


def _reconstruct_like_grc(result: dict) -> dict:
    """Mirror grc/app/sarif.py:to_finding() exactly."""
    data = dict(result.get("properties") or {})
    data["cwe_id"] = result["ruleId"]
    data["target_asset"] = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    return data


# --- well-formedness --------------------------------------------------------

def test_log_envelope_is_sarif_210():
    log = to_sarif(_payload())
    assert log["version"] == "2.1.0"
    assert log["runs"][0]["tool"]["driver"]["name"] == "capstone-red-agent"


def test_ruleid_and_location_carry_cwe_and_asset():
    result = to_sarif(_payload("xss"))["runs"][0]["results"][0]
    assert result["ruleId"] == "CWE-79"
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "AST-002"


def test_confirmed_is_error_unconfirmed_is_warning():
    confirmed = to_sarif(_payload())["runs"][0]["results"][0]
    assert confirmed["level"] == "error"
    unconf = build_finding("sqli", "AST-004", "RUN-2026-001", {"confirmed": False})
    r = to_sarif(to_grc_json(unconf))["runs"][0]["results"][0]
    assert r["level"] == "warning"


# --- chains: one result, one codeFlow, one location per step ----------------

def test_chain_becomes_one_result_with_location_per_step():
    results = to_sarif(_payload(chain=True))["runs"][0]["results"]
    assert len(results) == 1  # a chain is ONE result, not one per step
    locs = results[0]["codeFlows"][0]["threadFlows"][0]["locations"]
    assert len(locs) == 2
    assert "Step 1 (web)" in locs[0]["location"]["message"]["text"]


def test_non_chain_finding_has_no_codeflows():
    result = to_sarif(_payload())["runs"][0]["results"][0]
    assert "codeFlows" not in result


# --- multiple findings: rules deduped, one result each ----------------------

def test_rules_deduped_across_findings():
    log = to_sarif([_payload("sqli"), _payload("sqli"), _payload("xss")])
    rules = log["runs"][0]["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == ["CWE-89", "CWE-79"]
    assert len(log["runs"][0]["results"]) == 3


# --- the real test: reconstructs through GRC's contract and re-validates ----

@pytest.mark.parametrize("check,chain", [("xss", False), ("ssrf", False),
                                         ("idor", False), ("sqli", True)])
def test_sarif_result_round_trips_back_to_valid_finding(check, chain):
    result = to_sarif(_payload(check, chain=chain))["runs"][0]["results"][0]
    reconstructed = _reconstruct_like_grc(result)
    VALIDATOR.validate(reconstructed)  # raises if GRC's /sarif would 422 it


# --- strongest check: GRC's own Pydantic model, not just the JSON schema ----
# Skips cleanly if pydantic isn't installed. Catches drift between GRC's
# FindingIn (extra="forbid", confirmed-needs-PoC validator) and our output.

def _grc_finding_in():
    pytest.importorskip("pydantic")
    import sys
    grc_root = Path(__file__).resolve().parents[2] / "grc"
    if not grc_root.exists():
        pytest.skip("grc/ not present alongside red-team/")
    sys.path.insert(0, str(grc_root))
    from app.schemas_events import FindingIn
    return FindingIn


@pytest.mark.parametrize("check,chain", [("xss", False), ("sqli", True)])
def test_json_and_sarif_accepted_by_real_grc_model(check, chain):
    FindingIn = _grc_finding_in()
    payload = _payload(check, chain=chain)
    FindingIn(**payload)  # JSON path
    result = to_sarif(payload)["runs"][0]["results"][0]
    data = _reconstruct_like_grc(result)
    data.setdefault("verified_poc", None)
    FindingIn(**data)  # SARIF path


# --- official OASIS SARIF 2.1.0 schema: what standard viewers expect -------

def _sarif_validator():
    from jsonschema import Draft4Validator
    schema_path = Path(__file__).resolve().parents[1] / "schemas" / "sarif-schema-2.1.0.json"
    return Draft4Validator(json.loads(schema_path.read_text()))


@pytest.mark.parametrize("logs", [
    lambda: to_sarif(_payload("xss")),
    lambda: to_sarif(_payload(chain=True)),
    lambda: to_sarif([_payload(c) for c in ("xss", "ssrf", "idor", "sqli")]),
    lambda: to_sarif([]),
])
def test_export_is_valid_against_official_sarif_schema(logs):
    errors = list(_sarif_validator().iter_errors(logs()))
    assert errors == [], [e.message for e in errors[:3]]
