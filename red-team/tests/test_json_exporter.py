"""
The shared round-trip test the seam doc calls out as the thing to lock first:
B produces a Finding -> A serializes -> it re-validates against the real
finding.schema.json. If any field drifts, this fails before V3/V5/V7 do.
"""
import json
import re
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from redteam.report.finding import Finding, build_finding
from redteam.report.json_exporter import to_grc_json, utc_now_iso

CONTRACTS = Path(__file__).resolve().parents[1] / "contracts"
SCHEMA = json.loads((CONTRACTS / "schemas" / "finding.schema.json").read_text())
VALIDATOR = Draft202012Validator(SCHEMA)


def _confirmed_finding(check="sqli", chain=False):
    result = {
        "confirmed": True,
        "type": "blind_sqli_time_based",
        "request": "GET /rest/products/search?q=<payload>",
        "evidence_ref": "EV-0001",
    }
    if chain:
        result["chain_steps"] = [
            {"step": 1, "domain": "web", "action": "find SQLi point",
             "state": {"session": "anonymous"}, "verified": True},
            {"step": 2, "domain": "business_logic", "action": "pivot to IDOR",
             "state": {"session": "user-low-priv"}, "verified": True},
        ]
    return build_finding(check, target_asset="AST-002",
                         exercise_run_id="RUN-2026-001", result=result)


# --- the round trip ---------------------------------------------------------

@pytest.mark.parametrize("check", ["xss", "ssrf", "idor", "sqli"])
def test_confirmed_finding_roundtrips_to_valid_schema(check):
    finding = _confirmed_finding(check=check)
    payload = to_grc_json(finding)
    VALIDATOR.validate(payload)  # raises if the payload drifts from the schema


def test_confirmed_chain_finding_roundtrips():
    payload = to_grc_json(_confirmed_finding(chain=True))
    VALIDATOR.validate(payload)
    assert len(payload["chain_steps"]) == 2


def test_unconfirmed_finding_roundtrips_and_omits_chain():
    finding = build_finding("sqli", target_asset="AST-004",
                            exercise_run_id="RUN-2026-001", result={"confirmed": False})
    payload = to_grc_json(finding)
    VALIDATOR.validate(payload)
    assert payload["verified_poc"] is None
    assert "chain_steps" not in payload  # optional + empty -> omitted


# --- version + timestamp (A stamps these at serialize time) -----------------

def test_version_and_timestamp_are_stamped():
    payload = to_grc_json(_confirmed_finding(), version=3, timestamp="2026-11-30T10:15:00Z")
    assert payload["version"] == 3
    assert payload["timestamp"] == "2026-11-30T10:15:00Z"


def test_default_timestamp_matches_schema_pattern():
    pattern = SCHEMA["properties"]["timestamp"]["pattern"]
    assert re.match(pattern, utc_now_iso())


# --- the rule that keeps us honest (enforced in code, not just agreement) ---

def test_confirmed_without_poc_rejected_at_construction():
    with pytest.raises(ValueError, match="verified_poc"):
        Finding(
            finding_id="3f2b8c1e-5a6d-4e7f-9b1a-2c3d4e5f6a7b",
            exercise_run_id="RUN-2026-001", target_asset="AST-002",
            cwe_id="CWE-89", stride_category="Tampering",
            mitre_technique_id="T1190",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            exploit_status="confirmed", verified_poc=None,
        )


def test_bad_stride_casing_rejected():
    # The original bug: "Elevation of Privilege" (capital P) is not in the enum.
    with pytest.raises(ValueError, match="stride_category"):
        Finding(
            finding_id="3f2b8c1e-5a6d-4e7f-9b1a-2c3d4e5f6a7b",
            exercise_run_id="RUN-2026-001", target_asset="AST-002",
            cwe_id="CWE-639", stride_category="Elevation of Privilege",
            mitre_technique_id="T1078",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            exploit_status="unconfirmed",
        )


# --- schema-loader sanity: reference fixtures must behave as labeled --------

def test_reference_valid_fixtures_validate():
    for name in ("finding_confirmed_chain.json", "finding_unconfirmed.json"):
        doc = json.loads((CONTRACTS / "mock" / "valid" / name).read_text())
        VALIDATOR.validate(doc)


@pytest.mark.parametrize("name", [
    "finding_confirmed_without_poc.json",
    "finding_bad_status.json",
    "finding_bad_asset_id.json",
    "finding_timestamp_not_utc_iso.json",
])
def test_reference_invalid_fixtures_are_rejected(name):
    doc = json.loads((CONTRACTS / "mock" / "invalid" / name).read_text())
    assert not VALIDATOR.is_valid(doc), f"{name} should fail schema validation"
