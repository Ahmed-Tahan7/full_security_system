"""
A4 — SARIF 2.1.0 exporter. Turns serialized GRC finding payloads (the dicts
to_grc_json produces) into a single SARIF log that opens in a standard SARIF
viewer AND round-trips through GRC's POST /api/v1/findings/sarif endpoint.

Takes the *already-serialized* payloads rather than raw Finding objects so the
JSON and SARIF outputs can never disagree about a finding — both derive from
the same dict. A chained finding is one result with a codeFlows entry whose
thread-flow carries one location per chain step (matching the reference mock).

GRC's /sarif ingest contract (grc/app/sarif.py):
  - ruleId          -> cwe_id
  - first location uri -> target_asset
  - result.properties -> every other finding field
So `properties` carries the full payload; ruleId and the location mirror it.
"""
from typing import Any

TOOL_NAME = "capstone-red-agent"
TOOL_VERSION = "0.1.0"

# Friendly rule names per CWE for the SARIF viewer / rules table.
_RULE_NAMES = {
    "CWE-79": ("CrossSiteScripting", "Cross-site scripting"),
    "CWE-89": ("SqlInjection", "SQL injection"),
    "CWE-639": ("InsecureDirectObjectReference", "Insecure direct object reference (IDOR)"),
    "CWE-918": ("ServerSideRequestForgery", "Server-side request forgery (SSRF)"),
}

# exploit_status -> SARIF result level.
_LEVEL = {"confirmed": "error", "unconfirmed": "warning", "disproved": "note"}


def _rule(cwe_id: str) -> dict:
    name, desc = _RULE_NAMES.get(cwe_id, (cwe_id, cwe_id))
    return {"id": cwe_id, "name": name, "shortDescription": {"text": desc}}


def _location(uri: str) -> dict:
    return {"physicalLocation": {"artifactLocation": {"uri": uri}}}


def _code_flows(payload: dict) -> list:
    steps = payload.get("chain_steps") or []
    if not steps:
        return []
    locations = [
        {
            "location": {
                "message": {"text": f"Step {s['step']} ({s['domain']}): {s['action']}"},
                **_location(payload["target_asset"]),
            }
        }
        for s in steps
    ]
    return [{"threadFlows": [{"locations": locations}]}]


def _result(payload: dict) -> dict:
    cwe_id = payload["cwe_id"]
    status = payload["exploit_status"]
    name = _RULE_NAMES.get(cwe_id, (cwe_id,))[0]
    result = {
        "ruleId": cwe_id,
        "level": _LEVEL.get(status, "none"),
        "message": {
            "text": (
                f"{status.capitalize()} {name} on {payload['target_asset']} "
                f"(finding {payload['finding_id']})."
            )
        },
        "locations": [_location(payload["target_asset"])],
        # Full payload so GRC's /sarif endpoint reconstructs a complete finding.
        "properties": dict(payload),
    }
    code_flows = _code_flows(payload)
    if code_flows:
        result["codeFlows"] = code_flows
    return result


def to_sarif(payloads: list[dict] | dict, tool_version: str = TOOL_VERSION) -> dict[str, Any]:
    """Build one SARIF 2.1.0 log from one or more serialized finding payloads."""
    if isinstance(payloads, dict):
        payloads = [payloads]

    # Dedupe rules by CWE, preserving first-seen order.
    rules, seen = [], set()
    for p in payloads:
        cwe = p["cwe_id"]
        if cwe not in seen:
            seen.add(cwe)
            rules.append(_rule(cwe))

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": tool_version,
                        "rules": rules,
                    }
                },
                "results": [_result(p) for p in payloads],
            }
        ],
    }
