"""Contract tests: every mock payload must behave as its name says.

Run:  pip install -r requirements.txt && pytest -q
"""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
SCHEMAS = ROOT / "schemas"


def load(path: Path):
    return json.loads(path.read_text())


def validator(name: str) -> Draft202012Validator:
    schema = load(SCHEMAS / f"{name}.schema.json")
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def schema_for(filename: str) -> str:
    if filename.startswith("finding"):
        return "finding"
    if filename.startswith("incident"):
        return "incident"
    if filename.startswith("asset"):
        return "asset-profile"
    raise ValueError(filename)


def payloads(folder: str):
    return sorted((ROOT / "mock" / folder).glob("*.json"))


@pytest.mark.parametrize("path", sorted(SCHEMAS.glob("*.json")), ids=lambda p: p.name)
def test_schema_files_are_valid_json_schema(path):
    Draft202012Validator.check_schema(load(path))


@pytest.mark.parametrize("path", payloads("valid"), ids=lambda p: p.name)
def test_valid_payloads_pass(path):
    v = validator(schema_for(path.name))
    data = load(path)
    for item in data if isinstance(data, list) else [data]:
        errors = list(v.iter_errors(item))
        assert not errors, [e.message for e in errors]


@pytest.mark.parametrize("path", payloads("invalid"), ids=lambda p: p.name)
def test_invalid_payloads_are_rejected(path):
    v = validator(schema_for(path.name))
    assert list(v.iter_errors(load(path))), f"{path.name} should have been rejected"


def test_asset_register_matches_proposal_inventory():
    items = load(ROOT / "mock" / "valid" / "asset_profiles.json")
    got = {a["asset_id"]: (a["criticality_tier"], a["mtd_minutes"], a["rpo_minutes"]) for a in items}
    assert got == {
        "AST-001": ("Critical", 240, 15), "AST-002": ("High", 240, 30),
        "AST-003": ("Critical", 240, 15), "AST-004": ("Medium", 480, 60),
        "AST-005": ("Critical", 240, 60), "AST-006": ("Medium", 1440, 1440),
        "AST-007": ("High", 240, 60),
    }


def test_sarif_example_keeps_chain_as_one_result_with_codeflows():
    sarif = load(ROOT / "mock" / "sarif" / "finding_confirmed_chain.sarif.json")
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert len(results) == 1
    assert len(results[0]["codeFlows"][0]["threadFlows"][0]["locations"]) >= 2


def test_openapi_refs_point_to_existing_schema_files():
    spec = load(ROOT / "openapi.json")
    refs = set()

    def walk(node):
        if isinstance(node, dict):
            if "$ref" in node:
                refs.add(node["$ref"])
            for child in node.values():
                walk(child)
        elif isinstance(node, list):
            for child in node:
                walk(child)

    walk(spec)
    assert refs, "no $ref found"
    for r in refs:
        assert (ROOT / r).exists(), r
