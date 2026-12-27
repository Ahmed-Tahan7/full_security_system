"""A4 report generator: traceability, coverage gaps, ground truth (V4), CVSS."""
import json
from pathlib import Path

import pytest

from redteam.agent.graph import RedTeamAgent
from redteam.report.finding import Finding
from redteam.report.generator import (
    RunEvidence, TraceabilityError, check_traceability, cvss3_base_score, executive_summary,
    ground_truth_comparison, load_run, severity, technical_report, write_reports,
)
from redteam.report.json_exporter import to_grc_json
from redteam.transport.target_action import Observation

PROFILES = {p["asset_id"]: p for p in json.loads(
    (Path(__file__).resolve().parents[1] / "contracts" / "mock" / "valid" / "asset_profiles.json").read_text())}
RUN = "RUN-2026-060"


class LLMWithBadRef:
    def complete(self, prompt):
        if "available_checks" in prompt:
            return "not json"  # planner falls back
        return '{"note": "matches what EV-9999 showed earlier"}'


def _run_dir(tmp_path, confirm=("sqli",), llm=None, fail=(), checks=("xss", "sqli", "idor")):
    def ex(a):
        c = a.request["check"]
        if c in fail:
            raise RuntimeError("lab timeout")
        return Observation("ok", body={"confirmed": c in confirm, "evidence_ref": "EV-lab"})

    agent = RedTeamAgent(RUN, executor=ex, profiles=PROFILES, llm=llm,
                         checks=list(checks),
                         target_urls={"AST-002": "http://127.0.0.1:3000"})
    agent.start()
    result = agent.approve("ahmed")
    payloads = [to_grc_json(Finding(**{k: v for k, v in f.items() if k in Finding.__dataclass_fields__}))
                for f in result["findings"]]
    (tmp_path / "events.json").write_text(json.dumps(result["events"]))
    (tmp_path / "findings.json").write_text(json.dumps(payloads))
    (tmp_path / "summary.json").write_text(json.dumps({"run_id": RUN, **{
        k: result.get(k) for k in ("status", "halt_reason", "approver", "planner", "metrics",
                                   "inconclusive", "excluded", "queue", "plan", "approved")}}))
    return tmp_path


# ----------------------------------------------------------- traceability

def test_reports_are_written_and_every_citation_resolves(tmp_path):
    paths = write_reports(_run_dir(tmp_path))
    run = load_run(tmp_path)
    for path in paths.values():
        assert check_traceability(path.read_text(encoding="utf-8"), run) == []


def test_each_finding_cites_its_observation(tmp_path):
    run = load_run(_run_dir(tmp_path))
    text = technical_report(run)
    obs = next(e for e in run.of("observation") if e["check"] == "sqli")
    section = text.split("## Findings")[1].split("## Inconclusive")[0]
    assert obs["id"] in section


def test_dangling_citation_is_refused(tmp_path):
    run = load_run(_run_dir(tmp_path))
    problems = check_traceability(technical_report(run) + "\nSee EV-9999.", run)
    assert problems == ["cites EV-9999, which is not in events.json"]


def test_confirmed_finding_without_evidence_refuses_the_report(tmp_path):
    d = _run_dir(tmp_path)
    events = [e for e in json.loads((d / "events.json").read_text()) if e["type"] != "interpretation"]
    (d / "events.json").write_text(json.dumps(events))
    with pytest.raises(TraceabilityError, match="no observation event"):
        write_reports(d)
    assert not (d / "technical_report.md").exists()


def test_model_note_with_made_up_event_id_is_neutralized(tmp_path):
    d = _run_dir(tmp_path, llm=LLMWithBadRef())
    paths = write_reports(d)  # would raise if EV-9999 survived as a citation
    text = paths["technical_report.md"].read_text(encoding="utf-8")
    assert "EV-9999" not in text and "[unknown ref]" in text
    assert "model note, not evidence" in text


# ----------------------------------------------------------- content

def test_errors_and_misses_are_reported_not_hidden(tmp_path):
    run = load_run(_run_dir(tmp_path, fail=("idor",)))
    text = technical_report(run)
    assert "idor on AST-002 — error (RuntimeError: lab timeout)" in text
    assert "AST-002: tested web; **not tested:** business_logic" in text  # errored != tested
    assert "No target URL, so never tested: AST-001, AST-004" in text


def test_no_findings_summary_does_not_claim_safety(tmp_path):
    text = executive_summary(load_run(_run_dir(tmp_path, confirm=())))
    assert "No confirmed weaknesses" in text and "does not mean none exist" in text


def test_guardrail_rejections_appear(tmp_path):
    text = technical_report(load_run(_run_dir(tmp_path, checks=("xss", "sqli", "idor", "ssrf"))))
    assert "ssrf on AST-002" in text and "ssrf needs lab credentials" in text


def test_singular_wording(tmp_path):
    text = executive_summary(load_run(_run_dir(tmp_path)))
    assert "**1 confirmed weakness**, proven by" in text


# ----------------------------------------------------------- ground truth (V4)

def test_ground_truth_found_missed_unexpected(tmp_path):
    d = _run_dir(tmp_path, confirm=("sqli", "xss"))
    gt = tmp_path / "gt.json"
    gt.write_text(json.dumps([
        {"asset_id": "AST-002", "cwe_id": "CWE-89", "description": "login SQLi"},
        {"asset_id": "AST-002", "cwe_id": "CWE-639", "description": "basket IDOR"},
    ]))
    run = load_run(d, gt)
    cmp = ground_truth_comparison(run)
    assert [g["cwe_id"] for g in cmp["found"]] == ["CWE-89"]
    assert [g["cwe_id"] for g in cmp["missed"]] == ["CWE-639"]
    assert [f["cwe_id"] for f in cmp["unexpected"]] == ["CWE-79"]
    assert (cmp["recall"], cmp["precision"]) == (0.5, 0.5)
    text = technical_report(run)
    assert "**Missed:** CWE-639 on AST-002" in text
    assert "possible false positive" in text


def test_no_ground_truth_no_section(tmp_path):
    assert "Ground truth" not in technical_report(load_run(_run_dir(tmp_path)))


# ----------------------------------------------------------- CVSS

@pytest.mark.parametrize("vector,score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", None),
    ("garbage", None),
])
def test_cvss3_base_score(vector, score):
    assert cvss3_base_score(vector) == score


def test_severity_bands():
    assert [severity(s) for s in (None, 0.0, 3.9, 4.0, 7.0, 9.0)] == [
        "Unscored", "None", "Low", "Medium", "High", "Critical"]
