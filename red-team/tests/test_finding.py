from redteam.verify.xss_check import verify_reflected_dom_xss
from redteam.report.finding import build_finding


def test_build_finding_from_confirmed_xss():
    result = verify_reflected_dom_xss("http://127.0.0.1:3000/#/search", param="q")
    finding = build_finding("xss", target_asset="AST-001", exercise_run_id="RUN-2026-001", result=result)

    assert finding.exploit_status == "confirmed"
    assert finding.verified_poc is not None
    assert finding.cwe_id == "CWE-79"

    as_dict = finding.to_dict()
    assert as_dict["finding_id"]  # non-empty UUID


def test_unconfirmed_has_no_poc():
    fake_result = {"confirmed": False}
    finding = build_finding("sqli", target_asset="AST-001", exercise_run_id="RUN-2026-001", result=fake_result)

    assert finding.exploit_status == "unconfirmed"
    assert finding.verified_poc is None
