from .conftest import auth
from .test_events import finding

FINDINGS = "/api/v1/findings"
ISO = "/api/v1/compliance/iso27001"
REMEDIATION = "/api/v1/remediation"


def _control(client, control_id):
    data = client.get(ISO, headers=auth("grc")).json()
    return next((c for c in data["controls"] if c["control_id"] == control_id), None)


def test_idor_maps_to_access_control_and_reaches_blue(client):
    f = finding(target_asset="AST-001", cwe_id="CWE-639", stride_category="Elevation of privilege")
    assert client.post(FINDINGS, json=f, headers=auth("red")).status_code == 201

    c = _control(client, "A.5.15")
    assert c["status"] == "potential_gap" and f["finding_id"] in c["finding_ids"]

    items = client.get(REMEDIATION, headers=auth("blue")).json()
    item = next(i for i in items if i["finding_id"] == f["finding_id"])
    assert item["priority"] == "P1"  # confirmed (5) x Critical asset (5) = 25
    assert item["iso_controls"] == ["A.5.15", "A.8.3"]
    assert item["verified_poc"] is not None
    assert item["exercise_run_id"] == f["exercise_run_id"]  # Blue links its incidents by it


def test_retest_disproved_closes_the_loop(client):
    f = finding(target_asset="AST-001", cwe_id="CWE-639", stride_category="Elevation of privilege")
    client.post(FINDINGS, json=f, headers=auth("red"))
    retest = {**f, "version": 2, "exploit_status": "disproved", "verified_poc": None}
    assert client.post(FINDINGS, json=retest, headers=auth("red")).status_code == 201

    items = client.get(REMEDIATION, headers=auth("blue")).json()
    assert all(i["finding_id"] != f["finding_id"] for i in items)
    assert f["finding_id"] not in _control(client, "A.5.15")["finding_ids"]


def test_unmapped_cwe_falls_back_to_vulnerability_management(client):
    f = finding(cwe_id="CWE-99999")
    client.post(FINDINGS, json=f, headers=auth("red"))
    assert f["finding_id"] in _control(client, "A.8.8")["finding_ids"]


def test_permissions(client):
    assert client.get(ISO, headers=auth("red")).status_code == 403
    assert client.get(ISO, headers=auth("blue")).status_code == 403
    assert client.get(REMEDIATION, headers=auth("red")).status_code == 403
    assert client.get(REMEDIATION, headers=auth("grc")).status_code == 200
