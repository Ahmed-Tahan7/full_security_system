"""
fix #10: there were no tests for the risk engine or treatments at all.
These exercise the actual HTTP routes (not just the internal functions),
using the same `client`/`auth()` fixtures as the existing test suite.

Requires conftest.py's SERVICE_TOKENS to also include a 'ciso' entry --
see the one-line addition noted alongside this file.
"""
from .conftest import auth


def _post_finding(client, asset_id="AST-002", status="confirmed", finding_id=None, version=1):
    """Build the payload from the schema-valid helper so it passes validation (was 422)."""
    from .test_events import finding
    over = dict(target_asset=asset_id, exploit_status=status, version=version)
    if finding_id:
        over["finding_id"] = finding_id
    if status != "confirmed":
        over["verified_poc"] = None
    return client.post("/api/v1/findings", json=finding(**over), headers=auth("red"))


def test_unconfirmed_finding_does_not_raise_risk(client):
    """fix #1 / V4: an unconfirmed finding must not raise likelihood."""
    r = _post_finding(client, asset_id="AST-007", status="unconfirmed")
    assert r.status_code == 201

    recalc = client.post("/api/v1/risks/recalculate/AST-007", headers=auth("grc"))
    assert recalc.status_code == 200

    risks = client.get("/api/v1/risks", headers=auth("grc")).json()
    rows = [r for r in risks if r["asset_id"] == "AST-007"]
    # no risk is opened from an unverified finding; if one exists it must stay at baseline
    assert all(r["likelihood"] == 1 for r in rows), "unconfirmed finding must not raise likelihood"


def test_confirmed_finding_raises_risk(client):
    r = _post_finding(client, status="confirmed")
    assert r.status_code == 201
    client.post("/api/v1/risks/recalculate/AST-002", headers=auth("grc"))
    risks = client.get("/api/v1/risks", headers=auth("grc")).json()
    row = next(r for r in risks if r["asset_id"] == "AST-002")
    assert row["likelihood"] == 5
    assert row["risk_score"] == row["likelihood"] * row["impact"]


def test_treatment_cannot_attach_to_nonexistent_risk(client):
    """fix #5."""
    body = {"risk_id": 999999, "strategy": "mitigate", "owner": "Khalid", "justification": "test"}
    r = client.post("/api/v1/treatments", json=body, headers=auth("grc"))
    assert r.status_code == 400


def test_treatment_lifecycle_and_signoff_gate(client):
    _post_finding(client, status="confirmed")
    client.post("/api/v1/risks/recalculate/AST-002", headers=auth("grc"))
    risks = client.get("/api/v1/risks", headers=auth("grc")).json()
    risk_id = next(r["id"] for r in risks if r["asset_id"] == "AST-002")

    body = {"risk_id": risk_id, "strategy": "mitigate", "owner": "Khalid", "justification": "Patch SQLi"}
    created = client.post("/api/v1/treatments", json=body, headers=auth("grc")).json()
    treatment_id = created["id"]
    assert created["status"] == "proposed"

    # fix #4: a plain 'grc' token must NOT be able to sign off
    forbidden = client.post(
        f"/api/v1/treatments/{treatment_id}/signoff",
        json={"ciso_name": "Jane", "rationale": "ok"},
        headers=auth("grc"),
    )
    assert forbidden.status_code == 403

    # only the 'ciso' token can
    signed = client.post(
        f"/api/v1/treatments/{treatment_id}/signoff",
        json={"ciso_name": "Jane", "rationale": "Residual exposure acceptable"},
        headers=auth("ciso"),
    )
    assert signed.status_code == 200
    assert signed.json()["status"] == "approved"

    # fix #2/#3: signing off again must fail (no reopen, no overwrite)
    resigned = client.post(
        f"/api/v1/treatments/{treatment_id}/signoff",
        json={"ciso_name": "Bob", "rationale": "trying to overwrite"},
        headers=auth("ciso"),
    )
    assert resigned.status_code == 400

    closed = client.post(
        f"/api/v1/treatments/{treatment_id}/close",
        json={"reviewer": "Khalid", "evidence_ref": "retest-001"},
        headers=auth("grc"),
    )
    assert closed.status_code == 200
    assert closed.json()["status"] == "closed"

    # fix #7: audit log recorded all three actions
    log = client.get(f"/api/v1/treatments/{treatment_id}/log", headers=auth("grc")).json()
    actions = [row["action"] for row in log]
    assert actions == ["proposed", "signed_off", "closed"]

    # fix #12: residual_score only moves now, after closure
    risks_after = client.get("/api/v1/risks", headers=auth("grc")).json()
    row = next(r for r in risks_after if r["id"] == risk_id)
    assert row["residual_score"] < row["risk_score"]


def test_cannot_close_before_signoff(client):
    _post_finding(client, status="confirmed", finding_id=None)
    client.post("/api/v1/risks/recalculate/AST-002", headers=auth("grc"))
    risks = client.get("/api/v1/risks", headers=auth("grc")).json()
    risk_id = next(r["id"] for r in risks if r["asset_id"] == "AST-002")

    body = {"risk_id": risk_id, "strategy": "accept", "owner": "Ahmed", "justification": "low priority"}
    treatment_id = client.post("/api/v1/treatments", json=body, headers=auth("grc")).json()["id"]

    attempt = client.post(
        f"/api/v1/treatments/{treatment_id}/close",
        json={"reviewer": "Ahmed", "evidence_ref": "no-signoff-yet"},
        headers=auth("grc"),
    )
    assert attempt.status_code == 400
