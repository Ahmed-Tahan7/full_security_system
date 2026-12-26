import uuid

from .conftest import auth

FINDINGS = "/api/v1/findings"
INCIDENTS = "/api/v1/incidents"
QUARANTINE = "/api/v1/quarantine"


def finding(**over):
    base = {
        "finding_id": str(uuid.uuid4()),
        "exercise_run_id": "RUN-2026-001",
        "target_asset": "AST-002",
        "cwe_id": "CWE-89",
        "stride_category": "Information disclosure",
        "mitre_technique_id": "T1190",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "exploit_status": "confirmed",
        "verified_poc": {"type": "blind_sqli_time_based", "evidence_ref": "EV-0001"},
        "chain_steps": [
            {"step": 1, "domain": "web", "action": "SQLi in search", "verified": True},
            {"step": 2, "domain": "business_logic", "action": "IDOR on basket", "verified": True},
        ],
        "version": 1,
        "timestamp": "2026-11-30T10:15:00Z",
    }
    base.update(over)
    return base


def incident(**over):
    base = {
        "incident_id": str(uuid.uuid4()),
        "exercise_run_id": "RUN-2026-001",
        "target_asset": "AST-002",
        "mitre_technique_id": "T1190",
        "mttd_sec": 42, "mttc_sec": 300, "mttr_sec": 1800,
        "containment_action": "block_ip",
        "residual_status": "retest_pending",
        "incident_status": "contained",
        "related_finding_ids": [],
        "version": 1,
        "timestamp": "2026-11-30T12:00:00Z",
    }
    base.update(over)
    return base


# ------------------------------------------------------------- findings
def test_red_can_post_finding(client):
    r = client.post(FINDINGS, json=finding(), headers=auth("red"))
    assert r.status_code == 201
    assert r.json()["status"] == "accepted"


def test_unverified_finding_is_stored_as_unconfirmed(client):
    f = finding(exploit_status="unconfirmed", verified_poc=None)
    del f["chain_steps"]
    assert client.post(FINDINGS, json=f, headers=auth("red")).status_code == 201
    rows = client.get(FINDINGS, headers=auth("grc")).json()
    stored = next(x for x in rows if x["finding_id"] == f["finding_id"])
    assert stored["exploit_status"] == "unconfirmed"


def test_identical_duplicate_is_ignored(client):
    f = finding()
    assert client.post(FINDINGS, json=f, headers=auth("red")).status_code == 201
    r = client.post(FINDINGS, json=f, headers=auth("red"))
    assert r.status_code == 200
    assert r.json()["status"] == "duplicate_ignored"
    rows = client.get(FINDINGS, headers=auth("grc")).json()
    assert sum(1 for x in rows if x["finding_id"] == f["finding_id"]) == 1


def test_newer_version_updates(client):
    f = finding()
    client.post(FINDINGS, json=f, headers=auth("red"))
    v2 = {**f, "version": 2, "exploit_status": "disproved", "verified_poc": None}
    r = client.post(FINDINGS, json=v2, headers=auth("red"))
    assert r.status_code == 201 and r.json()["version"] == 2
    rows = client.get(FINDINGS, headers=auth("grc")).json()
    stored = next(x for x in rows if x["finding_id"] == f["finding_id"])
    assert stored["exploit_status"] == "disproved"


def test_stale_version_is_rejected_and_state_kept(client):
    f = finding(version=3)
    client.post(FINDINGS, json=f, headers=auth("red"))
    old = {**f, "version": 2, "exploit_status": "unconfirmed", "verified_poc": None}
    assert client.post(FINDINGS, json=old, headers=auth("red")).status_code == 409
    rows = client.get(FINDINGS, headers=auth("grc")).json()
    stored = next(x for x in rows if x["finding_id"] == f["finding_id"])
    assert stored["version"] == 3 and stored["exploit_status"] == "confirmed"


def test_same_version_different_content_is_conflict(client):
    f = finding()
    client.post(FINDINGS, json=f, headers=auth("red"))
    changed = {**f, "cwe_id": "CWE-79"}
    assert client.post(FINDINGS, json=changed, headers=auth("red")).status_code == 409


def test_unknown_asset_goes_to_quarantine(client):
    f = finding(target_asset="AST-999")
    r = client.post(FINDINGS, json=f, headers=auth("red"))
    assert r.status_code == 202 and r.json()["status"] == "quarantined"
    q = client.get(QUARANTINE, headers=auth("grc")).json()
    assert any(x["record_id"] == f["finding_id"] for x in q)
    rows = client.get(FINDINGS, headers=auth("grc")).json()
    assert all(x["finding_id"] != f["finding_id"] for x in rows)


def test_quarantine_does_not_pile_up_on_resend(client):
    f = finding(target_asset="AST-998")
    client.post(FINDINGS, json=f, headers=auth("red"))
    client.post(FINDINGS, json=f, headers=auth("red"))
    q = client.get(QUARANTINE, headers=auth("grc")).json()
    assert sum(1 for x in q if x["record_id"] == f["finding_id"]) == 1


def test_confirmed_without_poc_is_422(client):
    f = finding(verified_poc=None)
    assert client.post(FINDINGS, json=f, headers=auth("red")).status_code == 422


def test_bad_asset_id_format_is_422(client):
    f = finding(target_asset="ASSET-2")
    assert client.post(FINDINGS, json=f, headers=auth("red")).status_code == 422


def test_extra_field_is_422(client):
    f = finding(surprise="x")
    assert client.post(FINDINGS, json=f, headers=auth("red")).status_code == 422


# ------------------------------------------------------------ permissions
def test_no_token_is_401(client):
    assert client.post(FINDINGS, json=finding()).status_code == 401
    assert client.post(INCIDENTS, json=incident()).status_code == 401


def test_blue_cannot_post_finding_and_red_cannot_post_incident(client):
    assert client.post(FINDINGS, json=finding(), headers=auth("blue")).status_code == 403
    assert client.post(INCIDENTS, json=incident(), headers=auth("red")).status_code == 403


def test_only_grc_can_list_events(client):
    assert client.get(FINDINGS, headers=auth("red")).status_code == 403
    assert client.get(INCIDENTS, headers=auth("blue")).status_code == 403
    assert client.get(QUARANTINE, headers=auth("red")).status_code == 403


# -------------------------------------------------------------- incidents
def test_blue_can_post_incident(client):
    r = client.post(INCIDENTS, json=incident(), headers=auth("blue"))
    assert r.status_code == 201


def test_incident_with_null_timings_is_accepted(client):
    i = incident(mttd_sec=None, mttc_sec=None, mttr_sec=None, containment_action=None,
                 residual_status="open", incident_status="suspected")
    assert client.post(INCIDENTS, json=i, headers=auth("blue")).status_code == 201


def test_incident_duplicate_and_update_flow(client):
    i = incident()
    assert client.post(INCIDENTS, json=i, headers=auth("blue")).status_code == 201
    assert client.post(INCIDENTS, json=i, headers=auth("blue")).status_code == 200
    v2 = {**i, "version": 2, "mttr_sec": 2400, "incident_status": "recovered"}
    assert client.post(INCIDENTS, json=v2, headers=auth("blue")).status_code == 201
    rows = client.get(INCIDENTS, headers=auth("grc")).json()
    stored = next(x for x in rows if x["incident_id"] == i["incident_id"])
    assert stored["mttr_sec"] == 2400


def test_incident_unknown_asset_quarantined(client):
    i = incident(target_asset="AST-997")
    assert client.post(INCIDENTS, json=i, headers=auth("blue")).status_code == 202


def test_incident_bad_status_and_negative_duration_are_422(client):
    assert client.post(INCIDENTS, json=incident(incident_status="done"), headers=auth("blue")).status_code == 422
    assert client.post(INCIDENTS, json=incident(mttd_sec=-5), headers=auth("blue")).status_code == 422
    bad = incident(); del bad["residual_status"]
    assert client.post(INCIDENTS, json=bad, headers=auth("blue")).status_code == 422
