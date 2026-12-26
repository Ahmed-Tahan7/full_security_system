from .conftest import auth
from .test_events import FINDINGS, INCIDENTS, finding, incident


def test_aar_draft(client):
    f = finding(target_asset="AST-003")
    client.post(FINDINGS, json=f, headers=auth("red"))
    i = incident(target_asset="AST-003", incident_status="confirmed",
                 related_finding_ids=[f["finding_id"]], mttr_sec=None)
    client.post(INCIDENTS, json=i, headers=auth("blue"))
    text = client.get(f"/api/v1/aar/{i['incident_id']}", headers=auth("grc")).text
    assert f["finding_id"] in text and "GDPR: due" in text and "(MTTR): not reported" in text


def test_unknown_incident(client):
    assert client.get("/api/v1/aar/nope", headers=auth("grc")).status_code == 404
