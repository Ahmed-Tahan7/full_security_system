from tests.conftest import auth

BODY = {
    "source_framework": "GDPR", "source_text": "Article 17\nThe data subject may request erasure of personal data.",
    "target_framework": "PDPL", "target_text": "Article 9\nThe controller shall retain personal data for five years.",
}
REVIEW = {"decision": "approved", "reviewer": "andrew", "rationale": "checked both clauses"}


def test_run_review_once(client, monkeypatch):
    monkeypatch.setenv("MAPPING_LLM", "stub")
    res = client.post("/api/v1/mappings/run", json=BODY, headers=auth("grc"))
    assert res.status_code == 201
    m = res.json()[0]
    assert m["status"] == "pending_review"
    assert m["relationship_suggested"] == "conflict"
    assert m["relationship_final"] is None

    url = f"/api/v1/mappings/{m['id']}/review"
    done = client.post(url, json=REVIEW, headers=auth("grc")).json()
    assert done["relationship_final"] == "conflict"
    assert done["reviewer"] == "grc:andrew"
    assert client.post(url, json=REVIEW, headers=auth("grc")).status_code == 409


def test_only_grc_and_different_frameworks(client):
    assert client.post("/api/v1/mappings/run", json=BODY, headers=auth("red")).status_code == 403
    same = {**BODY, "target_framework": "GDPR"}
    assert client.post("/api/v1/mappings/run", json=same, headers=auth("grc")).status_code == 400
