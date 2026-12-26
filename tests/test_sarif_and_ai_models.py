import json

from .conftest import auth


def load(name):
    with open(f"data/{name}", encoding="utf-8") as f:
        return json.load(f)


def test_sarif_accepts_complete_and_rejects_unproven(client):
    log = load("sarif_example.json")
    r = client.post("/api/v1/findings/sarif", json=log, headers=auth("red"))
    assert r.json()["results"][0]["status"] == "accepted"
    again = client.post("/api/v1/findings/sarif", json=log, headers=auth("red"))
    assert again.json()["results"][0]["status"] == "duplicate_ignored"
    del log["runs"][0]["results"][0]["properties"]["verified_poc"]
    assert client.post("/api/v1/findings/sarif", json=log, headers=auth("red")).status_code == 422
    assert client.post("/api/v1/findings/sarif", json=log, headers=auth("blue")).status_code == 403


def test_ai_model_registry(client):
    model = load("ai_model_example.json")
    url = "/api/v1/ai-models/grc-mapper"
    assert client.put(url, json=model, headers=auth("red")).status_code == 403
    assert client.put(url, json=model, headers=auth("grc")).json()["status"] == "pending_review"
    ok = {"reviewer": "CISO", "decision": "approved", "rationale": "Local, suggest only"}
    assert client.post(url + "/review", json=ok, headers=auth("grc")).status_code == 403
    assert client.post(url + "/review", json=ok, headers=auth("ciso")).json()["status"] == "approved"
    risky = {**model, "autonomy": "acts_alone"}
    assert client.put(url, json=risky, headers=auth("grc")).json()["status"] == "pending_review"
    assert client.post(url + "/review", json=ok, headers=auth("ciso")).status_code == 400
    assert len(client.get("/api/v1/ai-models", headers=auth("blue")).json()) == 1
