import json

from .conftest import auth

URL = "/api/v1/threats"


def score(client, **body):
    return client.post(f"{URL}/score", json=body, headers=auth("grc"))


def test_methods_give_explained_scores(client):
    assert score(client, method="iso27005", likelihood=5, impact=4).json()["score"] == 20
    assert score(client, method="nist80030", likelihood=1, impact=5).json()["level"] == "Low"
    r = score(client, method="octave_allegro", likelihood=4, impact=1,
              areas={"reputation": 5, "financial": 2}, weights={"reputation": 2, "financial": 1})
    assert r.json()["score"] == 16
    assert score(client, method="octave_allegro", likelihood=4, impact=1).status_code == 422


def test_firewall_is_the_single_point_of_failure(client):
    with open("data/dependency_example.json") as f:
        r = client.post(f"{URL}/spof", json=json.load(f), headers=auth("grc")).json()
    assert r["single_points_of_failure"] == [{"node": "AST-007", "cuts_off": ["AST-001", "AST-003"]}]
    assert r["unreachable_critical"] == []


def test_stride_suggestions_need_review(client):
    r = client.get(f"{URL}/stride/AST-003", headers=auth("grc")).json()
    assert "Tampering" in r["suggested"] and r["status"] == "needs_human_review"
