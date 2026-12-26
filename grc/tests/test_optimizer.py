import json

from .conftest import auth

URL = "/api/v1/optimizer"


def example(**over):
    with open("data/optimizer_example.json") as f:
        return {**json.load(f), **over}


def test_picks_best_package_within_budget(client):
    r = client.post(URL, json=example(), headers=auth("grc")).json()
    assert r["selected"] == ["Parameterized queries", "Offline backups"]
    assert r["total_cost"] == 18000 and r["ale_reduction"] == 57000


def test_what_if_and_zero_budget(client):
    r = client.post(URL, json=example(exclude=["Offline backups"]), headers=auth("grc")).json()
    assert "Offline backups" not in r["selected"]
    assert client.post(URL, json=example(budget=0), headers=auth("grc")).json()["selected"] == []


def test_only_grc(client):
    assert client.post(URL, json=example(), headers=auth("red")).status_code == 403
