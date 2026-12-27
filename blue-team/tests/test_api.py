"""The HTTP API used by the central console."""
import pytest
from fastapi.testclient import TestClient

from blueteam import api
from blueteam.__main__ import load, process
from blueteam.models import ROOT, load_config
from blueteam.store import Store

BLUE = {"Authorization": "Bearer blue-token"}


@pytest.fixture
def cfg(tmp_path):
    cfg = load_config()
    cfg["paths"] = {**cfg["paths"], "database": str(tmp_path / "blue.db")}
    cfg["integration"] |= {"grc_token": "blue-token", "grc_url": ""}
    cfg["response"]["live_actions"] = []
    process(load(ROOT / "data/samples/synthetic_attacks.jsonl"), cfg, Store(cfg["paths"]["database"]), live=False)
    return cfg


@pytest.fixture
def client(cfg):
    api.app.dependency_overrides[api.config] = lambda: cfg
    yield TestClient(api.app)
    api.app.dependency_overrides.clear()


def pending(client):
    return [a for i in client.get("/state", headers=BLUE).json()["incidents"] for a in i["actions"] if a["status"] == "pending"]


def test_everything_except_health_needs_the_blue_token(client, cfg):
    assert client.get("/health").status_code == 200
    for method, path in (("GET", "/state"), ("GET", "/firewall"), ("POST", "/send"), ("POST", "/actions/x/decide"),
                         ("POST", "/actions/x/undo"), ("POST", "/incidents/x/summary")):
        assert client.request(method, path).status_code == 401
        assert client.request(method, path, headers={"Authorization": "Bearer wrong"}).status_code == 401
    cfg["integration"]["grc_token"] = ""
    assert client.get("/state", headers={"Authorization": "Bearer "}).status_code == 503


def test_state_shows_incidents_and_decisions_are_recorded(client):
    action = pending(client)[0]
    url = f"/actions/{action['action_id']}/decide"
    assert client.post(url, headers=BLUE, json={"approve": True, "person": "  "}).status_code == 422
    assert client.post(url, headers=BLUE, json={"approve": False, "person": "Sam"}).json()["status"] == "rejected"
    assert client.post(url, headers=BLUE, json={"approve": True, "person": "Sam"}).status_code == 409
    assert any(row["actor"] == "Sam" for row in client.get("/state", headers=BLUE).json()["audit"])


def test_a_real_account_action_needs_its_password(client, cfg):
    action = next(a for a in pending(client) if a["kind"] == "disable_account")
    cfg["response"]["live_actions"] = ["disable_account"]
    r = client.post(f"/actions/{action['action_id']}/decide", headers=BLUE, json={"approve": True, "person": "Sam"})
    assert r.status_code == 400 and "password" in r.json()["detail"]
    assert action["action_id"] in {a["action_id"] for a in pending(client)}   # still undecided


def test_only_real_finished_actions_can_be_undone(client):
    action = pending(client)[0]
    assert client.post(f"/actions/{action['action_id']}/undo", headers=BLUE, json={"person": "Sam"}).status_code == 409
    assert client.post("/actions/none/undo", headers=BLUE, json={"person": "Sam"}).status_code == 404


def test_send_without_grc_is_explained(client):
    assert client.post("/send", headers=BLUE).status_code == 400
