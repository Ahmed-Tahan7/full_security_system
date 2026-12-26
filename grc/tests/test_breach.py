from datetime import datetime, timezone

from app.breach import add_working_days

from .conftest import auth
from .test_events import INCIDENTS, incident

URL = "/api/v1/breaches"


def post(client, **over):
    body = incident(incident_status="confirmed", **{"target_asset": "AST-003", **over})
    assert client.post(INCIDENTS, json=body, headers=auth("blue")).status_code == 201
    return body


def clocks(client, body):
    rows = client.get(URL, headers=auth("grc")).json()
    return {r["regime"]: r for r in rows if r["incident_id"] == body["incident_id"]}


def test_both_regimes_get_72h_and_a_draft(client):
    got = clocks(client, post(client))
    assert set(got) == {"GDPR", "PDPL"}
    assert got["GDPR"]["due_at"] == "2026-12-03T12:00:00+00:00"
    assert "legal review" in got["PDPL"]["draft"]["legal_review_note"]


def test_no_clock_without_confirmation_or_personal_data(client):
    suspected = incident(incident_status="suspected")
    client.post(INCIDENTS, json=suspected, headers=auth("blue"))
    assert clocks(client, suspected) == {}
    assert clocks(client, post(client, target_asset="AST-006")) == {}


def test_update_does_not_move_the_deadline(client):
    body = post(client)
    client.post(INCIDENTS, json={**body, "version": 2, "timestamp": "2026-12-01T12:00:00Z"}, headers=auth("blue"))
    assert clocks(client, body)["GDPR"]["aware_at"] == "2026-11-30T12:00:00+00:00"


def test_signoff_then_sent(client):
    c = clocks(client, post(client))["PDPL"]
    url = f"{URL}/{c['id']}"
    assert client.post(f"{url}/sent", headers=auth("grc")).status_code == 400
    incomplete = {"reviewer": "A CISO", "draft": c["draft"]}
    assert client.post(f"{url}/signoff", json=incomplete, headers=auth("ciso")).status_code == 400
    full = {k: ("done" if v == "TO BE COMPLETED" else v) for k, v in c["draft"].items()}
    body = {"reviewer": "A CISO", "draft": full}
    assert client.post(f"{url}/signoff", json=body, headers=auth("grc")).status_code == 403
    assert client.post(f"{url}/signoff", json=body, headers=auth("ciso")).status_code == 200
    r = client.post(f"{url}/sent", headers=auth("grc")).json()
    assert r["status"].startswith("sent") and r["data_subjects_due_at"]


def test_working_days_skip_friday_and_saturday():
    thursday = datetime(2026, 12, 3, tzinfo=timezone.utc)
    assert add_working_days(thursday, 3).day == 8
