import json
import re
import time
import uuid
from pathlib import Path

import pytest

from blueteam.store import Store

STATIC = Path(__file__).resolve().parents[1] / "static"


def wait(client, *states):
    for _ in range(200):
        job = client.get("/api/red/job").json()["job"]
        if job["status"] in states:
            return job
        time.sleep(0.05)
    raise AssertionError(f"still {job['status']}: {job['message']}")


def plan(client, run_id, checks=("sqli", "idor")):
    r = client.post("/api/red/runs", json={"run_id": run_id, "checks": list(checks), "targets": "AST-002=http://127.0.0.1:3000"})
    assert r.status_code == 200, r.text
    return wait(client, "awaiting_approval", "rejected", "error")


# ---------------------------------------------------------------- access
READS = ["status", "me", "grc/findings", "blue/state", "red/job", "red/runs", "red/options"]


@pytest.mark.parametrize("path", READS)
def test_nothing_is_readable_without_signing_in(client, path):
    assert client.get(f"/api/{path}").status_code == 401


def test_a_wrong_token_is_refused(client):
    assert client.post("/api/login", json={"name": "Sam", "token": "nope"}).status_code == 403


def test_roles_add_up_and_sign_out_ends_them(sign_in):
    c = sign_in("red", "ciso")
    assert c.get("/api/me").json() == {"name": "Sam", "roles": ["ciso", "red"]}
    c.post("/api/logout")
    assert c.get("/api/me").status_code == 401


def test_the_console_password_opens_everything_at_once(client):
    r = client.post("/api/login", json={"name": "Sam", "token": "one-password"})
    assert r.status_code == 200 and r.json()["roles"] == ["blue", "ciso", "grc", "red"]
    client.headers["X-Console-Session"] = r.json()["session"]
    # Past the role check of every team: what fails now is only the request itself.
    assert client.post("/api/red/job/reject").status_code == 409
    assert client.post("/api/blue/actions/none/decide", json={"approve": True, "person": "Sam"}).status_code == 404
    assert client.post("/api/grc/treatments", json={}).status_code == 422
    assert client.post("/api/grc/treatments/9999/signoff", json={"ciso_name": "Sam", "rationale": "ok"},
                       headers={"X-Role": "ciso"}).status_code == 400


def test_without_a_console_password_only_tokens_work(monkeypatch):
    from fastapi.testclient import TestClient

    from console.app import create_app
    monkeypatch.setenv("CONSOLE_PASSWORD", "")
    with TestClient(create_app(red=object())) as c:
        assert c.post("/api/login", json={"name": "Sam", "token": "one-password"}).status_code == 403
        assert c.post("/api/login", json={"name": "Sam", "token": " "}).status_code == 403


def test_every_role_reads_everything_but_acts_only_as_itself(sign_in):
    c = sign_in("blue")
    assert all(c.get(f"/api/{p}").status_code == 200 for p in READS)
    assert c.post("/api/red/runs", json={"run_id": "RUN-2026-090"}).status_code == 403
    assert c.post("/api/grc/treatments", json={}).status_code == 403
    assert c.post("/api/grc/treatments/1/signoff", json={}, headers={"X-Role": "ciso"}).status_code == 403
    c = sign_in("grc")
    assert c.post("/api/blue/send").status_code == 403
    assert c.post("/api/grc/treatments/1/signoff", json={"ciso_name": "x", "rationale": "x"},
                  headers={"X-Role": "ciso"}).status_code == 403


def test_other_host_names_and_path_tricks_are_refused(sign_in):
    c = sign_in("grc")
    assert c.get("/api/me", headers={"Host": "evil.example"}).status_code == 400
    assert c.get("/api/grc/%2e%2e/%2e%2e/health").status_code in (400, 404)


def test_no_cookie_is_set_because_lab_apps_share_the_host(client, sign_in):
    sign_in("grc")
    assert not client.cookies


def test_grc_down_is_explained_not_a_crash(monkeypatch):
    from fastapi.testclient import TestClient

    from console.app import create_app
    from console.tests.conftest import TOKENS
    monkeypatch.setenv("GRC_BASE_URL", "http://127.0.0.1:9")
    with TestClient(create_app(red=object())) as c:
        c.headers["X-Console-Session"] = c.post("/api/login", json={"name": "S", "token": TOKENS["grc"]}).json()["session"]
        r = c.get("/api/grc/findings")
        assert r.status_code == 502 and "not reachable" in r.json()["detail"]


# ---------------------------------------------------------------- red
def test_red_run_from_plan_to_grc_and_retest(sign_in, lab):
    c = sign_in("red")
    job = plan(c, "RUN-2026-011")
    assert job["status"] == "awaiting_approval" and len(job["plan"]) >= 2
    assert lab.calls == []  # nothing fires before approval

    first = next(a for a in job["plan"] if a["check"] == "sqli")
    assert c.post("/api/red/job/approve", json={"action_ids": [first["id"]]}).status_code == 200
    job = wait(c, "completed", "error")
    assert job["status"] == "completed", job["message"]
    assert lab.calls == ["sqli"] and job["posts"][0]["status"] == "accepted"
    found = [f for f in c.get("/api/grc/findings").json() if f["exercise_run_id"] == "RUN-2026-011"]
    assert len(found) == 1 and found[0]["exploit_status"] == "confirmed"

    detail = c.get("/api/red/runs/RUN-2026-011").json()
    assert detail["summary"]["approver"] == "Sam" and set(detail["reports"]) == {"technical", "executive", "sarif"}
    assert "RUN-2026-011" in c.get("/api/red/runs/RUN-2026-011/report/technical").text

    lab.vulnerable = False
    assert c.post("/api/red/runs/RUN-2026-011/retest", json={"finding_ids": [found[0]["finding_id"]]}).status_code == 200
    assert wait(c, "completed", "inconclusive", "error")["status"] == "completed"
    after = next(f for f in c.get("/api/grc/findings").json() if f["finding_id"] == found[0]["finding_id"])
    assert after["exploit_status"] == "disproved" and after["version"] == 2


def test_autonomous_run_needs_no_approval(sign_in, lab):
    c = sign_in("red")
    r = c.post("/api/red/runs", json={"run_id": "RUN-2026-040", "checks": ["sqli"],
                                      "targets": "AST-002=http://127.0.0.1:3000", "auto": True})
    assert r.status_code == 200, r.text
    job = wait(c, "completed", "error")  # no approve call in between
    assert job["status"] == "completed", job["message"]
    assert lab.calls == ["sqli"]
    detail = c.get("/api/red/runs/RUN-2026-040").json()
    assert detail["summary"]["approver"] == "autonomous-agent"
    found = [f for f in c.get("/api/grc/findings").json() if f["exercise_run_id"] == "RUN-2026-040"]
    assert len(found) == 1 and found[0]["exploit_status"] == "confirmed"


def test_autonomous_still_refuses_a_target_outside_the_lab(sign_in, lab):
    c = sign_in("red")
    c.post("/api/red/runs", json={"run_id": "RUN-2026-041", "checks": ["sqli"],
                                  "targets": "AST-002=http://example.com", "auto": True})
    job = wait(c, "rejected", "completed", "error")
    assert job["status"] == "rejected" and lab.calls == []  # the allowlist drops it before anything runs


def test_operator_can_authorize_a_host_then_attack_it(sign_in, lab):
    c = sign_in("red")
    scope = c.get("/api/red/scope").json()
    assert scope["authorized"] == [] and any("127.0.0.1" in x for x in scope["lab"])
    # Out of scope until authorized: the autonomous run is dropped before anything fires.
    c.post("/api/red/runs", json={"run_id": "RUN-2026-050", "checks": ["sqli"],
                                  "targets": "AST-002=http://app.example.com", "auto": True})
    assert wait(c, "rejected", "completed", "error")["status"] == "rejected" and lab.calls == []
    # Authorize it (the page collected the "I am authorized" confirmation), then it runs.
    r = c.post("/api/red/scope", json={"host": "https://app.example.com/login"})
    assert r.status_code == 200 and r.json()["authorized"] == ["app.example.com"]
    c.post("/api/red/runs", json={"run_id": "RUN-2026-051", "checks": ["sqli"],
                                  "targets": "AST-002=http://app.example.com", "auto": True})
    assert wait(c, "completed", "error")["status"] == "completed" and lab.calls == ["sqli"]


def test_authorized_host_persists_to_disk_and_can_be_removed(sign_in, lab, tmp_path):
    from redteam.transport import allowlist

    from console.red import RedRuns
    c = sign_in("red")
    assert c.post("/api/red/scope", json={"host": "app.example.com"}).status_code == 200
    assert (tmp_path / "runs" / "scope.json").exists()
    # A fresh Red side on the same folder reloads the authorized host from disk.
    allowlist._RUNTIME_HOSTS.clear()
    assert RedRuns(tmp_path / "runs", executor=lab).scope()["authorized"] == ["app.example.com"]
    assert c.post("/api/red/scope/remove", json={"host": "app.example.com"}).json()["authorized"] == []


def test_scope_is_read_by_all_but_changed_only_by_red_and_rejects_nonsense(sign_in):
    c = sign_in("blue")
    assert c.get("/api/red/scope").status_code == 200
    assert c.post("/api/red/scope", json={"host": "app.example.com"}).status_code == 403
    assert c.post("/api/red/scope/remove", json={"host": "app.example.com"}).status_code == 403
    c = sign_in("red")
    assert c.post("/api/red/scope", json={"host": "not a host"}).status_code == 409
    assert c.post("/api/red/scope", json={"host": "127.0.0.1"}).status_code == 409  # lab is already in scope


def test_a_run_id_that_grc_already_knows_is_not_suggested(sign_in, grc):
    from console.tests.conftest import TOKENS
    c = sign_in("red")
    for run_id in ("RUN-2026-001", "RUN-2026-800"):  # the first is EXERCISE_RUN_ID
        grc.post("/api/v1/findings", headers={"Authorization": f"Bearer {TOKENS['red']}"}, json={
            "finding_id": str(uuid.uuid4()), "exercise_run_id": run_id, "target_asset": "AST-001", "cwe_id": "CWE-89",
            "stride_category": "Tampering", "mitre_technique_id": "T1190", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "exploit_status": "confirmed", "verified_poc": {"x": 1}, "version": 1, "timestamp": "2026-12-27T04:00:00Z"}).raise_for_status()
    assert c.get("/api/red/options").json()["suggested_run_id"] == "RUN-2026-801"


def test_red_refuses_bad_requests(sign_in, lab):
    c = sign_in("red")
    assert c.post("/api/red/runs", json={"run_id": "../../x"}).status_code == 409
    assert c.post("/api/red/runs", json={"run_id": "RUN-2026-012", "checks": ["nope"]}).status_code == 409
    assert c.post("/api/red/job/approve", json={"action_ids": ["A1"]}).status_code == 409
    assert c.get("/api/red/runs/RUN-2026-999").status_code == 409
    plan(c, "RUN-2026-012")
    assert c.post("/api/red/runs", json={"run_id": "RUN-2026-013"}).status_code == 409  # one at a time
    assert c.post("/api/red/job/approve", json={"action_ids": []}).status_code == 409
    assert c.post("/api/red/job/approve", json={"action_ids": ["A99"]}).status_code == 409
    assert c.post("/api/red/job/reject").status_code == 200
    assert wait(c, "rejected") and lab.calls == []


def test_red_never_plans_a_target_outside_the_lab(sign_in):
    c = sign_in("red")
    c.post("/api/red/runs", json={"run_id": "RUN-2026-014", "checks": ["sqli"], "targets": "AST-002=http://example.com"})
    job = wait(c, "awaiting_approval", "rejected", "error")
    assert job["status"] == "rejected" and any("out of scope" in e.get("reason", "") for e in job["events"])


def test_red_run_can_be_stopped_and_keeps_its_evidence(sign_in, lab):
    c = sign_in("red")
    lab.delay = 0.6
    job = plan(c, "RUN-2026-015", ("sqli", "idor", "cors", "csrf"))
    c.post("/api/red/job/approve", json={"action_ids": [a["id"] for a in job["plan"]]})
    time.sleep(0.2)
    assert c.post("/api/red/job/stop").status_code == 200
    assert wait(c, "stopped", "completed", "error")["status"] == "stopped"
    assert len(lab.calls) < len(job["plan"])
    assert c.get("/api/red/runs/RUN-2026-015").json()["summary"]["status"] == "stopped"
    assert c.post("/api/red/runs", json={"run_id": "RUN-2026-015"}).status_code == 409  # never overwrites evidence


# ---------------------------------------------------------------- GRC
def test_treatment_goes_from_proposal_to_closed(sign_in, grc):
    from console.tests.conftest import TOKENS
    grc.post("/api/v1/findings", headers={"Authorization": f"Bearer {TOKENS['red']}"}, json={
        "finding_id": str(uuid.uuid4()), "exercise_run_id": "RUN-2026-020", "target_asset": "AST-001", "cwe_id": "CWE-89",
        "stride_category": "Tampering", "mitre_technique_id": "T1190", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "exploit_status": "confirmed", "verified_poc": {"x": 1}, "version": 1, "timestamp": "2026-12-27T04:00:00Z"})
    c = sign_in("grc", "ciso")
    risk = next(r for r in c.get("/api/grc/risks").json() if r["asset_id"] == "AST-001")
    made = c.post("/api/grc/treatments", json={"risk_id": risk["id"], "strategy": "mitigate", "owner": "Sam", "justification": "Fix it"})
    assert made.status_code == 201, made.text
    url = f"/api/grc/treatments/{made.json()['id']}"
    assert c.post(f"{url}/signoff", json={"ciso_name": "Sam", "rationale": "ok"}).status_code == 403  # as grc
    assert c.post(f"{url}/signoff", json={"ciso_name": "Sam", "rationale": "ok"}, headers={"X-Role": "ciso"}).status_code == 200
    assert c.post(f"{url}/close", json={"reviewer": "Sam", "evidence_ref": "EV-1"}).status_code == 200
    row = next(t for t in c.get("/api/grc/treatments").json() if t["id"] == made.json()["id"])
    assert row["status"] == "closed" and row["justification"] == "Fix it"


# ---------------------------------------------------------------- blue
def test_blue_action_is_approved_through_the_console(sign_in):
    c = sign_in("blue")
    from blueteam.__main__ import load, process
    from blueteam.models import ROOT
    cfg = c.blue_config()
    cfg["integration"]["grc_url"] = ""
    process(load(ROOT / "data/samples/synthetic_attacks.jsonl"), cfg, Store(cfg["paths"]["database"]), live=False)
    state = c.get("/api/blue/state").json()
    action = next(a for i in state["incidents"] for a in i["actions"] if a["can_decide"])
    r = c.post(f"/api/blue/actions/{action['action_id']}/decide", json={"approve": True, "person": "Sam"})
    assert r.status_code == 200 and r.json()["status"] == "simulated" and r.json()["decided_by"] == "Sam"
    assert c.post(f"/api/blue/actions/{action['action_id']}/decide", json={"approve": True, "person": "Sam"}).status_code == 409


def test_blue_links_its_web_incident_to_the_finding_of_the_same_run(sign_in, grc, monkeypatch, tmp_path):
    """The whole loop: Red confirms, Blue sees the request in the web log, GRC holds the link."""
    from datetime import datetime, timezone

    from blueteam import integration
    from blueteam.__main__ import WebWatcher
    monkeypatch.setattr(integration.requests, "get", lambda url, headers, timeout: grc.get(url, headers=headers))
    monkeypatch.setattr(integration.requests, "post", lambda url, json, headers, timeout: grc.post(url, json=json, headers=headers))
    c = sign_in("red")
    job = plan(c, "RUN-2026-030")
    c.post("/api/red/job/approve", json={"action_ids": [a["id"] for a in job["plan"]]})
    assert wait(c, "completed", "error")["status"] == "completed"

    log = tmp_path / "access.jsonl"
    web = {"method": "POST", "uri": "/rest/user/login", "status": 200, "src_ip": "172.18.0.1", "host": "127.0.0.1:3000",
           "run_id": "RUN-2026-030", "fields": ["email", "password"], "email": "' or 1=1--"}
    log.write_text(json.dumps({"id": "web-1", "timestamp": datetime.now(timezone.utc).isoformat(),
                               "agent": {"name": "JUICESHOP"}, "web": web}) + "\n", encoding="utf-8")
    cfg = c.blue_config()
    WebWatcher(log, cfg, Store(cfg["paths"]["database"])).step()

    def of_run(path):
        return [x for x in c.get(f"/api/grc/{path}").json() if x["exercise_run_id"] == "RUN-2026-030"]
    found = {f["cwe_id"]: f["finding_id"] for f in of_run("findings")}
    incident, = of_run("incidents")
    assert set(found) == {"CWE-89", "CWE-639"} and incident["related_finding_ids"] == [found["CWE-89"]]
    shown = next(i for i in c.get("/api/blue/state").json()["incidents"] if i["grc_incident_id"] == incident["incident_id"])
    assert shown["sent_at"] and shown["exercise_run_id"] == "RUN-2026-030"


# ---------------------------------------------------------------- page
def test_page_and_every_script_it_needs_are_served(client):
    page = client.get("/")
    assert page.status_code == 200 and "script-src" not in page.text
    assert "default-src 'self'" in page.headers["content-security-policy"]
    for file in STATIC.glob("*.js"):
        r = client.get(f"/static/{file.name}")
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/javascript")
        for used in re.findall(r"from '\./(.+?)'", file.read_text(encoding="utf-8")):
            assert (STATIC / used).exists()
