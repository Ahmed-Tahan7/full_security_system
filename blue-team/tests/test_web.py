"""Web attacks on Juice Shop: from a line of the web sensor to a linked report in GRC."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from blueteam import integration
from blueteam.__main__ import WebWatcher
from blueteam.detector import detect
from blueteam.integration import related_findings
from blueteam.models import load_config
from blueteam.normalizer import normalize_all
from blueteam.store import Store

START = datetime(2026, 1, 1, 10, tzinfo=timezone.utc)
RUN = "RUN-2026-001"
LOGIN = "/rest/user/login"
CUSTOMER = {"session": "aaa", "auth": "header", "token_alg": "RS256", "token_role": "customer"}


@pytest.fixture
def cfg(monkeypatch):
    for name in ("GRC_URL", "GRC_TOKEN", "EXERCISE_RUN_ID", "WEB_LOG"):
        monkeypatch.delenv(name, raising=False)
    cfg = load_config()
    cfg["response"]["live_actions"] = []
    return cfg


def log(*requests, start=START, step=1, run=RUN):
    """Lines as the web sensor writes them. Each request is (method, uri, status, other fields)."""
    lines = []
    for n, (method, uri, status, *more) in enumerate(requests):
        web = {"method": method, "uri": uri, "status": status, "src_ip": "172.18.0.1", "host": "127.0.0.1:3000",
               "origin": "", "session": "", "auth": "", "token_alg": "", "token_role": "", "run_id": run, "fields": [],
               "email": "", "role": "", "url": "", "order": "", **(more[0] if more else {})}
        time = start + timedelta(seconds=n * step)
        lines.append({"id": f"web-{time.timestamp()}-{n}", "timestamp": time.isoformat().replace("+00:00", "Z"),
                      "agent": {"name": "JUICESHOP"}, "web": web})
    return lines


def find(cfg, *requests, **options):
    events, skipped = normalize_all(log(*requests, **options))
    assert skipped == 0
    return detect(events, cfg)


# The requests the Red checks really send, with the weakness each finding names.
ATTACKS = {
    "sqli": ([("POST", LOGIN, 200, {"email": "' OR (SELECT COUNT(*) FROM Products WHERE name LIKE '%a%')>0--"})], "T1190", "CWE-89"),
    "sqli comment": ([("POST", LOGIN, 401, {"email": "admin'--"})], "T1190", "CWE-89"),
    "stack trace": ([("POST", LOGIN, 500, {"email": "' UNION SELECT NULL--"})], "T1190", "CWE-209"),
    "nosqli": ([("GET", "/rest/products/search?q=%7B%22$ne%22:null%7D", 200)], "T1190", "CWE-943"),
    "xss": ([("GET", "/rest/products/search?q=%3Cimg%20src=x%20onerror=alert(1)%3E", 200)], "T1059.007", "CWE-79"),
    "traversal": ([("GET", "/ftp/..%252f..%252fpackage.json", 403)], "T1083", "CWE-22"),
    "absolute path": ([("GET", "/ftp//juice-shop/package.json", 404)], "T1083", "CWE-22"),
    "code": ([("POST", "/b2b/v2/orders", 200, {**CUSTOMER, "order": "--- !<tag:yaml.org,2002:js/function> 'function (){}'"})], "T1059", "CWE-78"),
    "ssrf": ([("POST", "/profile/image/url", 302, {"auth": "cookie", "session": "a", "url": "http://host.docker.internal:5000/x"})], "T1090", "CWE-918"),
    "jwt": ([("GET", "/api/Users/", 401, {**CUSTOMER, "token_alg": "none"})], "T1548", "CWE-347"),
    "mass assignment": ([("POST", "/api/Users", 201, {"email": "a@b.c", "role": "admin"})], "T1068", "CWE-915"),
    "privesc": ([("GET", "/api/Users/", 200, CUSTOMER)], "T1068", "CWE-269"),
    "price": ([("POST", "/api/BasketItems/", 200, {**CUSTOMER, "fields": ["BasketId", "ProductId", "price"]})], "T1565", "CWE-840"),
    "idor": ([("GET", "/rest/basket/1", 200, CUSTOMER), ("GET", "/rest/basket/2", 200, CUSTOMER)], "T1078", "CWE-639"),
    "bola": ([("GET", "/rest/track-order/5267-ab", 200)], "T1078", "CWE-639"),
    "cors": ([("GET", "/rest/user/whoami", 200, {"origin": "http://evil-attacker.example"})], "T1189", "CWE-942"),
    "csrf": ([("POST", "/api/BasketItems/", 401, {"session": "a", "auth": "cookie"})], "T1189", "CWE-352"),
    "redirect": ([("GET", "/redirect?to=http://evil-attacker.example", 406)], "T1204", "CWE-601"),
    "race": ([("POST", "/rest/basket/6/checkout", 200, CUSTOMER)] * 5, "T1499", "CWE-362"),
}


@pytest.mark.parametrize("name", ATTACKS)
@pytest.mark.parametrize("run", [RUN, ""])
def test_attack_is_found_with_and_without_a_run_id(cfg, name, run):
    requests, technique, weakness = ATTACKS[name]
    incidents = find(cfg, *requests, run=run, step=0.1)
    match = [i for i in incidents if i.technique == technique and weakness in i.facts["weaknesses"]]
    assert len(match) == 1 and len(incidents) == 1
    assert match[0].exercise_run_id == run and match[0].host == "JUICESHOP"


def test_normal_shopping_is_quiet(cfg):
    mine = {**CUSTOMER, "origin": "http://127.0.0.1:3000"}
    assert find(cfg,
                ("GET", "/", 200), ("GET", "/rest/products/search?q=", 200), ("GET", "/rest/products/search?q=ben+and+jerry's", 200),
                ("GET", "/ftp/legal.md", 200), ("GET", "/assets/public/images/products/apple_juice.jpg", 200),
                ("GET", "/socket.io/?EIO=4&transport=polling&t=O'x", 200),
                ("POST", "/api/Users/", 201, {"email": "d'or@mail.com", "origin": "http://127.0.0.1:3000"}),
                ("POST", LOGIN, 401, {"email": "pat.o'neil@mail.com"}), ("POST", LOGIN, 200, {"email": "pat.o'neil@mail.com"}),
                ("GET", "/rest/basket/6", 200, mine), ("GET", "/rest/basket/6", 200, mine),
                ("POST", "/api/BasketItems/", 200, {**mine, "fields": ["ProductId", "BasketId", "quantity"]}),
                ("POST", "/rest/basket/6/checkout", 200, mine), ("GET", "/rest/track-order/5267-ab", 200, mine),
                ("GET", "/redirect?to=https://github.com/juice-shop/juice-shop", 302),
                ("POST", "/profile/image/url", 302, {**mine, "url": "https://example.com/me.png"}),
                ("GET", "/api/Users/", 200, {**mine, "token_role": "admin"})) == []


def test_password_guessing_on_the_web_login_uses_the_normal_rule(cfg):
    found = find(cfg, *[("POST", LOGIN, 401, {"email": "admin@juice-sh.op"})] * 10)
    assert [i.technique for i in found] == ["T1110.001"]
    assert found[0].exercise_run_id == RUN and found[0].users == ["admin@juice-sh.op"]


def test_two_exercises_are_not_mixed(cfg):
    lines = log(*ATTACKS["sqli"][0]) + log(*ATTACKS["sqli"][0], start=START + timedelta(minutes=1), run="RUN-2026-002")
    assert {i.exercise_run_id for i in detect(normalize_all(lines)[0], cfg)} == {RUN, "RUN-2026-002"}


def test_a_made_up_run_id_is_not_trusted_and_broken_lines_are_counted(cfg):
    assert find(cfg, *ATTACKS["sqli"][0], run="<script>")[0].exercise_run_id == ""
    assert normalize_all([{"web": {}}, {"web": None}, {"web": {"method": "GET"}, "id": "1"}]) == ([], 3)


# From the log file to GRC

class FakeGRC:
    def __init__(self):
        self.findings, self.posts = [], []

    def get(self, url, **_):
        return self.reply(self.findings if url.endswith("/remediation") else
                          [{"asset_id": "AST-002", "ip_or_url": None, "criticality_tier": "High", "mtd_minutes": 240,
                            "rpo_minutes": 30, "applicable_standards": []}])

    def post(self, url, json, headers, **_):
        assert headers["X-Exercise-Run-ID"] == json["exercise_run_id"]
        self.posts.append(json)
        return self.reply({"status": "accepted"})

    @staticmethod
    def reply(data):
        return type("Reply", (), {"status_code": 200, "text": "", "raise_for_status": lambda s: None, "json": lambda s: data})()


def finding(cwe="CWE-89", run=RUN, asset="AST-002", id="f-1"):
    return {"finding_id": id, "exercise_run_id": run, "target_asset": asset, "cwe_id": cwe, "mitre_technique_id": "T1190"}


@pytest.fixture
def grc(monkeypatch):
    fake = FakeGRC()
    monkeypatch.setattr(integration.requests, "get", fake.get)
    monkeypatch.setattr(integration.requests, "post", fake.post)
    return fake


@pytest.fixture
def watcher(cfg, tmp_path):
    cfg["integration"].update(grc_url="http://grc", grc_token="t", assets_cache=str(tmp_path / "a.json"))
    return WebWatcher(tmp_path / "access.jsonl", cfg, Store(tmp_path / "blue.db"))


def append(watcher, lines, end="\n"):
    with watcher.log.path.open("a", encoding="utf-8", newline="\n") as file:
        file.write("\n".join(map(json.dumps, lines)) + end)


def test_attack_is_reported_once_and_linked_when_the_finding_arrives(watcher, grc):
    assert watcher.step() == []                                   # no log file yet
    append(watcher, log(*ATTACKS["sqli"][0], start=datetime.now(timezone.utc)))
    watcher.step()
    report = grc.posts[0]
    assert (report["exercise_run_id"], report["target_asset"], report["mitre_technique_id"]) == (RUN, "AST-002", "T1190")
    assert report["mttd_sec"] is not None and "related_finding_ids" not in report
    watcher.step()
    assert len(grc.posts) == 1                                    # nothing changed, nothing sent

    grc.findings = [finding(), finding("CWE-942", id="other-weakness"), finding(run="RUN-2026-009", id="other-run"),
                    finding(asset="AST-001", id="other-asset")]
    watcher.step()
    assert grc.posts[1]["related_finding_ids"] == ["f-1"] and grc.posts[1]["version"] > report["version"]
    assert grc.posts[1]["incident_id"] == report["incident_id"]

    grc.findings = []                                             # a retest showed that it is fixed
    watcher.step()
    assert len(grc.posts) == 2 and watcher.store.sent_links(report["incident_id"]) == {"f-1"}


def test_old_requests_have_no_detection_time(watcher, grc):
    append(watcher, log(*ATTACKS["sqli"][0]))
    watcher.step()
    assert grc.posts[0]["mttd_sec"] is None


def test_a_half_written_line_is_read_when_it_is_complete(watcher, grc):
    line = log(*ATTACKS["sqli"][0])
    append(watcher, line, end="")
    watcher.step()
    assert grc.posts == []
    append(watcher, [], end="\n")
    watcher.step()
    assert len(grc.posts) == 1


def test_a_web_attack_blocks_the_address_but_never_touches_accounts(watcher, grc):
    users = [("POST", LOGIN, 401, {"email": f"u{n}@mail.com"}) for n in range(9)] + [("POST", LOGIN, 200, {"email": "u3@mail.com"})]
    append(watcher, log(*ATTACKS["sqli"][0], *users))
    watcher.step()
    assert {i["technique"] for i in watcher.store.incidents()} == {"T1190", "T1110.003"}
    assert {(a["kind"], a["status"]) for a in watcher.store.actions()} == {("block_ip", "simulated")}


def test_incidents_without_a_known_weakness_are_linked_by_technique():
    body = {"exercise_run_id": RUN, "target_asset": "AST-005", "mitre_technique_id": "T1190"}
    assert related_findings(body, [], [finding(asset="AST-005")]) == {"f-1"}
    assert related_findings({**body, "mitre_technique_id": "T1110.003"}, [], [finding(asset="AST-005")]) == set()


def test_two_exercises_from_one_address_are_never_one_case(cfg):
    """One approval counts for a whole case, so it must not reach into another run."""
    attack = ("POST", LOGIN, 200, {"email": "' or 1=1--"})
    scan = ("GET", "/ftp/..%252fpackage.json", 403)
    lines = log(attack, scan) + log(attack, scan, start=START + timedelta(minutes=20), run="RUN-2026-002")
    incidents = detect(normalize_all(lines)[0], cfg)
    cases = {}
    for i in incidents:
        cases.setdefault(i.case_id, set()).add(i.exercise_run_id)
    assert len(incidents) == 4 and sorted(map(sorted, cases.values())) == [["RUN-2026-001"], ["RUN-2026-002"]]
