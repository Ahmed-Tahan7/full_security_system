"""
A3 GRC client tests, in two layers:

1. Real GRC: the actual grc/app FastAPI app on a throwaway SQLite DB, driven
   through FastAPI's TestClient (an httpx.Client injected into GRCClient).
   Proves accept / dedupe / version bump / stale / quarantine / auth / retest
   against GRC's real ingest rules. Skips if fastapi/sqlalchemy or grc/ are
   missing.
2. Mock transport: retries, backoff, and network failures, which the real
   app can't easily simulate.
"""
import json
import os
import sys
import uuid
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

from redteam.integration.grc_client import (
    GRCAuthError, GRCClient, GRCUnavailableError, SchemaRejectedError,
    StaleVersionError, UnknownAssetError,
)
from redteam.report.finding import Finding, build_finding

GRC_ROOT = Path(__file__).resolve().parents[2] / "grc"
RED, BLUE = "red-token-test", "blue-token-test"
PROFILES = json.loads(
    (Path(__file__).resolve().parents[1] / "contracts" / "mock" / "valid" / "asset_profiles.json").read_text()
)


def _confirmed(asset="AST-002", **poc):
    return build_finding("sqli", asset, "RUN-2026-001",
                         {"confirmed": True, "evidence_ref": "EV-1", **poc})


# ===================================================== 1. against real GRC

@pytest.fixture(scope="module")
def grc_app(tmp_path_factory):
    pytest.importorskip("fastapi")
    pytest.importorskip("sqlalchemy")
    if not GRC_ROOT.exists():
        pytest.skip("grc/ not present alongside red-team/")
    if "app.main" in sys.modules:
        pytest.skip("GRC app already imported with another config")
    db = tmp_path_factory.mktemp("grc") / "grc.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db.as_posix()}"
    os.environ["SERVICE_TOKENS"] = f"grc:grc-token-test,red:{RED},blue:{BLUE}"
    os.environ["SEED_ON_STARTUP"] = "1"
    sys.path.insert(0, str(GRC_ROOT))
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as http:
        yield http


@pytest.fixture
def grc(grc_app):
    return GRCClient(token=RED, http=grc_app, sleep=lambda s: None)


def test_fetch_profiles_caches_register(grc):
    profiles = grc.fetch_profiles()
    assert {"AST-001", "AST-002"} <= set(profiles)
    assert profiles["AST-001"]["criticality_tier"] in {"Critical", "High", "Medium", "Low"}


def test_get_profile_unknown_is_none(grc):
    assert grc.get_profile("AST-099") is None


def test_new_finding_accepted_201(grc):
    r = grc.post_finding(_confirmed())
    assert (r.http_status, r.status, r.version) == (201, "accepted", 1)


def test_unchanged_finding_is_never_reposted(grc):
    f = _confirmed()
    grc.post_finding(f)
    r = grc.post_finding(f)
    assert r.status == "skipped" and r.http_status is None


def test_changed_finding_goes_out_as_next_version(grc):
    f = _confirmed()
    grc.post_finding(f)
    r = grc.post_finding(replace(f, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"))
    assert (r.http_status, r.status, r.version) == (201, "accepted", 2)


def test_restarted_client_resend_is_duplicate_not_stale(grc_app, tmp_path):
    """Ledger persisted to disk: a fresh process re-sends the identical
    payload (same version + timestamp), which GRC ignores as a duplicate."""
    ledger = tmp_path / "ledger.json"
    f = _confirmed()
    first = GRCClient(token=RED, http=grc_app, ledger_path=ledger)
    first.post_finding(f)
    first.ledger[f.finding_id]["stored"] = False  # pretend the 201 was lost
    first._save_ledger()
    second = GRCClient(token=RED, http=grc_app, ledger_path=ledger)
    r = second.post_finding(f)
    assert (r.http_status, r.status) == (200, "duplicate_ignored")


def test_lost_ledger_gets_409_stale_and_grc_state_kept(grc_app):
    f = _confirmed()
    GRCClient(token=RED, http=grc_app).post_finding(f)
    amnesiac = GRCClient(token=RED, http=grc_app)  # no ledger: thinks v1 is new
    with pytest.raises(StaleVersionError):
        amnesiac.post_finding(replace(f, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
    assert amnesiac.history(f.finding_id)[-1]["outcome"] == "rejected_stale"


def test_asset_not_in_profile_refused_locally(grc):
    grc.fetch_profiles()
    with pytest.raises(UnknownAssetError):
        grc.post_finding(_confirmed(asset="AST-099"))


def test_stale_cache_unknown_asset_is_quarantined_202(grc):
    grc.fetch_profiles()
    grc.profiles["AST-099"] = {"asset_id": "AST-099"}  # register changed under us
    r = grc.post_finding(_confirmed(asset="AST-099"))
    assert (r.http_status, r.status, r.stored) == (202, "quarantined", False)


def test_bad_token_401(grc_app):
    with pytest.raises(GRCAuthError, match="401"):
        GRCClient(token="nope", http=grc_app).fetch_profiles()


def test_blue_account_cannot_post_findings_403(grc_app):
    blue = GRCClient(token=BLUE, http=grc_app)
    blue.fetch_profiles()  # blue may read the register...
    with pytest.raises(GRCAuthError, match="403"):  # ...but not submit findings
        blue.post_finding(_confirmed())


def test_retest_fixed_reposts_disproved_and_keeps_history(grc):
    f = _confirmed()
    grc.post_finding(f)
    seen = {}

    def rerun(poc):
        seen["poc"] = poc
        return {"confirmed": False}

    result = grc.retest(f.finding_id, rerun)
    assert seen["poc"] == f.verified_poc          # replays the stored PoC
    assert not result.still_vulnerable
    assert (result.post.status, result.post.version) == ("accepted", 2)
    events = [(h["event"], h.get("exploit_status")) for h in grc.history(f.finding_id)]
    assert events == [("post", "confirmed"), ("post", "disproved"), ("retest", None)]


def test_retest_still_vulnerable_posts_nothing(grc):
    f = _confirmed()
    grc.post_finding(f)
    result = grc.retest(f.finding_id, lambda poc: {"confirmed": True})
    assert result.still_vulnerable and result.post.status == "skipped"


# ===================================================== 2. mock transport

def _mock_client(handler, **kw):
    sleeps = []
    http = httpx.Client(transport=httpx.MockTransport(handler), base_url="http://grc.test")
    c = GRCClient(token=RED, http=http, sleep=sleeps.append, **kw)
    c.profiles = {p["asset_id"]: p for p in PROFILES}
    return c, sleeps


def _accepting(req):
    body = json.loads(req.content)
    return httpx.Response(201, json={"status": "accepted", "id": body["finding_id"],
                                     "version": body["version"], "reason": None})


def test_retries_5xx_with_exponential_backoff():
    calls = []

    def handler(req):
        calls.append(1)
        return httpx.Response(503) if len(calls) < 3 else _accepting(req)

    c, sleeps = _mock_client(handler, backoff=0.5)
    assert c.post_finding(_confirmed()).status == "accepted"
    assert sleeps == [0.5, 1.0]


def test_network_errors_retried_then_give_up():
    def handler(req):
        raise httpx.ConnectError("refused", request=req)

    c, sleeps = _mock_client(handler, max_retries=2)
    with pytest.raises(GRCUnavailableError, match="3 attempts"):
        c.post_finding(_confirmed())
    assert len(sleeps) == 2


def test_failed_post_is_resent_identically_not_as_new_version():
    sent = []

    def handler(req):
        sent.append(json.loads(req.content))
        if len(sent) <= 4:  # first call exhausts all retries
            return httpx.Response(503)
        return _accepting(req)

    c, _ = _mock_client(handler)
    f = _confirmed()
    with pytest.raises(GRCUnavailableError):
        c.post_finding(f)
    assert c.post_finding(f).status == "accepted"
    assert sent[0] == sent[-1]  # same version AND timestamp


def test_422_not_retried():
    calls = []

    def handler(req):
        calls.append(1)
        return httpx.Response(422, json={"detail": "bad"})

    c, _ = _mock_client(handler)
    with pytest.raises(SchemaRejectedError):
        c.post_finding(_confirmed())
    assert len(calls) == 1


def test_invalid_payload_never_leaves_the_client():
    def handler(req):
        raise AssertionError("should not have sent anything")

    c, _ = _mock_client(handler)
    bad = _confirmed()
    bad.cvss_vector = "not-a-vector"  # bypasses build_finding's metadata
    with pytest.raises(SchemaRejectedError, match="cvss_vector"):
        c.post_finding(bad)


def test_token_required():
    with pytest.raises(ValueError, match="token"):
        GRCClient(token="")
