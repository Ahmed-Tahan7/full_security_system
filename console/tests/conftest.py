"""The console against the real GRC app, the real Blue API and the real Red agent.
Only the attacks are fake: no lab, no Docker and no model is needed."""
import atexit
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TMP = Path(tempfile.mkdtemp(prefix="console-test-"))
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
TOKENS = {r: f"{r}-test-token" for r in ("grc", "red", "blue", "ciso")}

# Set before any import: real environment variables win over the .env files.
os.environ |= {f"GRC_TOKEN_{r.upper()}": t for r, t in TOKENS.items()}
os.environ |= {
    "SERVICE_TOKENS": ",".join(f"{r}:{t}" for r, t in TOKENS.items()),
    "DATABASE_URL": f"sqlite:///{(TMP / 'grc.db').as_posix()}", "SEED_ON_STARTUP": "1", "MAPPING_LLM": "stub",
    "GRC_TOKEN": TOKENS["blue"], "GRC_URL": "http://grc.invalid", "SIMULATE_ALL": "1", "EXERCISE_RUN_ID": "RUN-2026-001",
    "RED_TARGET_URLS": "AST-002=http://127.0.0.1:3000", "RED_GRC_LEDGER": str(TMP / "ledger.json"),
    "CONSOLE_PASSWORD": "one-password", "LAB_EMAIL": "", "LAB_PASSWORD": "",
}
for part in ("", "grc", "red-team", "blue-team"):
    sys.path.insert(0, str(ROOT / part))

import httpx
import pytest
from fastapi.testclient import TestClient

from app.main import app as grc_app
from blueteam import api as blue_api
from blueteam.models import load_config
from console.app import create_app
from console.red import RedRuns
from redteam.transport.target_action import Observation


class Lab:
    """Stands in for the attack executor. `vulnerable` decides what the checks say."""

    def __init__(self):
        self.vulnerable, self.calls, self.delay = True, [], 0

    def __call__(self, action):
        self.calls.append(action.request["check"])
        time.sleep(self.delay)
        return Observation(status="ok", body={"confirmed": self.vulnerable, "evidence_ref": "EV-test", "request": "GET /"})


@pytest.fixture(scope="session")
def grc():
    with TestClient(grc_app) as client:
        yield client


@pytest.fixture
def lab():
    return Lab()


@pytest.fixture(autouse=True)
def _clean_runtime_scope():
    """The allowlist's run-time host set is process-global; keep tests independent."""
    from redteam.transport import allowlist
    allowlist._RUNTIME_HOSTS.clear()
    yield
    allowlist._RUNTIME_HOSTS.clear()


@pytest.fixture
def client(grc, lab, tmp_path):
    def blue_config():
        cfg = load_config()
        cfg["paths"]["database"] = str(tmp_path / "blue.db")
        return cfg

    blue_api.app.dependency_overrides[blue_api.config] = blue_config
    app = create_app(grc_transport=httpx.ASGITransport(app=grc_app), blue_transport=httpx.ASGITransport(app=blue_api.app),
                     red=RedRuns(tmp_path / "runs", http=grc, executor=lab))
    with TestClient(app) as c:
        c.blue_config = blue_config
        yield c
    blue_api.app.dependency_overrides.clear()


@pytest.fixture
def sign_in(client):
    def go(*roles):
        client.headers.pop("X-Console-Session", None)
        for role in roles:
            r = client.post("/api/login", json={"name": "Sam", "token": TOKENS[role]})
            assert r.status_code == 200, r.text
            client.headers["X-Console-Session"] = r.json()["session"]
        return client
    return go
