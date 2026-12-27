"""Shared fixtures. The real GRC app can only be imported once per session
(it builds its DB engine at import), so the fixture lives here."""
import os
import sys
from pathlib import Path

import pytest

GRC_ROOT = Path(__file__).resolve().parents[2] / "grc"
RED_TOKEN, BLUE_TOKEN = "red-token-test", "blue-token-test"


@pytest.fixture(scope="session")
def grc_app(tmp_path_factory):
    """The actual grc/app FastAPI app on a throwaway SQLite DB, as an
    httpx.Client (FastAPI TestClient). Skips if GRC deps aren't installed."""
    pytest.importorskip("fastapi")
    pytest.importorskip("sqlalchemy")
    if not GRC_ROOT.exists():
        pytest.skip("grc/ not present alongside red-team/")
    if "app.main" in sys.modules:
        pytest.skip("GRC app already imported with another config")
    db = tmp_path_factory.mktemp("grc") / "grc.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db.as_posix()}"
    os.environ["SERVICE_TOKENS"] = f"grc:grc-token-test,red:{RED_TOKEN},blue:{BLUE_TOKEN}"
    os.environ["SEED_ON_STARTUP"] = "1"
    sys.path.insert(0, str(GRC_ROOT))
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as http:
        yield http
