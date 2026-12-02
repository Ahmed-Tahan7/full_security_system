import os

# Must be set BEFORE the app is imported.
os.environ["DATABASE_URL"] = "sqlite:///./test_grc.db"
os.environ["SERVICE_TOKENS"] = "grc:grc-token,red:red-token,blue:blue-token,ciso:ciso-token"
os.environ["SEED_ON_STARTUP"] = "1"

if os.path.exists("test_grc.db"):
    os.remove("test_grc.db")

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


def auth(name: str) -> dict:
    return {"Authorization": f"Bearer {name}-token"}
