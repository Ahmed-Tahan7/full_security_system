import json
from pathlib import Path
from fastapi import FastAPI

app = FastAPI(title="GRC Platform API")

ASSETS_FILE = Path(__file__).resolve().parent.parent / "data" / "assets.json"


@app.get("/api/v1/assets/profile")
def get_asset_profiles():
    with open(ASSETS_FILE, encoding="utf-8") as f:
        return json.load(f)