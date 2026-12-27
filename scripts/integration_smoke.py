"""
Purple-team integration smoke test: proves the three parts work together.

  1. Blue reads the asset register from GRC           (real blueteam.integration)
  2. Red attacks Juice Shop, confirms SQL injection
     and posts the finding to GRC                     (real redteam check and GRCClient)
  3. Blue sees that attack in the web traffic by
     itself and posts an incident to GRC              (the running blue container)
  4. GRC holds an incident that names Red's finding

Nothing is made up here: the attack, the detection and the link are the real ones, so this
fails if any seam (tokens, schema, asset ids, sensor, detection, linking) breaks.

Run after `docker compose up -d --build`:  python scripts/integration_smoke.py
Env (also read from .env): GRC_BASE_URL (default http://127.0.0.1:8000), GRC_TOKEN_RED/BLUE/GRC,
     EXERCISE_RUN_ID (default RUN-2026-001), JUICE_SHOP_URL (default http://127.0.0.1:3000).
"""
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "red-team"))
sys.path.insert(0, str(ROOT / "blue-team"))

if (ROOT / ".env").exists():  # the tokens the stack was started with
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        key, found, value = line.split(" #", 1)[0].partition("=")
        if found and not key.lstrip().startswith("#"):
            os.environ.setdefault(key.strip(), value.strip())

BASE = os.getenv("GRC_BASE_URL", "http://127.0.0.1:8000")
RUN_ID = os.getenv("EXERCISE_RUN_ID", "RUN-2026-001")
RED_TOKEN = os.getenv("GRC_TOKEN_RED", "change-me-red")
BLUE_TOKEN = os.getenv("GRC_TOKEN_BLUE", "change-me-blue")
GRC_TOKEN = os.getenv("GRC_TOKEN_GRC", "change-me-grc")
ASSET = "AST-002"
SHOP = os.getenv("JUICE_SHOP_URL", "http://127.0.0.1:3000")
WAIT_SECONDS = 45  # Blue looks at the traffic every 5 seconds


def _ok(msg):
    print(f"  [ok] {msg}")


def _grc_list(path):
    req = urllib.request.Request(f"{BASE}{path}", headers={"Authorization": f"Bearer {GRC_TOKEN}"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)


def step_blue_reads_register():
    from blueteam.models import load_config
    from blueteam.integration import load_assets
    os.environ["GRC_URL"] = BASE
    os.environ["GRC_TOKEN"] = BLUE_TOKEN
    cfg = load_config()
    assets, note = load_assets(cfg)
    assert assets, "Blue got no assets from GRC"
    assert not note, f"Blue could not use GRC's live register: {note}"
    _ok(f"Blue read {len(assets)} assets from GRC (live, no fallback)")


def step_red_attacks_and_reports():
    from redteam.integration.grc_client import GRCClient
    from redteam.report.finding import build_finding
    from redteam.verify.sqli_check import verify_blind_sqli_time_based
    os.environ["GRC_BASE_URL"], os.environ["GRC_RED_TOKEN"] = BASE, RED_TOKEN
    grc = GRCClient.from_env()
    grc.fetch_profiles()
    assert ASSET in grc.profiles, f"{ASSET} not in GRC register"
    evidence = verify_blind_sqli_time_based(SHOP, run_id=RUN_ID)
    assert evidence["confirmed"], f"The SQL injection on {SHOP} did not work: HTTP {evidence['status_code']}"
    _ok(f"Red logged in to {SHOP} through SQL injection")
    finding = build_finding("sqli", ASSET, RUN_ID, evidence)
    result = grc.post_finding(finding)
    assert result.stored, f"GRC did not accept the finding: {result.status} {result.reason}"
    _ok(f"Red posted finding {finding.finding_id[:8]} -> {result.status} (v{result.version})")
    grc.close()
    return finding.finding_id


def step_blue_detects_and_links(finding_id):
    deadline = time.monotonic() + WAIT_SECONDS
    while time.monotonic() < deadline:
        for incident in _grc_list("/api/v1/incidents"):
            if finding_id in (incident.get("related_finding_ids") or []):
                assert incident["exercise_run_id"] == RUN_ID, "The incident belongs to another run"
                assert incident["target_asset"] == ASSET, "The incident is on another asset"
                _ok(f"Blue detected the attack ({incident['mitre_technique_id']}) and linked incident "
                    f"{incident['incident_id'][:8]} to the finding")
                return
        time.sleep(2)
    raise AssertionError(f"No Blue incident named the finding within {WAIT_SECONDS} s. "
                         "Look at: docker compose logs blue web-sensor")


def main():
    print(f"Purple-team integration smoke @ {BASE}  run={RUN_ID}")
    try:
        step_blue_reads_register()
        step_blue_detects_and_links(step_red_attacks_and_reports())
    except AssertionError as exc:
        print(f"\nINTEGRATION FAILED: {exc}")
        return 1
    except Exception as exc:
        print(f"\nINTEGRATION ERROR: {type(exc).__name__}: {exc}")
        return 2
    print("\nAll three parts are linked: Red's finding and Blue's incident meet in GRC.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
