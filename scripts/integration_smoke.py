"""
Purple-team integration smoke test: proves the three parts work through GRC.

  1. Blue reads the asset register from GRC        (real blueteam.integration)
  2. Red posts a confirmed finding to GRC          (real redteam GRCClient)
  3. Blue posts an incident to GRC                 (real blueteam.integration)
  4. GRC holds the finding AND the incident, both under the same run id

Each leg uses that team's own code against the real GRC, so this fails if any
seam (tokens, schema, asset ids, run-id correlation) drifts.

Run after `docker compose up -d`:  python scripts/integration_smoke.py
Env: GRC_BASE_URL (default http://127.0.0.1:8000), GRC_TOKEN_RED/BLUE/GRC,
     EXERCISE_RUN_ID (default RUN-2026-001).
"""
import json
import os
import sys
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "red-team"))
sys.path.insert(0, str(ROOT / "blue-team"))

BASE = os.getenv("GRC_BASE_URL", "http://127.0.0.1:8000")
RUN_ID = os.getenv("EXERCISE_RUN_ID", "RUN-2026-001")
RED_TOKEN = os.getenv("GRC_TOKEN_RED", "change-me-red")
BLUE_TOKEN = os.getenv("GRC_TOKEN_BLUE", "change-me-blue")
GRC_TOKEN = os.getenv("GRC_TOKEN_GRC", "change-me-grc")
ASSET = "AST-002"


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
    return cfg


def step_red_posts_finding():
    from redteam.integration.grc_client import GRCClient
    from redteam.report.finding import build_finding
    os.environ["GRC_BASE_URL"], os.environ["GRC_RED_TOKEN"] = BASE, RED_TOKEN
    grc = GRCClient.from_env()
    grc.fetch_profiles()
    assert ASSET in grc.profiles, f"{ASSET} not in GRC register"
    finding = build_finding("sqli", ASSET, RUN_ID,
                            {"confirmed": True, "evidence_ref": "EV-smoke",
                             "request": "GET /rest/products/search?q=<payload>"})
    result = grc.post_finding(finding)
    assert result.stored, f"GRC did not accept the finding: {result.status} {result.reason}"
    _ok(f"Red posted finding {finding.finding_id[:8]} -> {result.status} (v{result.version})")
    grc.close()
    return finding.finding_id


def step_blue_posts_incident(cfg):
    from blueteam.integration import send_report
    incident = {
        "incident_id": str(uuid.uuid4()),
        "exercise_run_id": RUN_ID,
        "target_asset": ASSET,
        "mitre_technique_id": "T1190",
        "mttd_sec": 42, "mttc_sec": 180, "mttr_sec": 360,
        "containment_action": "block_ip:10.0.0.9",
        "residual_status": "closed",
        "version": 1,
        "timestamp": "2026-12-27T04:00:00Z",
    }
    status = send_report(incident, cfg)
    assert status == "accepted", f"GRC did not accept Blue's incident: {status}"
    _ok(f"Blue posted incident {incident['incident_id'][:8]} -> {status}")
    return incident["incident_id"]


def step_grc_correlates(finding_id, incident_id):
    findings = _grc_list("/api/v1/findings")
    incidents = _grc_list("/api/v1/incidents")
    f = [x for x in findings if x.get("exercise_run_id") == RUN_ID]
    i = [x for x in incidents if x.get("exercise_run_id") == RUN_ID]
    assert f, f"GRC holds no finding for {RUN_ID}"
    assert i, f"GRC holds no incident for {RUN_ID}"
    assert {x["target_asset"] for x in f} & {x["target_asset"] for x in i}, \
        "Red finding and Blue incident don't share a target asset"
    _ok(f"GRC correlates {RUN_ID}: {len(f)} finding(s) (Red) + {len(i)} incident(s) (Blue) on {ASSET}")


def main():
    print(f"Purple-team integration smoke @ {BASE}  run={RUN_ID}")
    try:
        cfg = step_blue_reads_register()
        finding_id = step_red_posts_finding()
        incident_id = step_blue_posts_incident(cfg)
        step_grc_correlates(finding_id, incident_id)
    except AssertionError as exc:
        print(f"\nINTEGRATION FAILED: {exc}")
        return 1
    except Exception as exc:
        print(f"\nINTEGRATION ERROR: {type(exc).__name__}: {exc}")
        return 2
    print("\nAll three parts integrated: Red -> GRC <- Blue, correlated by run id.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
