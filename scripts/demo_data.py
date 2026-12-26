"""Fill a running server with one synthetic attack and save sample outputs.

    python -m scripts.demo_data        (server must already be running)
Tokens come from SERVICE_TOKENS, or the *-local defaults used for local demos.
"""
import json
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

from app.config import load_tokens
from app.mapping_engine import Clause, flag_potential_conflict

BASE = "http://localhost:8000/api/v1/"
OUT = Path("demo_output")


def call(who, path, body=None):
    token = load_tokens().get(who, f"{who}-local")
    req = urllib.request.Request(
        BASE + path, None if body is None else json.dumps(body).encode(),
        {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        text = r.read().decode()
        return json.loads(text) if "json" in r.headers["Content-Type"] else text


def save(name, data):
    text = data if isinstance(data, str) else json.dumps(data, indent=2, ensure_ascii=False)
    (OUT / name).write_text(text, encoding="utf-8")


def main():
    OUT.mkdir(exist_ok=True)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    common = {"exercise_run_id": "RUN-2026-001", "target_asset": "AST-002",
              "mitre_technique_id": "T1190", "version": 1, "timestamp": now}
    finding = {**common, "finding_id": str(uuid.uuid4()), "cwe_id": "CWE-89",
               "stride_category": "Information disclosure",
               "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
               "exploit_status": "confirmed",
               "verified_poc": {"type": "synthetic_demo", "evidence_ref": "EV-DEMO-1"}}
    incident = {**common, "incident_id": str(uuid.uuid4()), "mttd_sec": 42, "mttc_sec": 300,
                "mttr_sec": 1800, "containment_action": "block_ip", "residual_status": "retest_pending",
                "incident_status": "contained", "related_finding_ids": [finding["finding_id"]]}
    call("red", "findings", finding)
    call("blue", "incidents", incident)

    risk = next(r for r in call("grc", "risks") if finding["finding_id"] in r["source_finding_ids"])
    treatment = call("grc", "treatments", {
        "risk_id": risk["id"], "strategy": "mitigate", "owner": "GRC lead",
        "justification": "Use parameterized queries, then retest."})

    save("finding.json", finding)
    save("incident.json", incident)
    save("breach_drafts.json", [b for b in call("grc", "breaches") if b["incident_id"] == incident["incident_id"]])
    save("aar.md", call("grc", f"aar/{incident['incident_id']}"))
    with open("data/optimizer_example.json") as f:
        save("optimizer_result.json", call("grc", "optimizer", json.load(f)))
    conflict = flag_potential_conflict(
        Clause("GDPR-DEMO", "GDPR", "The controller must erase personal data without undue delay."),
        Clause("LOCAL-DEMO", "LOCAL", "Records must be retained for five years."))
    save("conflict_example.json", {"note": "Synthetic clauses, not real law text.", **vars(conflict)})
    print(f"Done. Treatment {treatment['id']} awaits CISO sign-off. Files are in {OUT}")


if __name__ == "__main__":
    main()
