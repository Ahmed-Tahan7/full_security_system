"""Draft After-Action Review for one incident, built only from stored data.

No model writes any of it, so nothing can be invented. Missing values are shown
as "not reported"; the judgement sections are left for people.
"""
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from .auth import require_grc
from .breach import BreachClock, view
from .database import get_db
from .models import Asset, Finding, Incident, IngestLog, Risk

router = APIRouter(prefix="/api/v1/aar", tags=["aar"])


def show(value) -> str:
    return "not reported" if value in (None, "") else str(value)


@router.get("/{incident_id}", response_class=PlainTextResponse)
def draft_aar(incident_id: str, _: str = Depends(require_grc), db: Session = Depends(get_db)):
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(404, "no such incident")
    p = incident.payload
    asset = db.get(Asset, incident.target_asset)
    lines = [
        "# After-Action Review (DRAFT, needs human review)", "",
        "## Summary",
        f"- Incident: {incident_id} (run {incident.exercise_run_id})",
        f"- Asset: {asset.asset_id}, {asset.asset_type}, {asset.criticality_tier}",
        f"- MITRE ATT&CK: {p['mitre_technique_id']}",
        f"- State: {show(p.get('incident_status'))}; residual: {p['residual_status']}",
        f"- Containment: {show(p.get('containment_action'))}", "",
        "## Response times (seconds)",
        f"- Detect (MTTD): {show(p.get('mttd_sec'))}",
        f"- Contain (MTTC): {show(p.get('mttc_sec'))}",
        f"- Recover (MTTR): {show(p.get('mttr_sec'))}",
        f"- Data-loss age: {show(p.get('data_loss_age_sec'))} (RPO {asset.rpo_minutes * 60})",
        f"- Recovery evidence: {show(p.get('recovery_evidence_ref'))}", "",
        "## Record history",
    ]
    log = db.scalars(select(IngestLog).where(IngestLog.record_id == incident_id).order_by(IngestLog.id))
    lines += [f"- {e.at:%Y-%m-%d %H:%M:%S} UTC: version {e.version} {e.action} from {e.service}" for e in log]

    lines += ["", "## Related findings"]
    found = [db.get(Finding, fid) for fid in p.get("related_finding_ids", [])]
    lines += [f"- {f.finding_id}: {f.payload['cwe_id']}, {f.status}" for f in found if f] or ["- none linked"]

    lines += ["", "## Risks on this asset"]
    risks = db.scalars(select(Risk).where(Risk.asset_id == asset.asset_id)).all()
    lines += [f"- {r.stride_category}: inherent {r.risk_score}, residual {r.residual_score}" for r in risks] or ["- none"]

    lines += ["", "## Breach notification deadlines"]
    now = datetime.now(timezone.utc)
    clocks = [view(c, now) for c in db.scalars(select(BreachClock).where(BreachClock.incident_id == incident_id))]
    lines += [f"- {c['regime']}: due {c['due_at']}, status {c['status']}, signed off by {show(c['signed_by'])}"
              for c in clocks] or ["- no clock for this incident"]

    lines += ["", "## Root cause", "TO BE COMPLETED", "", "## What went well / what did not",
              "TO BE COMPLETED", "", "## Actions, owners and dates", "TO BE COMPLETED"]
    return "\n".join(lines) + "\n"
