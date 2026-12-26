"""M09-03 gap/drift view, M09-04 trace chain, M01-06 role workspaces.

Computed from stored records on each call. Missing links are reported, not filled in.
"""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .auth import identify, require_grc
from .compliance import controls_for_cwe, iso_control_status, remediation_items
from .database import get_db
from .models import AIModel, Asset, Finding, IngestLog, Incident, Mapping, Risk, Treatment
from .policies import TOPICS

router = APIRouter(prefix="/api/v1", tags=["traceability"])
PARTIAL = {"partially_overlapping", "framework_specific", "gap"}


@router.get("/gaps")
def gaps(_s: str = Depends(require_grc), db: Session = Depends(get_db)):
    assets = {a.asset_id: a.applicable_standards for a in db.scalars(select(Asset))}
    drift = [{**c, "affected_standards": sorted({s for a in c["assets"] for s in assets.get(a) or []})}
             for c in iso_control_status(db)["controls"] if c["status"] == "potential_gap"]
    coverage = [{"source": m.source_clause_id, "target": m.target_clause_id,
                 "relationship": m.relationship_final or m.relationship_suggested,
                 "human_reviewed": m.relationship_final is not None}
                for m in db.scalars(select(Mapping))
                if (m.relationship_final or m.relationship_suggested) in PARTIAL]
    return {"compliance_drift": drift, "framework_gaps": coverage,
            "note": "Candidates for assessor review, not proof of non-compliance."}


@router.get("/trace/{finding_id}")
def trace(finding_id: str, _s: str = Depends(require_grc), db: Session = Depends(get_db)):
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(404, "Unknown finding")
    controls = controls_for_cwe(finding.payload.get("cwe_id", ""))
    policies, clauses = [], {}
    for key, topic in TOPICS.items():
        refs = topic[4]
        if set(controls) & set(refs.get("ISO/IEC 27001", "").split(", ")):
            policies.append([f"POL-{key.upper()}", f"STD-{key.upper()}", f"SOP-{key.upper()}"])
            clauses.update(refs)
    incidents = [i.payload for i in db.scalars(select(Incident))
                 if finding_id in (i.payload.get("related_finding_ids") or [])]
    risks = [{"risk_id": r.id, "inherent": r.risk_score, "residual": r.residual_score}
             for r in db.scalars(select(Risk)) if finding_id in (r.source_finding_ids or [])]
    chain = {"regulatory_references": clauses, "controls": controls, "policies": policies,
             "red_evidence": finding.payload, "blue_evidence": incidents, "risks": risks}
    return {**chain, "missing_links": [k for k, v in chain.items() if not v]}


@router.get("/workspace")
def workspace(service: str = Depends(identify), db: Session = Depends(get_db)):
    """One view per role, chosen by the token."""
    if service == "red":
        view = {"targets": [{"asset_id": a.asset_id, "tier": a.criticality_tier}
                            for a in db.scalars(select(Asset))],
                "my_findings": [f.payload for f in db.scalars(select(Finding))]}
    elif service == "blue":
        view = {"remediation": remediation_items(db),
                "my_incidents": [i.payload for i in db.scalars(select(Incident))]}
    elif service == "ciso":
        view = {"treatments_to_sign": [
                    {"id": t.id, "strategy": t.strategy, "owner": t.owner, "justification": t.justification}
                    for t in db.scalars(select(Treatment).where(Treatment.status == "proposed"))],
                "models_to_review": [m.model_id for m in db.scalars(
                    select(AIModel).where(AIModel.status == "pending_review"))]}
    else:
        view = {"audit_log": [
            {"kind": e.kind, "id": e.record_id, "action": e.action, "by": e.service, "at": e.at}
            for e in db.scalars(select(IngestLog).order_by(IngestLog.id.desc()).limit(20))]}
    return {"role": service, **view}
