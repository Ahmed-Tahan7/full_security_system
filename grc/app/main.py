from contextlib import asynccontextmanager
from pathlib import Path as FilePath

from fastapi.responses import FileResponse
from fastapi import Depends, FastAPI, HTTPException, Path, Query, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from datetime import datetime

from . import registry
from .compliance import iso_control_status, remediation_items
from .breach import router as breach_router, start_clocks
from .aar import router as aar_router
from .ai_registry import router as ai_models_router
from .sarif import router as sarif_router
from .auth import identify, require_ciso, require_grc, require_service
from .config import seed_on_startup
from .continuity import router as continuity_router
from .database import Base, SessionLocal, add_missing_columns, engine, get_db
from .ingest import ingest
from .mappings import router as mappings_router
from .optimizer import router as optimizer_router
from .policies import router as policies_router
from .models import Finding, Incident, QuarantineItem, Risk, Treatment, TreatmentLog
from .risk_engine import check_bia, recalculate_risk_for_asset
from .regulations import router as regulations_router
from .schemas import (
    ASSET_ID_PATTERN, AssetBody, AssetProfile, BiaCheckRequest, Tier,
    TreatmentClose, TreatmentCreate, TreatmentSignoff,
)
from .schemas_events import FindingIn, IncidentIn, IngestResult
from .seed import seed_if_empty
from .threats import router as threats_router
from .traceability import router as traceability_router
from .treatments import close_treatment, propose_treatment, sign_off


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    add_missing_columns()
    if seed_on_startup():
        with SessionLocal() as db:
            seed_if_empty(db)
    yield


app = FastAPI(title="GRC Platform API", version="1.1.0", lifespan=lifespan)

app.include_router(mappings_router)
app.include_router(breach_router)
app.include_router(optimizer_router)
app.include_router(aar_router)
app.include_router(regulations_router)
app.include_router(threats_router)
app.include_router(continuity_router)
app.include_router(ai_models_router)
app.include_router(sarif_router)
app.include_router(policies_router)
app.include_router(traceability_router)

AssetIdPath = Path(pattern=ASSET_ID_PATTERN, description="Format AST-NNN")

INGEST_RESPONSES = {
    200: {"description": "Identical duplicate - ignored"},
    202: {"description": "Unknown asset_id - quarantined"},
    401: {"description": "Missing/invalid token"},
    403: {"description": "This service account may not post here"},
    409: {"description": "Stale or conflicting version - stored state kept"},
    422: {"description": "Malformed payload"},
}


@app.get("/dashboard", include_in_schema=False)
def dashboard():
    """Read-only page; the data calls it makes still need the GRC token."""
    return FileResponse(FilePath(__file__).with_name("dashboard.html"))


@app.get("/health")
def health():
    return {"status": "ok"}


# ------------------------------------------------------------------ assets
@app.get("/api/v1/assets/profile", response_model=list[AssetProfile])
def get_asset_profiles(
    asset_id: str | None = Query(default=None, pattern=ASSET_ID_PATTERN),
    criticality_tier: Tier | None = None,
    _service: str = Depends(identify),  # Red, Blue and GRC accounts may read
    db: Session = Depends(get_db),
):
    """Asset profiles for Red/Blue. Optional filters: asset_id, criticality_tier."""
    if asset_id:
        asset = registry.get_asset(db, asset_id)
        if asset is None:
            raise HTTPException(404, f"{asset_id} is not in the asset register")
        return [asset]
    return registry.list_assets(db, criticality_tier)


@app.get("/api/v1/assets/profile/{asset_id}", response_model=AssetProfile)
def get_one_asset_profile(
    asset_id: str = AssetIdPath,
    _service: str = Depends(identify),
    db: Session = Depends(get_db),
):
    asset = registry.get_asset(db, asset_id)
    if asset is None:
        raise HTTPException(404, f"{asset_id} is not in the asset register")
    return asset


@app.put("/api/v1/assets/profile/{asset_id}", response_model=AssetProfile)
def put_asset_profile(
    body: AssetBody,
    asset_id: str = AssetIdPath,
    _service: str = Depends(require_grc),  # GRC owns the canonical register
    db: Session = Depends(get_db),
):
    """Create or update an asset (e.g. fill in ip_or_url). Bumps `version`."""
    return registry.upsert_asset(db, asset_id, body)


# ---------------------------------------------------------------- findings
@app.post("/api/v1/findings", response_model=IngestResult, status_code=201, responses=INGEST_RESPONSES)
def post_finding(
    body: FindingIn,
    response: Response,
    service: str = Depends(require_service("red")),  # only Red submits findings
    db: Session = Depends(get_db),
):
    code, result = ingest(
        db, kind="finding", model=Finding, id_field="finding_id",
        status_field="exploit_status", body=body, service=service,
    )
    response.status_code = code
    return result


@app.get("/api/v1/findings")
def list_findings(_service: str = Depends(require_grc), db: Session = Depends(get_db)):
    rows = db.scalars(select(Finding).order_by(Finding.received_at)).all()
    return [r.payload for r in rows]


# --------------------------------------------------------------- incidents
@app.post("/api/v1/incidents", response_model=IngestResult, status_code=201, responses=INGEST_RESPONSES)
def post_incident(
    body: IncidentIn,
    response: Response,
    service: str = Depends(require_service("blue")),  # only Blue submits incidents
    db: Session = Depends(get_db),
):
    code, result = ingest(
        db, kind="incident", model=Incident, id_field="incident_id",
        status_field="residual_status", body=body, service=service,
    )
    if code == 201:
        start_clocks(db, body.model_dump(mode="json"))
    response.status_code = code
    return result


@app.get("/api/v1/incidents")
def list_incidents(_service: str = Depends(require_grc), db: Session = Depends(get_db)):
    rows = db.scalars(select(Incident).order_by(Incident.received_at)).all()
    return [r.payload for r in rows]


# -------------------------------------------------------------- quarantine
@app.get("/api/v1/quarantine")
def list_quarantine(_service: str = Depends(require_grc), db: Session = Depends(get_db)):
    """Events whose asset_id is not in the register (for the GRC dashboard)."""
    rows = db.scalars(select(QuarantineItem).order_by(QuarantineItem.id)).all()
    return [
        {"id": r.id, "kind": r.kind, "record_id": r.record_id, "service": r.service,
         "reason": r.reason, "payload": r.payload}
        for r in rows
    ]


# ------------------------------------------------------------------- risks
@app.get("/api/v1/risks")
def list_risks(_service: str = Depends(require_grc), db: Session = Depends(get_db)):
    rows = db.scalars(select(Risk)).all()
    return [
        {"id": r.id, "asset_id": r.asset_id, "stride_category": r.stride_category,
         "likelihood": r.likelihood, "impact": r.impact, "risk_score": r.risk_score,
         "residual_score": r.residual_score, "source_finding_ids": r.source_finding_ids,
         "bia_downtime_pass": r.bia_downtime_pass, "bia_dataloss_pass": r.bia_dataloss_pass}
        for r in rows
    ]


@app.post("/api/v1/risks/recalculate/{asset_id}")
def recalc_risk(
    asset_id: str = AssetIdPath,
    _service: str = Depends(require_grc),
    db: Session = Depends(get_db),
):
    updated = recalculate_risk_for_asset(db, asset_id)
    return {"asset_id": asset_id, "risks_updated": len(updated)}


@app.post("/api/v1/bia/{asset_id}")
def run_bia_check(
    body: BiaCheckRequest,
    asset_id: str = AssetIdPath,
    _service: str = Depends(require_grc),
    db: Session = Depends(get_db),
):
    try:
        return check_bia(db, asset_id, body.rto_minutes, body.wrt_minutes, body.data_loss_age_minutes)
    except ValueError as exc:
        raise HTTPException(404, str(exc))


# ------------------------------------------------- ISO 27001 + remediation
@app.get("/api/v1/compliance/iso27001")
def get_iso27001_status(_service: str = Depends(require_grc), db: Session = Depends(get_db)):
    """Annex A controls linked to findings: potential_gap / under_review / no_open_findings."""
    return iso_control_status(db)


@app.get("/api/v1/remediation")
def get_remediation(_service: str = Depends(require_service("blue", "grc")), db: Session = Depends(get_db)):
    """Blue's work list: confirmed findings with priority, ISO controls and PoC."""
    return remediation_items(db)


# -------------------------------------------------------------- treatments
@app.post("/api/v1/treatments", status_code=201)
def create_treatment(
    body: TreatmentCreate,
    service: str = Depends(require_grc),
    db: Session = Depends(get_db),
):
    due = datetime.fromisoformat(body.due_date) if body.due_date else None
    try:
        t = propose_treatment(
            db, risk_id=body.risk_id, strategy=body.strategy, owner=body.owner,
            justification=body.justification, actor=service, due_date=due,
            evidence_ref=body.evidence_ref, cost=body.cost,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"id": t.id, "status": t.status, "strategy": t.strategy, "risk_id": t.risk_id}


@app.post("/api/v1/treatments/{treatment_id}/signoff")
def signoff_treatment(
    treatment_id: int,
    body: TreatmentSignoff,
    _service: str = Depends(require_ciso),  # fix #4: separate CISO token required
    db: Session = Depends(get_db),
):
    try:
        t = sign_off(db, treatment_id, ciso_name=body.ciso_name, rationale=body.rationale)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"id": t.id, "status": t.status, "ciso_name": t.ciso_name}


@app.post("/api/v1/treatments/{treatment_id}/close")
def close_treatment_route(
    treatment_id: int,
    body: TreatmentClose,
    service: str = Depends(require_grc),
    db: Session = Depends(get_db),
):
    try:
        t = close_treatment(db, treatment_id, reviewer=f"{service}:{body.reviewer}", evidence_ref=body.evidence_ref)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"id": t.id, "status": t.status, "closed_by": t.closed_by}


@app.get("/api/v1/treatments")
def list_treatments(_service: str = Depends(require_grc), db: Session = Depends(get_db)):
    return [
        {"id": t.id, "risk_id": t.risk_id, "strategy": t.strategy, "owner": t.owner,
         "status": t.status, "ciso_name": t.ciso_name, "due_date": t.due_date, "closed_by": t.closed_by,
         "justification": t.justification, "cost": t.cost, "ciso_rationale": t.ciso_rationale,
         "evidence_ref": t.evidence_ref}
        for t in db.scalars(select(Treatment)).all()
    ]


@app.get("/api/v1/treatments/{treatment_id}/log")
def treatment_log(
    treatment_id: int,
    _service: str = Depends(require_grc),
    db: Session = Depends(get_db),
):
    """fix #7: audit trail for a treatment's propose/sign_off/close actions."""
    rows = db.scalars(
        select(TreatmentLog).where(TreatmentLog.treatment_id == treatment_id).order_by(TreatmentLog.at)
    ).all()
    return [{"action": r.action, "actor": r.actor, "detail": r.detail, "at": r.at} for r in rows]
