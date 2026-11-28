from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Path, Query, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import registry
from .auth import identify, require_grc, require_service
from .config import seed_on_startup
from .database import Base, SessionLocal, engine, get_db
from .ingest import ingest
from .models import Finding, Incident, QuarantineItem, Risk, Treatment
from .treatments import propose_treatment, sign_off, close_treatment
from .risk_engine import recalculate_risk_for_asset, check_bia
from .schemas import ASSET_ID_PATTERN, AssetBody, AssetProfile, Tier
from .schemas_events import FindingIn, IncidentIn, IngestResult
from .seed import seed_if_empty


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    if seed_on_startup():
        with SessionLocal() as db:
            seed_if_empty(db)
    yield


app = FastAPI(title="GRC Platform API", version="1.1.0", lifespan=lifespan)

AssetIdPath = Path(pattern=ASSET_ID_PATTERN, description="Format AST-NNN")

INGEST_RESPONSES = {
    200: {"description": "Identical duplicate - ignored"},
    202: {"description": "Unknown asset_id - quarantined"},
    401: {"description": "Missing/invalid token"},
    403: {"description": "This service account may not post here"},
    409: {"description": "Stale or conflicting version - stored state kept"},
    422: {"description": "Malformed payload"},
}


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

@app.get("/api/v1/risks")
def list_risks(db: Session = Depends(get_db), _=Depends(require_grc)):
    rows = db.query(Risk).all()
    return [
        {"asset_id": r.asset_id, "stride_category": r.stride_category,
         "likelihood": r.likelihood, "impact": r.impact, "risk_score": r.risk_score,
         "source_finding_ids": r.source_finding_ids,
         "bia_downtime_pass": r.bia_downtime_pass, "bia_dataloss_pass": r.bia_dataloss_pass}
        for r in rows
    ]

@app.post("/api/v1/risks/recalculate/{asset_id}")
def recalc_risk(asset_id: str = AssetIdPath, db: Session = Depends(get_db), _=Depends(require_grc)):
    updated = recalculate_risk_for_asset(db, asset_id)
    return {"asset_id": asset_id, "risks_updated": len(updated)}

@app.post("/api/v1/bia/{asset_id}")
def run_bia_check(rto_minutes: float, wrt_minutes: float, data_loss_age_minutes: float,
                   asset_id: str = AssetIdPath, db: Session = Depends(get_db), _=Depends(require_grc)):
    try:
        return check_bia(db, asset_id, rto_minutes, wrt_minutes, data_loss_age_minutes)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

@app.post("/api/v1/treatments")
def create_treatment(risk_id: int, strategy: str, owner: str, justification: str,
                      evidence_ref: str | None = None, cost: float | None = None,
                      db: Session = Depends(get_db), _=Depends(require_grc)):
    try:
        t = propose_treatment(db, risk_id=risk_id, strategy=strategy, owner=owner,
                               justification=justification, evidence_ref=evidence_ref, cost=cost)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"id": t.id, "status": t.status, "strategy": t.strategy}

@app.post("/api/v1/treatments/{treatment_id}/signoff")
def signoff_treatment(treatment_id: int, ciso_name: str,
                       db: Session = Depends(get_db), _=Depends(require_grc)):
    try:
        t = sign_off(db, treatment_id, ciso_name)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"id": t.id, "status": t.status, "ciso_name": t.ciso_name}

@app.post("/api/v1/treatments/{treatment_id}/close")
def close_treatment_route(treatment_id: int, evidence_ref: str,
                           db: Session = Depends(get_db), _=Depends(require_grc)):
    try:
        t = close_treatment(db, treatment_id, evidence_ref)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"id": t.id, "status": t.status}

@app.get("/api/v1/treatments")
def list_treatments(db: Session = Depends(get_db), _=Depends(require_grc)):
    return [
        {"id": t.id, "risk_id": t.risk_id, "strategy": t.strategy, "owner": t.owner,
         "status": t.status, "ciso_name": t.ciso_name}
        for t in db.query(Treatment).all()
    ]
    