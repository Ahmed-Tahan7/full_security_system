from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Path, Query, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import registry
from .auth import identify, require_grc, require_service
from .config import seed_on_startup
from .database import Base, SessionLocal, engine, get_db
from .ingest import ingest
from .models import Finding, Incident, QuarantineItem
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
