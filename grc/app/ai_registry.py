"""M08-04: inventory of the AI models used by Red, Blue and GRC.

Flags are fixed rules that help the reviewer; they are not an ISO 42001 or PDPL audit.
"""
import re
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .auth import identify, require_ciso
from .database import get_db
from .models import AIModel, IngestLog

router = APIRouter(prefix="/api/v1/ai-models", tags=["ai governance"])
ID = r"^[a-z0-9-]{3,36}$"


class AIModelIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    team: Literal["red", "blue", "grc"]
    purpose: str = Field(min_length=1)
    owner: str = Field(min_length=1)
    model_version: str = Field(min_length=1)
    prompt_version: str = ""
    hosting: Literal["local", "external"]
    processes_personal_data: bool
    legal_basis: str = ""
    data_minimization: str = ""
    autonomy: Literal["suggest_only", "acts_with_approval", "acts_alone"]
    privilege_limits: str = ""
    prompt_injection_controls: str = ""


class Review(BaseModel):
    reviewer: str = Field(min_length=1)
    decision: Literal["approved", "rejected"]
    rationale: str = Field(min_length=1)


def flags(m: dict) -> list[str]:
    found = []
    if not m["data_minimization"].strip():
        found.append("Data minimization is not described")
    if not m["privilege_limits"].strip():
        found.append("Autonomous privilege limits are not described")
    if not m["prompt_injection_controls"].strip():
        found.append("Prompt-injection controls are not described")
    if m["processes_personal_data"] and not m["legal_basis"].strip():
        found.append("Personal data without a stated legal basis (GDPR/PDPL)")
    if m["processes_personal_data"] and m["hosting"] == "external":
        found.append("Personal data leaves the lab: check cross-border transfer rules")
    if m["autonomy"] == "acts_alone":
        found.append("Acts without human approval")
    return found


def view(row: AIModel) -> dict:
    return {"model_id": row.model_id, **row.details, "version": row.version, "status": row.status,
            "reviewer": row.reviewer, "rationale": row.rationale, "flags": flags(row.details)}


def log(db: Session, row: AIModel, action: str, actor: str) -> None:
    db.add(IngestLog(kind="ai_model", record_id=row.model_id, version=row.version,
                     action=action, service=actor[:20]))


@router.put("/{model_id}")
def register(model_id: str, body: AIModelIn, service: str = Depends(identify),
             db: Session = Depends(get_db)):
    """Red and Blue register their own models; GRC may register any. A change needs a new review."""
    if not re.fullmatch(ID, model_id):
        raise HTTPException(422, "model_id: 3-36 lowercase letters, digits or hyphens")
    row = db.get(AIModel, model_id)
    teams = {body.team} | ({row.details["team"]} if row else set())
    if service != "grc" and teams != {service}:
        raise HTTPException(403, "You may only register your own team's models")
    details = body.model_dump()
    if row and row.details == details:
        return view(row)
    if row is None:
        row = AIModel(model_id=model_id, version=0)
        db.add(row)
    row.details, row.version = details, row.version + 1
    row.status, row.reviewer, row.rationale = "pending_review", None, None
    log(db, row, "registered", service)
    db.commit()
    return view(row)


@router.get("")
def list_models(_service: str = Depends(identify), db: Session = Depends(get_db)):
    return [view(r) for r in db.scalars(select(AIModel).order_by(AIModel.model_id))]


@router.post("/{model_id}/review")
def review(model_id: str, body: Review, service: str = Depends(require_ciso),
           db: Session = Depends(get_db)):
    row = db.get(AIModel, model_id)
    if row is None:
        raise HTTPException(404, "Model is not registered")
    if body.decision == "approved" and flags(row.details):
        raise HTTPException(400, {"message": "Fix the flags before approval", "flags": flags(row.details)})
    row.status, row.reviewer, row.rationale = body.decision, body.reviewer, body.rationale
    log(db, row, body.decision, service)
    db.commit()
    return view(row)
