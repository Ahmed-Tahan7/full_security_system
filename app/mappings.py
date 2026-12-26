"""Stores mapping results and the human review decision for each (V1-V3)."""
from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .auth import require_grc
from .database import get_db
from .mapping_engine import extract_clauses, map_clause
from .models import Mapping

router = APIRouter(prefix="/api/v1/mappings", tags=["mappings"])

Relationship = Literal["equivalent", "overlapping", "partially_overlapping",
                       "framework_specific", "conflict", "gap", "insufficient_evidence"]
_Name = Field(pattern=r"^[A-Za-z0-9_.]{1,30}$")
_Text = Field(pattern=r"\S", max_length=20000)


class MappingRun(BaseModel):
    source_framework: str = _Name
    source_text: str = _Text
    target_framework: str = _Name
    target_text: str = _Text


class MappingReview(BaseModel):
    decision: Literal["approved", "rejected"]
    reviewer: str = Field(pattern=r"\S", max_length=80)
    rationale: str = Field(pattern=r"\S")
    relationship: Relationship | None = None  # set to correct the suggestion


def _out(m: Mapping) -> dict:
    return {c.name: getattr(m, c.name) for c in m.__table__.columns}


@router.post("/run", status_code=201)
def run_mapping(body: MappingRun, _service: str = Depends(require_grc), db: Session = Depends(get_db)):
    if body.source_framework.lower() == body.target_framework.lower():
        raise HTTPException(400, "source and target frameworks must differ")
    sources = extract_clauses(body.source_framework, body.source_text)
    corpus = sources + extract_clauses(body.target_framework, body.target_text)
    texts = {c.clause_id: c.text for c in corpus}
    comparer = "stub"
    if os.getenv("MAPPING_LLM", "stub").lower() == "ollama":
        comparer = "ollama:" + os.getenv("OLLAMA_MODEL", "qwen2.5:7b")

    rows = [
        Mapping(
            source_clause_id=r.source_clause_id, target_clause_id=r.target_clause_id,
            source_text=texts[r.source_clause_id], target_text=texts.get(r.target_clause_id, ""),
            relationship_suggested=r.relationship, rationale=r.rationale,
            quoted_excerpts=r.quoted_excerpts, comparer=comparer,
        )
        for s in sources for r in map_clause(corpus, s, top_k=3)
    ]
    db.add_all(rows)
    db.commit()
    return [_out(m) for m in rows]


@router.get("")
def list_mappings(status: str | None = None, _service: str = Depends(require_grc), db: Session = Depends(get_db)):
    query = select(Mapping).order_by(Mapping.id)
    if status:
        query = query.where(Mapping.status == status)
    return [_out(m) for m in db.scalars(query)]


@router.post("/{mapping_id}/review")
def review_mapping(mapping_id: int, body: MappingReview,
                   service: str = Depends(require_grc), db: Session = Depends(get_db)):
    m = db.get(Mapping, mapping_id)
    if m is None:
        raise HTTPException(404, f"no mapping with id {mapping_id}")
    if m.status != "pending_review":
        raise HTTPException(409, f"mapping already {m.status}")
    m.status = body.decision
    if body.decision == "approved":
        m.relationship_final = body.relationship or m.relationship_suggested
    m.reviewer = f"{service}:{body.reviewer}"
    m.review_rationale = body.rationale
    m.reviewed_at = datetime.now(timezone.utc)
    db.commit()
    return _out(m)
