"""M12-02: recovery-site recommendation and SLA clause check.

Site times and costs are planning assumptions that the analyst can replace.
The SLA check looks for wording patterns; a person decides if a clause is enforceable.
"""
import re

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .auth import require_grc
from .database import get_db
from .models import Asset

router = APIRouter(prefix="/api/v1/continuity", tags=["continuity"])


class Site(BaseModel):
    name: str
    recovery_minutes: int = Field(ge=0)
    yearly_cost: float = Field(ge=0)


# illustrative assumptions, not market prices
DEFAULT_SITES = [Site(name=n, recovery_minutes=m, yearly_cost=c) for n, m, c in (
    ("Cold", 4320, 10000), ("Shared", 1440, 18000), ("Warm", 480, 40000),
    ("Hot", 60, 90000), ("Mirrored", 5, 180000))]


class SiteRequest(BaseModel):
    budget: float = Field(ge=0)
    sites: list[Site] = DEFAULT_SITES


def recommend(mtd_minutes: int, budget: float, sites: list[Site]) -> dict:
    """Cheapest site that recovers within MTD and fits the budget."""
    fits = [s for s in sites if s.recovery_minutes <= mtd_minutes and s.yearly_cost <= budget]
    best = min(fits, key=lambda s: s.yearly_cost, default=None)
    options = [{**s.model_dump(), "meets_mtd": s.recovery_minutes <= mtd_minutes,
                "within_budget": s.yearly_cost <= budget} for s in sites]
    return {"recommended": best.name if best else None, "options": options,
            "note": "Needs human review. WRT must still be added: RTO + WRT must not exceed MTD."}


VAGUE = ("best effort", "best efforts", "reasonable time", "reasonable efforts", "as soon as possible",
         "where possible", "commercially reasonable", "timely manner", "from time to time")
NUMBER = re.compile(r"\d+(\.\d+)?\s*(%|percent|minutes?|hours?|days?)", re.IGNORECASE)
PROMISE = re.compile(r"\b(uptime|availability|respond|response|restore|recovery|resolve)\b", re.IGNORECASE)
PENALTY = re.compile(r"\b(penalty|penalties|service credits?|refund|terminate)\b", re.IGNORECASE)


class Sla(BaseModel):
    text: str = Field(min_length=1, max_length=50000)


def check_sla(text: str) -> dict:
    issues = []
    clauses = [c.strip() for c in re.split(r"(?<=[.;])\s+|\n+", text) if c.strip()]
    for clause in clauses:
        low = clause.lower()
        vague = sorted({v for v in VAGUE if re.search(rf"\b{v}\b", low)})
        if vague:
            issues.append({"clause": clause, "problem": f"vague wording: {', '.join(vague)}"})
        elif PROMISE.search(clause) and not NUMBER.search(clause) and not PENALTY.search(clause):
            issues.append({"clause": clause, "problem": "service promise without a measurable number"})
    return {"clauses_checked": len(clauses), "issues": issues,
            "has_penalty_clause": bool(PENALTY.search(text)), "status": "needs_human_review"}


@router.post("/site/{asset_id}")
def post_site(asset_id: str, body: SiteRequest, _: str = Depends(require_grc), db: Session = Depends(get_db)):
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(404, "asset not in the register")
    return {"asset_id": asset_id, "mtd_minutes": asset.mtd_minutes,
            **recommend(asset.mtd_minutes, body.budget, body.sites)}


@router.post("/sla")
def post_sla(body: Sla, _: str = Depends(require_grc)):
    return check_sla(body.text)
