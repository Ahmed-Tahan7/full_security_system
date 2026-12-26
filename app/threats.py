"""M10: selectable risk scoring, single points of failure and STRIDE suggestions.

The methods are simplified teaching versions, not full implementations of the
standards. STRIDE suggestions are fixed rules by asset type for a person to confirm.
Nothing here overwrites the stored risk register.
"""
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .auth import require_grc
from .database import get_db
from .models import Asset

router = APIRouter(prefix="/api/v1/threats", tags=["threats"])
Level = Field(ge=1, le=5)

STRIDE_RULES = {
    "api": ["Spoofing", "Tampering", "Information disclosure", "Elevation of privilege"],
    "web": ["Spoofing", "Tampering", "Information disclosure", "Denial of service"],
    "database": ["Tampering", "Information disclosure", "Denial of service"],
    "chatbot": ["Tampering", "Information disclosure", "Elevation of privilege"],
    "domain controller": ["Spoofing", "Elevation of privilege", "Denial of service"],
    "endpoint": ["Spoofing", "Elevation of privilege", "Repudiation"],
    "firewall": ["Tampering", "Denial of service", "Repudiation"],
}


class ScoreRequest(BaseModel):
    method: Literal["iso27005", "nist80030", "octave_allegro", "cramm", "mehari", "ebios"]
    likelihood: int = Level
    impact: int = Level
    # OCTAVE Allegro style: impact per area, weighted by how much the area matters
    vulnerability: int = Field(default=3, ge=1, le=5)  # CRAMM
    protection: int = Field(default=1, ge=1, le=5)  # MEHARI: 1 none, 5 strong
    areas: dict[str, int] = {}
    weights: dict[str, float] = {}


def score(r: ScoreRequest) -> dict:
    if r.method == "iso27005":  # qualitative matrix, shown as likelihood x impact
        value, top = r.likelihood * r.impact, 25
        how = "likelihood x impact"
    elif r.method == "nist80030":  # the less likely of the two factors pulls the level down
        value, top = round((r.likelihood + 2 * r.impact) / 3 * min(r.likelihood, r.impact), 2), 25
        how = "(likelihood + 2 x impact) / 3 x the smaller of the two"
    elif r.method == "cramm":
        value, top = round(r.impact * r.likelihood * r.vulnerability / 5, 2), 25
        how = "asset value (impact) x threat (likelihood) x vulnerability / 5"
    elif r.method == "mehari":
        value, top = round(r.impact * r.likelihood * (6 - r.protection) / 5, 2), 25
        how = "impact x likelihood, reduced by the strength of protection"
    elif r.method == "ebios":
        value, top = round(min(r.impact, 4) * min(r.likelihood, 4) * 25 / 16, 2), 25
        how = "severity x likelihood on 1-4 scales, rescaled to 25"
    else:
        if not r.areas or set(r.areas) != set(r.weights) or not all(1 <= v <= 5 for v in r.areas.values()) \
                or not all(w > 0 for w in r.weights.values()):
            raise ValueError("octave_allegro needs matching areas (1 to 5) and positive weights")
        impact = sum(r.areas[a] * r.weights[a] for a in r.areas) / sum(r.weights.values())
        value, top = round(r.likelihood * impact, 2), 25
        how = "likelihood x weighted average impact over the areas"
    level = "High" if value >= 15 else "Medium" if value >= 8 else "Low"
    return {"method": r.method, "score": value, "max": top, "level": level, "formula": how}


class Graph(BaseModel):
    entry: str  # where requests come from, e.g. "internet"
    links: list[tuple[str, str]] = Field(max_length=500)  # (from, to)
    critical: list[str] = Field(min_length=1)  # nodes that must stay reachable


def reachable(links, start: str, removed: str) -> set[str]:
    seen, todo = {start}, [start]
    while todo:
        node = todo.pop()
        for a, b in links:
            if a == node and b != removed and b not in seen:
                seen.add(b)
                todo.append(b)
    return seen


def single_points(g: Graph) -> list[dict]:
    """A node is a single point of failure if removing it cuts off a critical node."""
    nodes = {n for link in g.links for n in link}
    normal = reachable(g.links, g.entry, removed="")
    found = []
    for node in sorted(nodes - {g.entry}):
        left = reachable(g.links, g.entry, removed=node)
        lost = sorted(c for c in g.critical if c != node and c in normal and c not in left)
        if lost:
            found.append({"node": node, "cuts_off": lost})
    return found


@router.post("/score")
def post_score(body: ScoreRequest, _: str = Depends(require_grc)):
    try:
        return score(body)
    except ValueError as exc:
        raise HTTPException(422, str(exc))


@router.post("/spof")
def post_spof(body: Graph, _: str = Depends(require_grc)):
    unreached = sorted(set(body.critical) - reachable(body.links, body.entry, removed=""))
    return {"single_points_of_failure": single_points(body), "unreachable_critical": unreached}


@router.get("/stride/{asset_id}")
def stride(asset_id: str, _: str = Depends(require_grc), db: Session = Depends(get_db)):
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(404, "asset not in the register")
    kind = asset.asset_type.lower()
    found = sorted({c for word, cats in STRIDE_RULES.items() if word in kind for c in cats})
    return {"asset_id": asset_id, "asset_type": asset.asset_type, "suggested": found,
            "status": "needs_human_review"}
