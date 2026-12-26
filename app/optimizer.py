"""Pillar III: choose safeguards that cut the most annualized loss within a budget.

ALE = SLE x ARO. Safeguards on the same risk overlap: each removes a share of
what the others leave, so savings are never counted twice.
Up to EXACT_LIMIT safeguards every combination is tried; above that, greedy.
The result is a recommendation only. Approval stays with the CISO.
"""
from itertools import combinations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import require_grc

EXACT_LIMIT = 16
router = APIRouter(prefix="/api/v1/optimizer", tags=["optimizer"])


class LossRisk(BaseModel):
    name: str
    sle: float = Field(ge=0)  # single loss expectancy
    aro: float = Field(ge=0)  # expected occurrences per year


class Safeguard(BaseModel):
    name: str
    cost: float = Field(gt=0)  # per year
    risk: str
    effectiveness: float = Field(ge=0, le=1)  # share of the loss it prevents


class Request(BaseModel):
    budget: float = Field(ge=0)
    risks: list[LossRisk]
    safeguards: list[Safeguard] = Field(max_length=200)
    exclude: list[str] = []  # what-if: drop these safeguards


def reduction(chosen, ale: dict[str, float]) -> float:
    left = dict(ale)
    for s in chosen:
        left[s.risk] *= 1 - s.effectiveness
    return sum(ale.values()) - sum(left.values())


def cost(chosen) -> float:
    return sum(s.cost for s in chosen)


def exact(items, budget, ale):
    fits = (c for n in range(len(items) + 1) for c in combinations(items, n) if cost(c) <= budget)
    # most reduction first, then the cheaper package
    return list(max(fits, key=lambda c: (round(reduction(c, ale), 6), -cost(c))))


def greedy(items, budget, ale):
    chosen, rest = [], list(items)
    while True:
        now = reduction(chosen, ale)
        options = [(reduction(chosen + [s], ale) - now, s) for s in rest if cost(chosen) + s.cost <= budget]
        options = [(gain, s) for gain, s in options if gain > 0]
        if not options:
            return chosen
        best = max(options, key=lambda o: o[0] / o[1].cost)[1]
        chosen.append(best)
        rest.remove(best)


@router.post("")
def optimize(body: Request, _: str = Depends(require_grc)):
    ale = {r.name: r.sle * r.aro for r in body.risks}
    unknown = sorted({s.risk for s in body.safeguards} - set(ale))
    if unknown:
        raise HTTPException(422, f"safeguards refer to unknown risks: {unknown}")
    items = [s for s in body.safeguards if s.name not in body.exclude]
    method = "exact" if len(items) <= EXACT_LIMIT else "greedy"
    chosen = (exact if method == "exact" else greedy)(items, body.budget, ale)
    saved = reduction(chosen, ale)
    return {
        "method": method, "selected": [s.name for s in chosen], "total_cost": cost(chosen),
        "ale_before": sum(ale.values()), "ale_after": round(sum(ale.values()) - saved, 2),
        "ale_reduction": round(saved, 2),
        "note": "Recommendation only; CISO sign-off required. Figures are editable assumptions.",
    }
