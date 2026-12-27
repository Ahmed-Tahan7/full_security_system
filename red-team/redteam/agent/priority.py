"""
A2 — GRC-driven prioritization of the target queue.

score = w_crit * criticality          (Critical 1.0 .. Low 0.1)
      + w_mtd  * urgency              (shorter mtd_minutes -> higher)
      + w_surf * discovered surfaces  (recon findings, capped)
      + w_cov  * coverage gap         (applicable domains not yet tested)

Criticality and MTD carry most of the weight, so a Critical asset with a short
MTD is tested first, per the plan. Only assets whose type maps to one of Red's
four domains are queued; the rest (domain controller, firewall, ...) are
listed as out of scope with a reason, never silently dropped.

Every ranked item carries its component scores, so the report can say *why*
an asset was tested first rather than asserting it.
"""
from __future__ import annotations

from dataclasses import dataclass, field

TIER_SCORE = {"Critical": 1.0, "High": 0.7, "Medium": 0.4, "Low": 0.1}
MTD_CAP_MINUTES = 1440  # a day or longer counts as no urgency

# Tuned so one criticality tier (0.3 * 0.45) outweighs the full surfaces bonus
# (0.1): a High asset with lots of recon surface can't jump a Critical one.
# Coverage can: an asset whose domains are all tested drops behind untested ones.
DEFAULT_WEIGHTS = {"criticality": 0.45, "urgency": 0.25, "surfaces": 0.1, "coverage": 0.2}
SURFACE_CAP = 20

# asset_type keyword -> Red domains that apply. Matched case-insensitively.
_DOMAINS_BY_TYPE = [
    ("llm", {"llm_ml"}),
    ("chatbot", {"llm_ml"}),
    ("mobile", {"mobile_api", "business_logic"}),
    ("api", {"mobile_api", "business_logic"}),
    ("web", {"web", "business_logic"}),
]


def applicable_domains(asset_type: str) -> set[str]:
    t = (asset_type or "").lower()
    domains: set[str] = set()
    for keyword, ds in _DOMAINS_BY_TYPE:
        if keyword in t:
            domains |= ds
    return domains


@dataclass
class PriorityItem:
    asset_id: str
    score: float
    criticality_tier: str
    mtd_minutes: int
    domains: list[str]               # applicable, not yet covered first
    target_url: str | None
    components: dict[str, float] = field(default_factory=dict)

    @property
    def targetable(self) -> bool:
        return bool(self.target_url)


@dataclass
class Excluded:
    asset_id: str
    reason: str


def rank_targets(
    profiles: dict[str, dict],
    surfaces: dict[str, int] | None = None,
    tested_domains: dict[str, set[str]] | None = None,
    weights: dict[str, float] | None = None,
) -> tuple[list[PriorityItem], list[Excluded]]:
    """
    profiles:       asset_id -> GRC asset profile (GRCClient.profiles)
    surfaces:       asset_id -> number of surfaces recon discovered so far
    tested_domains: asset_id -> domains already tested on that asset
    Returns (queue sorted best-first, excluded assets with reasons).
    """
    surfaces = surfaces or {}
    tested_domains = tested_domains or {}
    w = {**DEFAULT_WEIGHTS, **(weights or {})}

    queue: list[PriorityItem] = []
    excluded: list[Excluded] = []

    for asset_id, p in profiles.items():
        domains = applicable_domains(p.get("asset_type", ""))
        if not domains:
            excluded.append(Excluded(asset_id, f"asset type {p.get('asset_type')!r} is outside Red's four domains"))
            continue

        tier = p.get("criticality_tier", "Low")
        mtd = int(p.get("mtd_minutes", MTD_CAP_MINUTES))
        tested = tested_domains.get(asset_id, set()) & domains
        components = {
            "criticality": TIER_SCORE.get(tier, 0.0),
            "urgency": 1 - min(mtd, MTD_CAP_MINUTES) / MTD_CAP_MINUTES,
            "surfaces": min(surfaces.get(asset_id, 0), SURFACE_CAP) / SURFACE_CAP,
            "coverage": 1 - len(tested) / len(domains),
        }
        score = sum(w[k] * v for k, v in components.items())
        untested = sorted(domains - tested)
        queue.append(PriorityItem(
            asset_id=asset_id,
            score=round(score, 4),
            criticality_tier=tier,
            mtd_minutes=mtd,
            domains=untested + sorted(tested),
            target_url=p.get("ip_or_url"),
            components={k: round(v, 4) for k, v in components.items()},
        ))

    queue.sort(key=lambda i: (-i.score, -TIER_SCORE.get(i.criticality_tier, 0), i.mtd_minutes, i.asset_id))
    return queue, excluded
