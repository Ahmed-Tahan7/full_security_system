"""
Risk engine: turns findings + incidents + the asset register into risk-
register entries and BIA pass/fail checks.

Scoring rules (match the GRC proposal, Section 3.4):
  - impact comes from the asset's criticality_tier:
        critical=5, high=4, medium=3, low=2  (unset/unknown -> 1)
  - likelihood starts at 1 and rises with evidence on that asset+category:
        a "confirmed" finding -> likelihood 5
        an "unconfirmed" finding -> likelihood 3
        a "disproved" finding -> does not raise likelihood
  - risk_score = likelihood * impact
  - BIA checks (Section 3.3): RTO+WRT <= MTD, and data_loss_age <= RPO.
    Inputs for RTO/WRT/data_loss_age are not in the shared contract yet,
    so this takes them as explicit arguments -- wire them to wherever your
    continuity-planning data ends up living.

This module only computes and writes to the `risks` table; it does not
expose an endpoint itself (see the main.py snippet for the GET /risks route).
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from .models import Asset, Finding, Incident, Risk

_IMPACT_BY_TIER = {"critical": 5, "high": 4, "medium": 3, "low": 2}

_LIKELIHOOD_BY_EXPLOIT_STATUS = {"confirmed": 5, "unconfirmed": 3, "disproved": 1}


def _impact_for_asset(asset: Asset) -> int:
    return _IMPACT_BY_TIER.get((asset.criticality_tier or "").lower(), 1)


def recalculate_risk_for_asset(db: Session, asset_id: str) -> list[Risk]:
    """Recompute every risk-register row for one asset from its findings.
    Call this after any finding/incident ingest touching that asset.
    Returns the list of Risk rows written (one per stride_category seen).
    """
    asset = db.get(Asset, asset_id)
    if asset is None:
        return []

    impact = _impact_for_asset(asset)

    findings = (
        db.query(Finding)
        .filter(Finding.target_asset == asset_id)
        .all()
    )

    # group by stride_category (findings without one fall under "unclassified")
    by_category: dict[str, list[Finding]] = {}
    for f in findings:
        category = (f.payload or {}).get("stride_category") or "unclassified"
        by_category.setdefault(category, []).append(f)

    written: list[Risk] = []
    for category, group in by_category.items():
        likelihood = 1
        source_ids: list[str] = []
        for f in group:
            status = f.status or (f.payload or {}).get("exploit_status")
            score = _LIKELIHOOD_BY_EXPLOIT_STATUS.get(status, 1)
            if score > likelihood:
                likelihood = score
            if status in ("confirmed", "unconfirmed"):
                source_ids.append(f.finding_id)

        risk = (
            db.query(Risk)
            .filter(Risk.asset_id == asset_id, Risk.stride_category == category)
            .one_or_none()
        )
        if risk is None:
            risk = Risk(asset_id=asset_id, stride_category=category)
            db.add(risk)

        risk.likelihood = likelihood
        risk.impact = impact
        risk.risk_score = likelihood * impact
        risk.source_finding_ids = source_ids
        written.append(risk)

    db.commit()
    for r in written:
        db.refresh(r)
    return written


def check_bia(
    db: Session,
    asset_id: str,
    rto_minutes: float,
    wrt_minutes: float,
    data_loss_age_minutes: float,
) -> dict:
    """Two independent checks (Section 3.3 of the proposal):
        downtime:  RTO + WRT <= MTD
        data loss: data_loss_age <= RPO
    Returns a dict describing both results; also updates the matching
    Risk rows for this asset if any exist (bia_*_pass fields), so the
    dashboard can show BIA status next to risk score.
    """
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise ValueError(f"unknown asset_id '{asset_id}'")

    downtime_pass = (rto_minutes + wrt_minutes) <= asset.mtd_minutes
    dataloss_pass = data_loss_age_minutes <= asset.rpo_minutes

    risks = db.query(Risk).filter(Risk.asset_id == asset_id).all()
    for r in risks:
        r.bia_downtime_pass = downtime_pass
        r.bia_dataloss_pass = dataloss_pass
    db.commit()

    return {
        "asset_id": asset_id,
        "downtime_check": {
            "rto_plus_wrt": rto_minutes + wrt_minutes,
            "mtd_minutes": asset.mtd_minutes,
            "pass": downtime_pass,
        },
        "dataloss_check": {
            "data_loss_age_minutes": data_loss_age_minutes,
            "rpo_minutes": asset.rpo_minutes,
            "pass": dataloss_pass,
        },
    }
