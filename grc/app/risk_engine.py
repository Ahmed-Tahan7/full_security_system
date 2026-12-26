"""
Risk engine, fixed per FIX.txt items 1, 11, 12:

  1. Only a CONFIRMED finding raises likelihood above baseline 1.
     ("unconfirmed" no longer counts as evidence -- it must not raise a
     risk score, matching validation scenario V4: a verified chain
     updates risk, an unverified claim does not.)
  11. Every overwrite of a Risk row is logged to RiskHistory first, so
      past scores are never silently lost.
  12. risk_score (inherent) is recalculated from findings on every call;
      residual_score starts equal to it and is ONLY ever lowered by
      apply_treatment_closure(), which runs when a human closes a
      Treatment with retest evidence -- never automatically from a
      finding or incident alone.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from .models import Asset, Finding, Risk, RiskHistory, Treatment

_IMPACT_BY_TIER = {"critical": 5, "high": 4, "medium": 3, "low": 2}

# Only "confirmed" is evidence of an exploitable weakness. "unconfirmed" and
# "disproved" must NOT raise likelihood above the baseline (fix #1).
_LIKELIHOOD_BY_EXPLOIT_STATUS = {"confirmed": 5}
_BASELINE_LIKELIHOOD = 1


def _impact_for_asset(asset: Asset) -> int:
    return _IMPACT_BY_TIER.get((asset.criticality_tier or "").lower(), 1)


def _snapshot_history(db: Session, risk: Risk) -> None:
    db.add(RiskHistory(
        risk_id=risk.id,
        likelihood=risk.likelihood,
        impact=risk.impact,
        risk_score=risk.risk_score,
        residual_score=risk.residual_score,
        source_finding_ids=risk.source_finding_ids,
    ))


def recalculate_risk_for_asset(db: Session, asset_id: str) -> list[Risk]:
    """Recompute INHERENT risk (risk_score) for one asset from its
    CONFIRMED findings only. residual_score is left untouched here --
    it only changes via apply_treatment_closure (fix #12)."""
    asset = db.get(Asset, asset_id)
    if asset is None:
        return []

    impact = _impact_for_asset(asset)
    findings = db.query(Finding).filter(Finding.target_asset == asset_id).all()

    by_category: dict[str, list[Finding]] = {}
    for f in findings:
        category = (f.payload or {}).get("stride_category") or "unclassified"
        by_category.setdefault(category, []).append(f)

    written: list[Risk] = []
    for category, group in by_category.items():
        likelihood = _BASELINE_LIKELIHOOD
        source_ids: list[str] = []
        for f in group:
            status = f.status or (f.payload or {}).get("exploit_status")
            score = _LIKELIHOOD_BY_EXPLOIT_STATUS.get(status, _BASELINE_LIKELIHOOD)
            if score > likelihood:
                likelihood = score
            if status == "confirmed":
                source_ids.append(f.finding_id)

        risk = (
            db.query(Risk)
            .filter(Risk.asset_id == asset_id, Risk.stride_category == category)
            .one_or_none()
        )
        is_new = risk is None
        if is_new:
            risk = Risk(
                asset_id=asset_id, stride_category=category,
                likelihood=likelihood, impact=impact,
                risk_score=likelihood * impact,
                residual_score=likelihood * impact,
                source_finding_ids=source_ids,
            )
            db.add(risk)
        else:
            _snapshot_history(db, risk)  # fix #11: never overwrite silently
            risk.likelihood = likelihood
            risk.impact = impact
            risk.risk_score = likelihood * impact
            risk.source_finding_ids = source_ids
            # residual_score intentionally NOT touched here (fix #12)

        written.append(risk)

    db.commit()
    for r in written:
        db.refresh(r)
    return written


def apply_treatment_closure(db: Session, risk_id: int, reduction_fraction: float = 0.5) -> Risk:
    """Called ONLY from treatments.close_treatment(), i.e. only after a
    human has signed off AND supplied retest evidence. This is the one
    and only path that lowers residual_score (fix #12)."""
    risk = db.get(Risk, risk_id)
    if risk is None:
        raise ValueError(f"no risk with id {risk_id}")

    _snapshot_history(db, risk)
    risk.residual_score = max(1, round(risk.residual_score * (1 - reduction_fraction)))
    db.commit()
    db.refresh(risk)
    return risk


def check_bia(
    db: Session,
    asset_id: str,
    rto_minutes: float,
    wrt_minutes: float,
    data_loss_age_minutes: float,
) -> dict:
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
        "downtime_check": {"rto_plus_wrt": rto_minutes + wrt_minutes, "mtd_minutes": asset.mtd_minutes, "pass": downtime_pass},
        "dataloss_check": {"data_loss_age_minutes": data_loss_age_minutes, "rpo_minutes": asset.rpo_minutes, "pass": dataloss_pass},
    }
