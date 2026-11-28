"""
Treatment tracking: Mitigate / Transfer / Avoid / Accept, with mandatory
CISO sign-off before an "accept" treatment (or any treatment) is closed.

Rule (handout, human-in-the-loop governance):
  - Any strategy can be "proposed" by anyone with GRC access.
  - "accept" can never reach status "approved" without a ciso_name
    recorded via sign_off().
  - Any strategy can reach "approved" only through sign_off(); nothing
    here sets status to "approved" on creation.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from .models import Treatment

VALID_STRATEGIES = {"mitigate", "transfer", "avoid", "accept"}


def propose_treatment(
    db: Session,
    *,
    risk_id: int,
    strategy: str,
    owner: str,
    justification: str,
    evidence_ref: str | None = None,
    cost: float | None = None,
) -> Treatment:
    strategy = strategy.lower()
    if strategy not in VALID_STRATEGIES:
        raise ValueError(f"strategy must be one of {sorted(VALID_STRATEGIES)}")
    if not justification.strip():
        raise ValueError("justification must not be empty")

    t = Treatment(
        risk_id=risk_id,
        strategy=strategy,
        owner=owner,
        justification=justification,
        evidence_ref=evidence_ref,
        cost=cost,
        status="proposed",
    )
    db.add(t)
    db.commit()
    db.refresh(t)
    return t


def sign_off(db: Session, treatment_id: int, ciso_name: str) -> Treatment:
    """Only a signed-off treatment can move to 'approved'. Required for
    every strategy, not just 'accept' -- the handout asks for human
    sign-off on treatment decisions generally, and 'accept' specifically
    must never be approved without it."""
    t = db.get(Treatment, treatment_id)
    if t is None:
        raise ValueError(f"no treatment with id {treatment_id}")
    if not ciso_name.strip():
        raise ValueError("ciso_name must not be empty")

    t.ciso_name = ciso_name
    t.ciso_signed_at = datetime.now(timezone.utc)
    t.status = "approved"
    db.commit()
    db.refresh(t)
    return t


def close_treatment(db: Session, treatment_id: int, evidence_ref: str) -> Treatment:
    """Closing requires the treatment to already be approved (signed off)
    AND fresh retest evidence -- mirrors the incident 'closed' rule."""
    t = db.get(Treatment, treatment_id)
    if t is None:
        raise ValueError(f"no treatment with id {treatment_id}")
    if t.status != "approved":
        raise ValueError("treatment must be 'approved' (signed off) before it can be closed")
    if not evidence_ref.strip():
        raise ValueError("closing a treatment requires retest evidence_ref")

    t.status = "closed"
    t.evidence_ref = evidence_ref
    db.commit()
    db.refresh(t)
    return t
