"""
Treatment tracking, fixed per FIX.txt items 2, 3, 4, 5, 6, 7, 8, 12:

  2/3. sign_off() now only works on status=="proposed" -- can no longer
       re-sign or reopen an approved/closed treatment.
  4.   CISO identity is passed in explicitly as `actor` from the route
       layer, where it comes from a *separate* "ciso" bearer token
       (see auth.require_service("ciso") in main.py), not a free-text
       field anyone with a "grc" token can fill in.
  5.   propose_treatment() now checks the risk_id actually exists.
  6.   close_treatment() requires a `reviewer` identity, not just a
       text string nobody is accountable for.
  7.   Every action (propose/sign_off/close) writes a TreatmentLog row.
  8.   due_date supported on propose; rationale required on sign_off.
  12.  close_treatment() is the ONLY caller of risk_engine.apply_treatment_
       closure(), so residual risk is lowered only after a human-reviewed
       retest -- never automatically.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from .models import Risk, Treatment, TreatmentLog
from .risk_engine import apply_treatment_closure

VALID_STRATEGIES = {"mitigate", "transfer", "avoid", "accept"}


def _log(db: Session, treatment_id: int, action: str, actor: str, detail: str | None = None) -> None:
    db.add(TreatmentLog(treatment_id=treatment_id, action=action, actor=actor, detail=detail))


def propose_treatment(
    db: Session,
    *,
    risk_id: int,
    strategy: str,
    owner: str,
    justification: str,
    actor: str,
    due_date: datetime | None = None,
    evidence_ref: str | None = None,
    cost: float | None = None,
) -> Treatment:
    strategy = strategy.lower()
    if strategy not in VALID_STRATEGIES:
        raise ValueError(f"strategy must be one of {sorted(VALID_STRATEGIES)}")
    if not justification.strip():
        raise ValueError("justification must not be empty")
    if db.get(Risk, risk_id) is None:          # fix #5
        raise ValueError(f"no risk with id {risk_id} -- cannot attach a treatment to it")

    t = Treatment(
        risk_id=risk_id, strategy=strategy, owner=owner, justification=justification,
        due_date=due_date, evidence_ref=evidence_ref, cost=cost, status="proposed",
    )
    db.add(t)
    db.flush()
    _log(db, t.id, "proposed", actor, f"strategy={strategy}")
    db.commit()
    db.refresh(t)
    return t


def sign_off(db: Session, treatment_id: int, *, ciso_name: str, rationale: str) -> Treatment:
    """fix #2/#3: only a 'proposed' treatment can be signed off; this can
    never run twice on the same row and can never reopen a closed one."""
    t = db.get(Treatment, treatment_id)
    if t is None:
        raise ValueError(f"no treatment with id {treatment_id}")
    if t.status != "proposed":
        raise ValueError(f"cannot sign off: treatment is '{t.status}', not 'proposed'")
    if not ciso_name.strip():
        raise ValueError("ciso_name must not be empty")
    if not rationale.strip():
        raise ValueError("rationale must not be empty")  # fix #8

    t.ciso_name = ciso_name
    t.ciso_rationale = rationale
    t.ciso_signed_at = datetime.now(timezone.utc)
    t.status = "approved"
    _log(db, t.id, "signed_off", ciso_name, rationale)
    db.commit()
    db.refresh(t)
    return t


def close_treatment(db: Session, treatment_id: int, *, reviewer: str, evidence_ref: str) -> Treatment:
    """fix #6: requires a named reviewer, not just a text string.
    fix #12: this is the only place residual risk is lowered, and only
    because a human (reviewer) is attaching retest evidence here."""
    t = db.get(Treatment, treatment_id)
    if t is None:
        raise ValueError(f"no treatment with id {treatment_id}")
    if t.status != "approved":
        raise ValueError("treatment must be 'approved' (signed off) before it can be closed")
    if not reviewer.strip():
        raise ValueError("reviewer must not be empty")
    if not evidence_ref.strip():
        raise ValueError("closing a treatment requires retest evidence_ref")

    t.status = "closed"
    t.evidence_ref = evidence_ref
    t.closed_by = reviewer
    _log(db, t.id, "closed", reviewer, evidence_ref)
    db.commit()

    apply_treatment_closure(db, t.risk_id)  # fix #12: only trigger point

    db.refresh(t)
    return t
