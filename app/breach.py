"""V8: GDPR / PDPL breach-notification clocks, drafts and human sign-off.

Awareness = timestamp of the first version of an incident that shows it as confirmed.
It is stored once, so later updates never move a deadline.
Public holidays are not handled when counting working days.
Deadlines and drafts are subject to legal review; nothing is sent automatically.
"""
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import JSON, DateTime, String, UniqueConstraint, select
from sqlalchemy.orm import Mapped, Session, mapped_column

from .auth import require_ciso, require_grc, require_service
from .database import Base, get_db
from .models import Asset

REGIMES = {"GDPR": "Supervisory authority (GDPR Art 33)",
           "PDPL": "Personal Data Protection Center (PDPL Art 7)"}
CONFIRMED = {"confirmed", "contained", "recovered"}
DUE_SOON = timedelta(hours=24)


class BreachClock(Base):
    __tablename__ = "breach_clocks"
    __table_args__ = (UniqueConstraint("incident_id", "regime"),)

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(String(36), index=True)
    asset_id: Mapped[str] = mapped_column(String(7))
    regime: Mapped[str] = mapped_column(String(10))
    aware_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    draft: Mapped[dict] = mapped_column(JSON)
    signed_by: Mapped[str | None] = mapped_column(String(100), nullable=True)
    signed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


def _utc(value: datetime) -> datetime:
    # SQLite drops the timezone; everything stored here is UTC
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def add_working_days(start: datetime, days: int) -> datetime:
    """Egyptian working week: Friday and Saturday are off."""
    while days:
        start += timedelta(days=1)
        if start.weekday() not in (4, 5):
            days -= 1
    return start


def start_clocks(db: Session, incident: dict) -> None:
    if incident.get("incident_status") not in CONFIRMED:
        return
    asset = db.get(Asset, incident["target_asset"])
    if asset is None:
        return
    regimes = [r for r in REGIMES if r in asset.applicable_standards]
    aware = datetime.fromisoformat(incident["timestamp"].replace("Z", "+00:00"))
    for regime in regimes:
        exists = db.scalars(select(BreachClock).where(
            BreachClock.incident_id == incident["incident_id"], BreachClock.regime == regime)).first()
        if exists:
            continue
        draft = {
            "recipient": REGIMES[regime],
            "incident_id": incident["incident_id"],
            "affected_asset": f"{asset.asset_id} ({asset.asset_type})",
            "aware_at": aware.isoformat(),
            "nature_of_breach": f"Confirmed incident, MITRE ATT&CK {incident['mitre_technique_id']}",
            "measures_taken": incident.get("containment_action") or "TO BE COMPLETED",
            "data_categories": "TO BE COMPLETED",
            "approx_data_subjects_and_records": "TO BE COMPLETED",
            "likely_consequences": "TO BE COMPLETED",
            "contact_point": "TO BE COMPLETED",
            "legal_review_note": ("GDPR and PDPL may both apply: legal review required."
                                  if len(regimes) > 1 else "Legal review required."),
        }
        db.add(BreachClock(incident_id=incident["incident_id"], asset_id=asset.asset_id,
                           regime=regime, aware_at=aware, draft=draft))
    db.commit()


def view(c: BreachClock, now: datetime) -> dict:
    due = _utc(c.aware_at) + timedelta(hours=72)
    if c.sent_at:
        status = "sent" if _utc(c.sent_at) <= due else "sent_late"
    elif now > due:
        status = "overdue"
    else:
        status = "due_soon" if due - now <= DUE_SOON else "running"
    subjects_due = None
    if c.regime == "PDPL" and c.sent_at:
        subjects_due = add_working_days(_utc(c.sent_at), 3).isoformat()
    return {
        "id": c.id, "incident_id": c.incident_id, "asset_id": c.asset_id, "regime": c.regime,
        "aware_at": _utc(c.aware_at).isoformat(), "due_at": due.isoformat(),
        "seconds_remaining": None if c.sent_at else int((due - now).total_seconds()),
        "status": status, "alert": status in {"due_soon", "overdue"},
        "data_subjects_due_at": subjects_due, "draft": c.draft, "signed_by": c.signed_by,
    }


router = APIRouter(prefix="/api/v1/breaches", tags=["breaches"])


class Signoff(BaseModel):
    reviewer: str = Field(min_length=1)
    draft: dict  # the completed text being approved


def _get(db: Session, clock_id: int) -> BreachClock:
    clock = db.get(BreachClock, clock_id)
    if clock is None:
        raise HTTPException(404, f"no breach notification with id {clock_id}")
    return clock


@router.get("")
def list_breaches(_: str = Depends(require_service("grc", "ciso")), db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    return [view(c, now) for c in db.scalars(select(BreachClock).order_by(BreachClock.aware_at)).all()]


@router.post("/{clock_id}/signoff")
def signoff(clock_id: int, body: Signoff, _: str = Depends(require_ciso), db: Session = Depends(get_db)):
    clock = _get(db, clock_id)
    if clock.signed_at:
        raise HTTPException(400, "already signed off")
    missing = [k for k in clock.draft if str(body.draft.get(k) or "").strip() in ("", "TO BE COMPLETED")]
    if missing:
        raise HTTPException(400, f"draft is incomplete: {missing}")
    clock.draft, clock.signed_by, clock.signed_at = body.draft, body.reviewer, datetime.now(timezone.utc)
    db.commit()
    return view(clock, datetime.now(timezone.utc))


@router.post("/{clock_id}/sent")
def mark_sent(clock_id: int, _: str = Depends(require_grc), db: Session = Depends(get_db)):
    clock = _get(db, clock_id)
    if not clock.signed_at or clock.sent_at:
        raise HTTPException(400, "needs sign-off first, and can be marked sent only once")
    clock.sent_at = datetime.now(timezone.utc)
    db.commit()
    return view(clock, clock.sent_at)
