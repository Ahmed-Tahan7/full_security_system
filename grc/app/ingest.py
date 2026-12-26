"""Shared ingestion rules for POST /findings and POST /incidents.

 1. asset_id not in the register      -> quarantine (202), never stored as a record
 2. same ID, identical content        -> duplicate ignored (200)
 3. same ID, higher version           -> update (201); the change is logged
 4. same ID, same/lower version, differs -> stale (409); stored state is NOT overwritten
 5. new ID                            -> accepted (201)
"""
from fastapi import HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import IngestLog, QuarantineItem
from .registry import asset_exists
from .risk_engine import recalculate_risk_for_asset


def _log(db: Session, kind: str, record_id: str, version: int, action: str, service: str) -> None:
    db.add(IngestLog(kind=kind, record_id=record_id, version=version, action=action, service=service))


def ingest(
    db: Session,
    *,
    kind: str,
    model,
    id_field: str,
    status_field: str,
    body: BaseModel,
    service: str,
) -> tuple[int, dict]:
    payload = body.model_dump(mode="json", exclude_unset=True)
    record_id: str = payload[id_field]
    version: int = payload["version"]
    asset_id: str = payload["target_asset"]

    # 1) unknown asset -> quarantine
    if not asset_exists(db, asset_id):
        reason = f"asset_id {asset_id} is not in the asset register"
        already = db.scalars(
            select(QuarantineItem).where(QuarantineItem.kind == kind, QuarantineItem.record_id == record_id)
        ).all()
        if not any(q.payload == payload for q in already):
            db.add(QuarantineItem(kind=kind, record_id=record_id, service=service, reason=reason, payload=payload))
            _log(db, kind, record_id, version, "quarantined", service)
            db.commit()
        return 202, {"status": "quarantined", "id": record_id, "version": version, "reason": reason}

    existing = db.get(model, record_id)

    # 5) new record
    if existing is None:
        db.add(
            model(
                **{id_field: record_id},
                exercise_run_id=payload["exercise_run_id"],
                target_asset=asset_id,
                status=payload[status_field],
                version=version,
                payload=payload,
            )
        )
        _log(db, kind, record_id, version, "accepted", service)
        db.commit()
        if kind == "finding":  # inherent risk only; residual only moves via treatment closure
            recalculate_risk_for_asset(db, asset_id)
        return 201, {"status": "accepted", "id": record_id, "version": version, "reason": None}

    # 2) identical duplicate
    if existing.payload == payload:
        _log(db, kind, record_id, version, "duplicate_ignored", service)
        db.commit()
        return 200, {"status": "duplicate_ignored", "id": record_id, "version": existing.version, "reason": None}

    # 3) newer version -> update
    if version > existing.version:
        existing.exercise_run_id = payload["exercise_run_id"]
        existing.target_asset = asset_id
        existing.status = payload[status_field]
        existing.version = version
        existing.payload = payload
        _log(db, kind, record_id, version, "updated", service)
        db.commit()
        if kind == "finding":
            recalculate_risk_for_asset(db, asset_id)
        return 201, {"status": "accepted", "id": record_id, "version": version, "reason": None}

    # 4) stale / conflicting -> reject, keep the stored state
    _log(db, kind, record_id, version, "rejected_stale", service)
    db.commit()
    raise HTTPException(
        409,
        f"{record_id}: stored version is {existing.version}; version {version} cannot overwrite it",
    )
