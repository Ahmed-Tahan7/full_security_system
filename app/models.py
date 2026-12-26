from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .database import Base


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Asset(Base):
    """Canonical shared asset register (GRC owns it)."""

    __tablename__ = "assets"

    asset_id: Mapped[str] = mapped_column(String(7), primary_key=True)  # AST-NNN
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ip_or_url: Mapped[str | None] = mapped_column(String(255), nullable=True)
    asset_type: Mapped[str] = mapped_column(String(100))
    owner: Mapped[str] = mapped_column(String(100))
    authorized_scope: Mapped[str | None] = mapped_column(Text, nullable=True)
    criticality_tier: Mapped[str] = mapped_column(String(10))
    mtd_minutes: Mapped[int] = mapped_column(Integer)
    rpo_minutes: Mapped[int] = mapped_column(Integer)
    applicable_standards: Mapped[list] = mapped_column(JSON, default=list)
    telemetry_sources: Mapped[list] = mapped_column(JSON, default=list)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )


class Finding(Base):
    """Red -> GRC findings. `status` = exploit_status. Full validated body kept in `payload`."""

    __tablename__ = "findings"

    finding_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    exercise_run_id: Mapped[str] = mapped_column(String(12), index=True)
    target_asset: Mapped[str] = mapped_column(String(7), index=True)
    status: Mapped[str] = mapped_column(String(20))
    version: Mapped[int] = mapped_column(Integer)
    payload: Mapped[dict] = mapped_column(JSON)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class Incident(Base):
    """Blue -> GRC incidents. `status` = residual_status."""

    __tablename__ = "incidents"

    incident_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    exercise_run_id: Mapped[str] = mapped_column(String(12), index=True)
    target_asset: Mapped[str] = mapped_column(String(7), index=True)
    status: Mapped[str] = mapped_column(String(20))
    version: Mapped[int] = mapped_column(Integer)
    payload: Mapped[dict] = mapped_column(JSON)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class QuarantineItem(Base):
    """Events with an asset_id that is not in the register. Never used for scoring."""

    __tablename__ = "quarantine"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(10))  # finding | incident
    record_id: Mapped[str] = mapped_column(String(36), index=True)
    service: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str] = mapped_column(Text)
    payload: Mapped[dict] = mapped_column(JSON)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class IngestLog(Base):
    """Append-only audit trail: every accepted / updated / duplicate / stale / quarantined event."""

    __tablename__ = "ingest_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(10))
    record_id: Mapped[str] = mapped_column(String(36), index=True)
    version: Mapped[int] = mapped_column(Integer)
    action: Mapped[str] = mapped_column(String(30))
    service: Mapped[str] = mapped_column(String(20))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)



class Risk(Base):
    __tablename__ = "risks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[str] = mapped_column(String(7), index=True)
    stride_category: Mapped[str] = mapped_column(String(30))
    likelihood: Mapped[int] = mapped_column(Integer)                 # 1-5, from CONFIRMED findings only
    impact: Mapped[int] = mapped_column(Integer)                      # 1-5, from asset criticality
    risk_score: Mapped[int] = mapped_column(Integer)                   # inherent: likelihood * impact
    residual_score: Mapped[int] = mapped_column(Integer)                # starts == risk_score; only
                                                                          # lowered when a Treatment is
                                                                          # CLOSED (human-reviewed retest)
    source_finding_ids: Mapped[list] = mapped_column(JSON, default=list)
    bia_downtime_pass: Mapped[bool | None] = mapped_column(nullable=True)
    bia_dataloss_pass: Mapped[bool | None] = mapped_column(nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class RiskHistory(Base):
    """One row per overwrite of a Risk, so scores are never silently lost."""
    __tablename__ = "risk_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    risk_id: Mapped[int] = mapped_column(Integer, index=True)
    likelihood: Mapped[int] = mapped_column(Integer)
    impact: Mapped[int] = mapped_column(Integer)
    risk_score: Mapped[int] = mapped_column(Integer)
    residual_score: Mapped[int] = mapped_column(Integer)
    source_finding_ids: Mapped[list] = mapped_column(JSON, default=list)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Treatment(Base):
    __tablename__ = "treatments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    risk_id: Mapped[int] = mapped_column(Integer, index=True)
    strategy: Mapped[str] = mapped_column(String(20))        # mitigate|transfer|avoid|accept
    owner: Mapped[str] = mapped_column(String(100))
    justification: Mapped[str] = mapped_column(Text)
    due_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    evidence_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    cost: Mapped[float | None] = mapped_column(nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="proposed")  # proposed|approved|closed
    ciso_name: Mapped[str | None] = mapped_column(String(100), nullable=True)
    ciso_rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    ciso_signed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_by: Mapped[str | None] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class TreatmentLog(Base):
    """Audit trail: one row per propose/sign_off/close action."""
    __tablename__ = "treatment_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    treatment_id: Mapped[int] = mapped_column(Integer, index=True)
    action: Mapped[str] = mapped_column(String(20))   # proposed|signed_off|closed
    actor: Mapped[str] = mapped_column(String(100))
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Mapping(Base):
    """One suggested cross-framework mapping. Nothing is approved without a human."""
    __tablename__ = "mappings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_clause_id: Mapped[str] = mapped_column(String(100), index=True)
    target_clause_id: Mapped[str] = mapped_column(String(100))
    source_text: Mapped[str] = mapped_column(Text)
    target_text: Mapped[str] = mapped_column(Text)
    relationship_suggested: Mapped[str] = mapped_column(String(30))
    relationship_final: Mapped[str | None] = mapped_column(String(30), nullable=True)
    rationale: Mapped[str] = mapped_column(Text)
    quoted_excerpts: Mapped[list] = mapped_column(JSON, default=list)
    comparer: Mapped[str] = mapped_column(String(100))
    status: Mapped[str] = mapped_column(String(20), default="pending_review")
    reviewer: Mapped[str | None] = mapped_column(String(100), nullable=True)
    review_rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class AIModel(Base):
    """M08-04: AI model governance register."""

    __tablename__ = "ai_models"

    model_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    details: Mapped[dict] = mapped_column(JSON)
    version: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(20))
    reviewer: Mapped[str | None] = mapped_column(String(100), nullable=True)
    rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
