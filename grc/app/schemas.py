from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ASSET_ID_PATTERN = r"^AST-\d{3}$"
Tier = Literal["Critical", "High", "Medium", "Low"]


class AssetBody(BaseModel):
    """Fields a client may set (PUT body)."""

    hostname: str | None = None
    ip_or_url: str | None = None
    asset_type: str = Field(min_length=1)
    owner: str = Field(min_length=1)
    authorized_scope: str | None = None
    criticality_tier: Tier
    mtd_minutes: int = Field(ge=0)
    rpo_minutes: int = Field(ge=0)
    applicable_standards: list[str] = []
    telemetry_sources: list[str] = []
    description: str | None = None


class AssetProfile(AssetBody):
    """Response of GET /api/v1/assets/profile (shared contract fields + version)."""

    model_config = ConfigDict(from_attributes=True)

    asset_id: str = Field(pattern=ASSET_ID_PATTERN)
    version: int


class TreatmentCreate(BaseModel):
    """fix #9: free-text fields now travel in a JSON body, not a URL query string."""
    risk_id: int
    strategy: Literal["mitigate", "transfer", "avoid", "accept"]
    owner: str = Field(min_length=1)
    justification: str = Field(min_length=1)
    due_date: str | None = None  # ISO 8601, parsed by the route
    evidence_ref: str | None = None
    cost: float | None = None


class TreatmentSignoff(BaseModel):
    ciso_name: str = Field(min_length=1)
    rationale: str = Field(min_length=1)


class TreatmentClose(BaseModel):
    reviewer: str = Field(min_length=1)
    evidence_ref: str = Field(min_length=1)


class BiaCheckRequest(BaseModel):
    rto_minutes: float = Field(ge=0)
    wrt_minutes: float = Field(ge=0)
    data_loss_age_minutes: float = Field(ge=0)
