from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ASSET_ID_PATTERN = r"^AST-\d{3}$"
Tier = Literal["Critical", "High", "Medium", "Low"]


class AssetBody(BaseModel):
    """Fields a client may set (PUT body)."""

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
