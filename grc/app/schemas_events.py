"""Pydantic mirror of schemas/finding.schema.json and schemas/incident.schema.json
(repo: capstone-contracts). Keep them in sync."""
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

UUID4 = r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
ASSET = r"^AST-\d{3}$"
RUN = r"^RUN-\d{4}-\d{3}$"
UTC = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$"
MITRE = r"^T\d{4}(\.\d{3})?$"
CWE = r"^CWE-\d+$"
CVSS = r"^CVSS:(3\.[01]|4\.0)/.+"

Uuid4Str = Annotated[str, Field(pattern=UUID4)]
Secs = Annotated[int, Field(ge=0)] | None  # seconds; null = not available


class ChainStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    step: int = Field(ge=1)
    domain: Literal["web", "business_logic", "llm_ml", "mobile_api"]
    action: str = Field(min_length=1)
    state: dict[str, Any] | None = None
    verified: bool


class FindingIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(pattern=UUID4)
    exercise_run_id: str = Field(pattern=RUN)
    target_asset: str = Field(pattern=ASSET)
    cwe_id: str = Field(pattern=CWE)
    stride_category: Literal[
        "Spoofing", "Tampering", "Repudiation", "Information disclosure",
        "Denial of service", "Elevation of privilege",
    ]
    mitre_technique_id: str = Field(pattern=MITRE)
    cvss_vector: str = Field(pattern=CVSS)
    exploit_status: Literal["confirmed", "unconfirmed", "disproved"]
    verified_poc: dict[str, Any] | None  # required key; null allowed unless confirmed
    chain_steps: list[ChainStep] = Field(default_factory=list)  # optional; null is not allowed
    version: int = Field(ge=1)
    timestamp: str = Field(pattern=UTC)

    @model_validator(mode="after")
    def confirmed_needs_poc(self):
        if self.exploit_status == "confirmed" and self.verified_poc is None:
            raise ValueError("a confirmed finding must carry a verified_poc")
        return self


class IncidentIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(pattern=UUID4)
    exercise_run_id: str = Field(pattern=RUN)
    target_asset: str = Field(pattern=ASSET)
    mitre_technique_id: str = Field(pattern=MITRE)
    mttd_sec: Secs
    mttc_sec: Secs
    mttr_sec: Secs
    containment_action: str | None
    residual_status: Literal["open", "mitigated", "retest_pending", "closed"]
    incident_status: Literal["suspected", "confirmed", "contained", "recovered"] | None = None
    data_loss_age_sec: Secs = None
    recovery_evidence_ref: str | None = None
    related_finding_ids: list[Uuid4Str] = []
    version: int = Field(ge=1)
    timestamp: str = Field(pattern=UTC)


class IngestResult(BaseModel):
    status: Literal["accepted", "duplicate_ignored", "quarantined"]
    id: str
    version: int | None = None
    reason: str | None = None
