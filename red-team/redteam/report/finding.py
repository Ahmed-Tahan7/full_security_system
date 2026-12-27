import uuid
from dataclasses import dataclass, field
from typing import Optional


# Maps our internal check name -> schema-valid classification + a default
# CVSS vector. These are the fields Track B "owns" per the seam contract;
# Track A only maps them to the GRC schema (it never invents classifications).
#
# NOTE: stride_category values MUST match finding.schema.json's enum exactly,
# including casing: "Elevation of privilege" (lowercase p), "Information
# disclosure", etc. A mismatch gets the finding 422-quarantined by GRC.
CHECK_METADATA = {
    "xss": {
        "cwe_id": "CWE-79",
        "stride_category": "Tampering",
        "mitre_technique_id": "T1189",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    },
    "ssrf": {
        "cwe_id": "CWE-918",
        "stride_category": "Information disclosure",
        "mitre_technique_id": "T1090",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    },
    "idor": {
        "cwe_id": "CWE-639",
        "stride_category": "Elevation of privilege",
        "mitre_technique_id": "T1078",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    },
    "sqli": {
        "cwe_id": "CWE-89",
        "stride_category": "Tampering",
        "mitre_technique_id": "T1190",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    },
}

# Valid values from finding.schema.json. Kept here so build_finding can fail
# loudly at construction instead of silently emitting a 422-bound finding.
STRIDE_CATEGORIES = {
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information disclosure",
    "Denial of service",
    "Elevation of privilege",
}
EXPLOIT_STATUSES = {"confirmed", "unconfirmed", "disproved"}


@dataclass
class Finding:
    """
    The B->A seam object. Field names mirror finding.schema.json so Track A's
    mapping is ~1:1. Track B fills these; Track A's serializer (json_exporter)
    maps them to the GRC payload and sets `version` + `timestamp` at that time.

    `version` and `timestamp` are intentionally NOT on this object: per the
    seam contract they are owned by A and stamped at serialize time.
    """
    finding_id: str
    exercise_run_id: str
    target_asset: str
    cwe_id: str
    stride_category: str
    mitre_technique_id: str
    cvss_vector: str
    exploit_status: str          # "confirmed" | "unconfirmed" | "disproved"
    verified_poc: Optional[dict] = None
    chain_steps: list = field(default_factory=list)

    def __post_init__(self):
        if self.stride_category not in STRIDE_CATEGORIES:
            raise ValueError(
                f"stride_category {self.stride_category!r} is not a schema enum "
                f"value; expected one of {sorted(STRIDE_CATEGORIES)}"
            )
        if self.exploit_status not in EXPLOIT_STATUSES:
            raise ValueError(
                f"exploit_status {self.exploit_status!r} is not valid; "
                f"expected one of {sorted(EXPLOIT_STATUSES)}"
            )
        # The rule that keeps us honest: confirmed requires a real PoC.
        if self.exploit_status == "confirmed" and not self.verified_poc:
            raise ValueError(
                "exploit_status 'confirmed' requires a non-empty verified_poc"
            )

    def to_dict(self) -> dict:
        """Raw seam dump (B's fields only). For the GRC payload, use
        report.json_exporter.to_grc_json(), which adds version + timestamp."""
        return {
            "finding_id": self.finding_id,
            "exercise_run_id": self.exercise_run_id,
            "target_asset": self.target_asset,
            "cwe_id": self.cwe_id,
            "stride_category": self.stride_category,
            "mitre_technique_id": self.mitre_technique_id,
            "cvss_vector": self.cvss_vector,
            "exploit_status": self.exploit_status,
            "verified_poc": self.verified_poc,
            "chain_steps": self.chain_steps,
        }


def build_finding(check: str, target_asset: str, exercise_run_id: str, result: dict) -> Finding:
    """
    Converts a raw check result (our dict with 'confirmed', 'token', etc.)
    into a schema-shaped Finding. Enforces the seam rule: confirmed status
    requires a non-empty verified_poc.
    """
    meta = CHECK_METADATA[check]
    # Single checks report {"confirmed": ...}; chain checks (e.g.
    # sqli_to_idor_chain) report {"chain_complete": ..., "steps": [...]}.
    confirmed = result.get("confirmed", result.get("chain_complete", False))
    chain_steps = result.get("chain_steps") or result.get("steps") or []

    if confirmed:
        exploit_status = "confirmed"
        verified_poc = result  # the whole proof dict IS the replayable PoC
    else:
        exploit_status = "unconfirmed"
        verified_poc = None  # enforced: no PoC if not confirmed

    return Finding(
        finding_id=str(uuid.uuid4()),
        exercise_run_id=exercise_run_id,
        target_asset=target_asset,
        cwe_id=meta["cwe_id"],
        stride_category=meta["stride_category"],
        mitre_technique_id=meta["mitre_technique_id"],
        cvss_vector=meta["cvss_vector"],
        exploit_status=exploit_status,
        verified_poc=verified_poc,
        chain_steps=chain_steps,
    )
