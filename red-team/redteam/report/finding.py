import uuid
from dataclasses import dataclass, field
from typing import Optional


# Maps our internal check name -> (CWE id, STRIDE category, MITRE ATT&CK-ish id)
CHECK_METADATA = {
    "xss":  {"cwe_id": "CWE-79",  "stride_category": "Tampering",       "mitre_technique_id": "T1189"},
    "ssrf": {"cwe_id": "CWE-918", "stride_category": "Spoofing",        "mitre_technique_id": "T1090"},
    "idor": {"cwe_id": "CWE-639", "stride_category": "Elevation of Privilege", "mitre_technique_id": "T1078"},
    "sqli": {"cwe_id": "CWE-89",  "stride_category": "Tampering",       "mitre_technique_id": "T1190"},
}


@dataclass
class Finding:
    """
    Field names mirror finding.schema.json so Track A's mapping is ~1:1.
    Owner split per the PDF: B fills this; A only maps it to GRC/SARIF.
    """
    finding_id: str
    exercise_run_id: str
    target_asset: str
    cwe_id: str
    stride_category: str
    mitre_technique_id: str
    exploit_status: str          # "confirmed" | "unconfirmed"
    verified_poc: Optional[dict] = None
    chain_steps: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "exercise_run_id": self.exercise_run_id,
            "target_asset": self.target_asset,
            "cwe_id": self.cwe_id,
            "stride_category": self.stride_category,
            "mitre_technique_id": self.mitre_technique_id,
            "exploit_status": self.exploit_status,
            "verified_poc": self.verified_poc,
            "chain_steps": self.chain_steps,
        }


def build_finding(check: str, target_asset: str, exercise_run_id: str, result: dict) -> Finding:
    """
    Converts a raw check result (our dict with 'confirmed', 'token', etc.)
    into a schema-shaped Finding. Enforces the PDF's rule: confirmed status
    requires a non-empty verified_poc.
    """
    meta = CHECK_METADATA[check]
    confirmed = result.get("confirmed", False)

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
        exploit_status=exploit_status,
        verified_poc=verified_poc,
    )
