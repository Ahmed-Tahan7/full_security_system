"""
A4 — JSON exporter. The ONLY place a seam Finding becomes the payload that
goes to POST /api/v1/findings. Track A sets `version` and `timestamp` here
(owned by A, stamped at serialize time per the seam contract) and enforces
the confirmed-requires-PoC rule in code, not just by agreement.
"""
from datetime import datetime, timezone

from redteam.report.chain_steps import normalize_chain_steps
from redteam.report.finding import Finding


def utc_now_iso() -> str:
    """ISO 8601 UTC with a trailing Z, matching the schema timestamp pattern
    (^...T..:..:..(\\.\\d+)?Z$). No microseconds — kept clean and stable."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def to_grc_json(finding: Finding, version: int = 1, timestamp: str | None = None) -> dict:
    """
    Map a Finding to the exact GRC finding.schema.json shape.

    - `version` starts at 1; a reposted/retested finding bumps it (A3's job).
    - `timestamp` defaults to now (UTC); callers may pass a fixed value for
      reproducible tests or to preserve an original post time on retest.
    - Raises if a confirmed finding has no verified_poc — the serializer is
      the enforcement point, so a planner/domain bug can't ship a bare claim.
    - `chain_steps` is emitted only when non-empty (it's optional in the
      schema), matching the shape of the reference mock payloads.
    """
    if version < 1:
        raise ValueError(f"version must be >= 1, got {version}")
    if finding.exploit_status == "confirmed" and not finding.verified_poc:
        raise ValueError(
            f"refusing to serialize finding {finding.finding_id}: "
            "exploit_status 'confirmed' requires a non-empty verified_poc"
        )

    payload = {
        "finding_id": finding.finding_id,
        "exercise_run_id": finding.exercise_run_id,
        "target_asset": finding.target_asset,
        "cwe_id": finding.cwe_id,
        "stride_category": finding.stride_category,
        "mitre_technique_id": finding.mitre_technique_id,
        "cvss_vector": finding.cvss_vector,
        "exploit_status": finding.exploit_status,
        "verified_poc": finding.verified_poc,
        "version": version,
        "timestamp": timestamp or utc_now_iso(),
    }
    if finding.chain_steps:
        steps = normalize_chain_steps(finding.chain_steps)
        # A confirmed chain can't rest on a step that never verified.
        if finding.exploit_status == "confirmed" and not all(s["verified"] for s in steps):
            raise ValueError(
                f"refusing to serialize finding {finding.finding_id}: "
                "confirmed chain contains an unverified step"
            )
        payload["chain_steps"] = steps
    return payload
