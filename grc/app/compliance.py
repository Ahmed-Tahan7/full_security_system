"""
ISO/IEC 27001:2022 mapping + Blue's remediation list.

Read-only: computed from the findings / risks / treatments tables on every call,
so there are no new tables and nothing to keep in sync.

Rules:
  - Each finding's cwe_id maps to one or more Annex A controls (CWE_TO_ISO).
    An unmapped CWE falls back to A.8.8 (management of technical vulnerabilities).
  - A control linked to a *confirmed* finding is a "potential_gap": a vulnerability
    is evidence for review, not proof of non-compliance (a human assessor decides).
    Linked only to unconfirmed findings -> "under_review".
    Every linked finding disproved (e.g. after a retest) -> "no_open_findings".
  - Blue's remediation list = confirmed findings, ordered by the risk score of their
    asset + STRIDE category. A finding leaves the list when Red re-posts it with a
    higher version and exploit_status "disproved" (the retest).
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from .models import Finding, Risk, Treatment

ISO_STANDARD = "ISO/IEC 27001:2022 Annex A"

ISO_CONTROLS = {
    "A.5.15": "Access control",
    "A.5.17": "Authentication information",
    "A.5.18": "Access rights",
    "A.8.2": "Privileged access rights",
    "A.8.3": "Information access restriction",
    "A.8.5": "Secure authentication",
    "A.8.6": "Capacity management",
    "A.8.8": "Management of technical vulnerabilities",
    "A.8.9": "Configuration management",
    "A.8.12": "Data leakage prevention",
    "A.8.15": "Logging",
    "A.8.16": "Monitoring activities",
    "A.8.20": "Networks security",
    "A.8.24": "Use of cryptography",
    "A.8.26": "Application security requirements",
    "A.8.28": "Secure coding",
}

DEFAULT_CONTROLS = ["A.8.8"]

CWE_TO_ISO = {
    # injection
    "CWE-77": ["A.8.28", "A.8.26"],
    "CWE-78": ["A.8.28", "A.8.26"],
    "CWE-79": ["A.8.28", "A.8.26"],
    "CWE-89": ["A.8.28", "A.8.26"],
    "CWE-94": ["A.8.28", "A.8.26"],
    "CWE-1427": ["A.8.28", "A.8.26"],  # prompt injection (LLM)
    "CWE-918": ["A.8.28", "A.8.20"],  # SSRF
    "CWE-22": ["A.8.28", "A.8.3"],  # path traversal
    # access control
    "CWE-284": ["A.5.15", "A.8.3"],
    "CWE-285": ["A.5.15", "A.8.3"],
    "CWE-639": ["A.5.15", "A.8.3"],  # IDOR / BOLA
    "CWE-862": ["A.5.15", "A.8.3"],
    "CWE-863": ["A.5.15", "A.8.3"],
    "CWE-269": ["A.8.2", "A.5.18"],
    # authentication / credentials
    "CWE-287": ["A.8.5"],
    "CWE-306": ["A.8.5", "A.5.15"],
    "CWE-307": ["A.8.5"],
    "CWE-521": ["A.5.17", "A.8.5"],
    "CWE-522": ["A.5.17", "A.8.24"],
    "CWE-798": ["A.5.17", "A.8.28"],
    # crypto / data exposure
    "CWE-312": ["A.8.24"],
    "CWE-319": ["A.8.24", "A.8.20"],
    "CWE-327": ["A.8.24"],
    "CWE-200": ["A.8.12", "A.8.3"],
    "CWE-209": ["A.8.28", "A.8.12"],
    # configuration, components, logging, availability
    "CWE-16": ["A.8.9"],
    "CWE-1104": ["A.8.8"],
    "CWE-778": ["A.8.15", "A.8.16"],
    "CWE-400": ["A.8.6"],
}


def controls_for_cwe(cwe_id: str) -> list[str]:
    return CWE_TO_ISO.get(cwe_id, DEFAULT_CONTROLS)


def priority_for_score(score: int) -> str:
    """5x5 matrix bands: 20-25 P1, 12-19 P2, 6-11 P3, 1-5 P4."""
    if score >= 20:
        return "P1"
    if score >= 12:
        return "P2"
    if score >= 6:
        return "P3"
    return "P4"


def _status(f: Finding) -> str:
    return f.status or (f.payload or {}).get("exploit_status")


def iso_control_status(db: Session) -> dict:
    """One row per Annex A control that has at least one linked finding."""
    linked: dict[str, list[Finding]] = {}
    for f in db.query(Finding).all():
        for control in controls_for_cwe((f.payload or {}).get("cwe_id", "")):
            linked.setdefault(control, []).append(f)

    controls = []
    for control_id in sorted(linked, key=lambda c: [int(p) for p in c[2:].split(".")]):
        findings = linked[control_id]
        statuses = {_status(f) for f in findings}
        if "confirmed" in statuses:
            status = "potential_gap"
        elif "unconfirmed" in statuses:
            status = "under_review"
        else:
            status = "no_open_findings"
        controls.append({
            "control_id": control_id,
            "title": ISO_CONTROLS.get(control_id, ""),
            "status": status,
            "assets": sorted({f.target_asset for f in findings}),
            "finding_ids": [f.finding_id for f in findings if _status(f) != "disproved"],
        })
    return {"standard": ISO_STANDARD, "controls": controls}


def remediation_items(db: Session) -> list[dict]:
    """Confirmed findings as remediation work for Blue, highest risk first."""
    items = []
    for f in db.query(Finding).all():
        if _status(f) != "confirmed":
            continue
        p = f.payload or {}
        category = p.get("stride_category") or "unclassified"
        risk = (
            db.query(Risk)
            .filter(Risk.asset_id == f.target_asset, Risk.stride_category == category)
            .one_or_none()
        )
        treatment = None
        if risk is not None:
            treatment = (
                db.query(Treatment)
                .filter(Treatment.risk_id == risk.id)
                .order_by(Treatment.id.desc())
                .first()
            )
        score = risk.risk_score if risk else 0
        items.append({
            "finding_id": f.finding_id,
            "exercise_run_id": f.exercise_run_id,  # lets Blue link its incidents to this finding
            "target_asset": f.target_asset,
            "cwe_id": p.get("cwe_id"),
            "stride_category": category,
            "mitre_technique_id": p.get("mitre_technique_id"),
            "risk_id": risk.id if risk else None,
            "risk_score": score,
            "priority": priority_for_score(score),
            "iso_controls": controls_for_cwe(p.get("cwe_id", "")),
            "treatment_status": treatment.status if treatment else "none",
            "verified_poc": p.get("verified_poc"),  # for Blue's patch / replay
            "finding_version": f.version,
        })
    items.sort(key=lambda i: i["risk_score"], reverse=True)
    return items
