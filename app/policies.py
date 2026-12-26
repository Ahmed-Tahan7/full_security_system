"""M08-01 and M08-03: baseline summaries and a four-tier policy generator.

References are short paraphrased pointers, not the text of the standards, and
need checking against the official documents. Drafts come from fixed templates.
"""
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse

from .auth import require_grc

router = APIRouter(prefix="/api/v1", tags=["policies"], dependencies=[Depends(require_grc)])

# topic: (title, policy statement, control standard, procedure steps, references)
TOPICS = {
    "access-control": (
        "Access Control", "Access is granted on business need and least privilege.",
        ["Unique accounts; MFA for privileged access", "Access reviewed every quarter"],
        ["Request access with owner approval", "Grant the minimum role", "Remove access when no longer needed"],
        {"ISO/IEC 27001": "A.5.15, A.8.5", "NIST SP 800-53": "AC-2, IA-2", "PCI DSS": "Req. 8"}),
    "secure-development": (
        "Secure Development", "Software is designed and tested to resist known attacks.",
        ["Parameterized queries and input validation", "Security testing before release"],
        ["Review the code", "Run security tests", "Fix findings and retest before closure"],
        {"ISO/IEC 27001": "A.8.28, A.8.29", "NIST SP 800-53": "SA-11, SI-10", "PCI DSS": "Req. 6"}),
    "incident-response": (
        "Incident Response", "Incidents are detected, contained, reported and reviewed.",
        ["Security events are logged", "Breach deadlines are tracked from confirmation"],
        ["Record and triage", "Contain", "Assess notification duties with legal", "Write the after-action review"],
        {"ISO/IEC 27001": "A.5.24, A.5.26, A.8.15", "NIST SP 800-53": "AU-2, IR-4",
         "GDPR": "Art. 33, 34", "Egypt PDPL": "breach reporting duties", "PCI DSS": "Req. 10, 12.10"}),
    "backup-recovery": (
        "Backup and Recovery", "Critical services can be restored within agreed MTD and RPO.",
        ["RTO + WRT is at most MTD", "Backup interval is at most RPO"],
        ["Back up on schedule", "Test restores", "Record results and fix gaps"],
        {"ISO/IEC 27001": "A.8.13, A.5.30", "NIST SP 800-53": "CP-9, CP-10"}),
    "data-protection": (
        "Personal Data Protection", "Personal data is processed lawfully and kept to a minimum.",
        ["Stated legal basis and retention period", "Protection proportionate to risk"],
        ["Record the processing", "Handle data subject requests", "Send retention conflicts to legal"],
        {"GDPR": "Art. 5, 17, 25, 32", "Egypt PDPL": "Law 151 of 2020", "ISO/IEC 27001": "A.5.34"}),
    "ai-governance": (
        "AI Governance", "AI systems are registered and stay under human control.",
        ["Every model is in the AI registry", "No high-impact action without human approval"],
        ["Register the model", "Review its flags", "CISO approves or rejects", "Re-review after any change"],
        {"ISO/IEC 42001": "AI risk and impact assessment", "ISO/IEC 27001": "A.5.34",
         "NIST SP 800-30": "risk assessment process"}),
}

# Fourth tier: advice, not mandatory
GUIDELINES = {
    "access-control": "Prefer role-based groups and a password manager.",
    "secure-development": "Use the OWASP Top 10 as a review checklist.",
    "incident-response": "Rehearse with a tabletop exercise.",
    "backup-recovery": "Keep one copy offline or immutable.",
    "data-protection": "Pseudonymize data where possible.",
    "ai-governance": "Prefer local models for sensitive data.",
}


@router.get("/baselines")
def baselines():
    out: dict[str, list] = {}
    for key, (title, *_, refs) in TOPICS.items():
        for framework, ref in refs.items():
            out.setdefault(framework, []).append({"topic": key, "title": title, "reference": ref})
    return out


@router.get("/policies/{topic}", response_class=PlainTextResponse)
def policy(topic: str):
    if topic not in TOPICS:
        raise HTTPException(404, f"Topics: {', '.join(TOPICS)}")
    title, statement, standard, steps, refs = TOPICS[topic]
    n = topic.upper()
    lines = [f"# {title} (DRAFT, needs approval)", "", f"## 1. Policy POL-{n}", statement,
             "", f"## 2. Standard STD-{n} (implements POL-{n})", *[f"- {s}" for s in standard],
             "", f"## 3. Procedure SOP-{n} (implements STD-{n})",
             *[f"{i}. {s}" for i, s in enumerate(steps, 1)],
             "", f"## 4. Guideline GDL-{n} (advice for SOP-{n})", GUIDELINES[topic],
             "", "## References (summaries, verify against the official text)",
             *[f"- {f}: {r}" for f, r in refs.items()]]
    return "\n".join(lines) + "\n"
