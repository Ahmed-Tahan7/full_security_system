from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Asset

# From Appendix A.1 / Section 2 of the CNC 419 / 411 / 418 proposals.
# ip_or_url, authorized_scope and applicable_standards are filled later by the team.
SEED_ASSETS = [
    dict(asset_id="AST-001", asset_type="API (backend)", owner="Red lead (provisions)",
         criticality_tier="Critical", mtd_minutes=240, rpo_minutes=15,
         telemetry_sources=["Proxy logs", "API logs", "Container logs"],
         description="OWASP crAPI (backend API stand-in)"),
    dict(asset_id="AST-002", asset_type="Web application", owner="Red lead (provisions)",
         criticality_tier="High", mtd_minutes=240, rpo_minutes=30,
         telemetry_sources=["Proxy logs", "App logs"],
         description="OWASP Juice Shop (own database)"),
    dict(asset_id="AST-003", asset_type="Database server", owner="Blue lead (provisions)",
         criticality_tier="Critical", mtd_minutes=240, rpo_minutes=15,
         telemetry_sources=["auditd", "Auth logs", "DB logs"],
         description="Ubuntu + standalone PostgreSQL"),
    dict(asset_id="AST-004", asset_type="AI / LLM chatbot", owner="Red lead (provisions)",
         criticality_tier="Medium", mtd_minutes=480, rpo_minutes=60,
         telemetry_sources=["Sanitized app logs"],
         description="FastAPI + local Ollama support chatbot"),
    dict(asset_id="AST-005", asset_type="Domain controller", owner="Blue lead (provisions)",
         criticality_tier="Critical", mtd_minutes=240, rpo_minutes=60,
         telemetry_sources=["Domain controller Security logs"],
         description="Windows Server 2022 Evaluation + AD DS (capstone.test)"),
    dict(asset_id="AST-006", asset_type="Endpoint (workstation)", owner="Blue lead (provisions)",
         criticality_tier="Medium", mtd_minutes=1440, rpo_minutes=1440,
         telemetry_sources=["Windows Security logs", "Sysmon"],
         description="Domain-joined Windows 11 Pro/Education client"),
    dict(asset_id="AST-007", asset_type="Network firewall", owner="Blue lead (provisions)",
         criticality_tier="High", mtd_minutes=240, rpo_minutes=60,
         telemetry_sources=["Firewall syslog", "Suricata sensor"],
         description="Virtual perimeter firewall"),
]


def seed_if_empty(db: Session) -> int:
    """Insert the 7 lab assets only if the table is empty (safe to run on every start)."""
    if db.scalars(select(Asset).limit(1)).first() is not None:
        return 0
    for item in SEED_ASSETS:
        db.add(Asset(version=1, applicable_standards=[], **item))
    db.commit()
    return len(SEED_ASSETS)
