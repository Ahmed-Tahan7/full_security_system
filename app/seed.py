from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Asset

# From Appendix A.1 / Section 2 of the CNC 419 / 411 / 418 proposals.
# ip_or_url and authorized_scope are filled in later by the team once the
# real lab machines are provisioned. applicable_standards (fix #15) is now
# populated -- V8 (breach-notification) and compliance-drift checks need it.
SEED_ASSETS = [
    dict(asset_id="AST-001", asset_type="API (backend)", owner="Red lead (provisions)",
         criticality_tier="Critical", mtd_minutes=240, rpo_minutes=15,
         applicable_standards=["PCI-DSS", "ISO27001"],
         telemetry_sources=["Proxy logs", "API logs", "Container logs"],
         description="OWASP crAPI (backend API stand-in)"),
    dict(asset_id="AST-002", asset_type="Web application", owner="Red lead (provisions)",
         criticality_tier="High", mtd_minutes=240, rpo_minutes=30,
         applicable_standards=["PCI-DSS", "GDPR", "PDPL"],
         telemetry_sources=["Proxy logs", "App logs"],
         description="OWASP Juice Shop (own database)"),
    dict(asset_id="AST-003", asset_type="Database server", owner="Blue lead (provisions)",
         criticality_tier="Critical", mtd_minutes=240, rpo_minutes=15,
         applicable_standards=["GDPR", "PDPL", "ISO27001"],
         telemetry_sources=["auditd", "Auth logs", "DB logs"],
         description="Ubuntu + standalone PostgreSQL"),
    dict(asset_id="AST-004", asset_type="AI / LLM chatbot", owner="Red lead (provisions)",
         criticality_tier="Medium", mtd_minutes=480, rpo_minutes=60,
         applicable_standards=["ISO42001", "GDPR", "PDPL"],
         telemetry_sources=["Sanitized app logs"],
         description="FastAPI + local Ollama support chatbot"),
    dict(asset_id="AST-005", asset_type="Domain controller", owner="Blue lead (provisions)",
         criticality_tier="Critical", mtd_minutes=240, rpo_minutes=60,
         applicable_standards=["ISO27001", "NIST-800-53"],
         telemetry_sources=["Domain controller Security logs"],
         description="Windows Server 2022 Evaluation + AD DS (capstone.test)"),
    dict(asset_id="AST-006", asset_type="Endpoint (workstation)", owner="Blue lead (provisions)",
         criticality_tier="Medium", mtd_minutes=1440, rpo_minutes=1440,
         applicable_standards=["ISO27001"],
         telemetry_sources=["Windows Security logs", "Sysmon"],
         description="Domain-joined Windows 11 Pro/Education client"),
    dict(asset_id="AST-007", asset_type="Network firewall", owner="Blue lead (provisions)",
         criticality_tier="High", mtd_minutes=240, rpo_minutes=60,
         applicable_standards=["ISO27001", "NIST-800-53"],
         telemetry_sources=["Firewall syslog", "Suricata sensor"],
         description="Virtual perimeter firewall"),
]


def seed_if_empty(db: Session) -> int:
    """Insert the 7 lab assets only if the table is empty (safe to run on every start)."""
    if db.scalars(select(Asset).limit(1)).first() is not None:
        return 0
    for item in SEED_ASSETS:
        db.add(Asset(version=1, **item))
    db.commit()
    return len(SEED_ASSETS)


def seed_or_update(db: Session) -> dict[str, int]:
    """fix #16: unlike seed_if_empty, this patches an EXISTING database --
    inserts any asset_id missing from SEED_ASSETS, and updates fields
    (criticality_tier, mtd/rpo, applicable_standards, etc.) on existing
    rows that changed, bumping their version. Run this by hand after you
    edit SEED_ASSETS, instead of wiping the database."""
    inserted = updated = 0
    for item in SEED_ASSETS:
        asset = db.get(Asset, item["asset_id"])
        if asset is None:
            db.add(Asset(version=1, **item))
            inserted += 1
            continue
        changed = False
        for key, value in item.items():
            if getattr(asset, key) != value:
                setattr(asset, key, value)
                changed = True
        if changed:
            asset.version += 1
            updated += 1
    db.commit()
    return {"inserted": inserted, "updated": updated}
