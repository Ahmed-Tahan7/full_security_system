"""M01-04: accept Red findings as SARIF 2.1.0.

Each result becomes a normal finding and follows the same rules as the JSON endpoint.
ruleId is the CWE, the first location uri is the asset, and result.properties carries
the other finding fields. Nothing is guessed: a missing field rejects the whole file.
"""
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ValidationError
from sqlalchemy.orm import Session

from .auth import require_service
from .database import get_db
from .ingest import ingest
from .models import Finding
from .schemas_events import FindingIn

router = APIRouter(prefix="/api/v1/findings", tags=["findings"])


class SarifLog(BaseModel):
    version: str
    runs: list[dict[str, Any]]


def to_finding(result: dict) -> FindingIn:
    data = dict(result.get("properties") or {})
    data["cwe_id"] = result.get("ruleId")
    try:
        data["target_asset"] = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    except (KeyError, IndexError, TypeError):
        pass  # validation below reports the missing asset
    data.setdefault("verified_poc", None)  # a confirmed finding without proof is still rejected
    return FindingIn(**data)


@router.post("/sarif")
def post_sarif(log: SarifLog, service: str = Depends(require_service("red")),
               db: Session = Depends(get_db)):
    if log.version != "2.1.0":
        raise HTTPException(422, "Only SARIF 2.1.0 is accepted")
    findings, errors = [], []
    results = [r for run in log.runs for r in run.get("results") or []]
    for index, result in enumerate(results):
        try:
            findings.append(to_finding(result))
        except (ValidationError, TypeError, AttributeError) as exc:
            detail = [f"{'.'.join(map(str, e['loc'])) or 'result'}: {e['msg']}" for e in exc.errors()] \
                if isinstance(exc, ValidationError) else ["not a valid SARIF result"]
            errors.append({"result": index, "errors": detail})
    if errors or not findings:
        raise HTTPException(422, errors or "No results in the SARIF file")
    outcomes = []
    for body in findings:
        try:
            _, outcome = ingest(db, kind="finding", model=Finding, id_field="finding_id",
                                status_field="exploit_status", body=body, service=service)
        except HTTPException as exc:  # stale version: report it, keep going
            outcome = {"status": "rejected_stale", "id": body.finding_id, "reason": exc.detail}
        outcomes.append(outcome)
    return {"results": outcomes}
