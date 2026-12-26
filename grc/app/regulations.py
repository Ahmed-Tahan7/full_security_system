"""M08-02: upload a regulation PDF, split it into clauses with page citations, search and map it.

Only PDFs with a real text layer work: there is no OCR, so scanned pages are
rejected. Arabic text extraction depends on how the PDF was made: check it.
"""
import io
import re

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pypdf import PdfReader
from sqlalchemy import String, Text, delete, select
from sqlalchemy.orm import Mapped, Session, mapped_column

from .auth import require_grc
from .database import Base, get_db
from .mapping_engine import Clause, candidate_matches
from .mappings import MappingRun, run_mapping

# A heading starts a line and is followed by nothing or by a capitalised title,
# so a wrapped sentence such as "Article 6 applies ..." is not a new clause.
HEADING = re.compile(r"^\s*(?i:(article|section|clause|المادة|مادة))\s*\(?(\d+)\)?\s*(?:$|[:.\-–]\s*|(?=[A-Z]))")
MAX_BYTES = 10 * 1024 * 1024
router = APIRouter(prefix="/api/v1/regulations", tags=["regulations"])


class RegulationClause(Base):
    __tablename__ = "regulation_clauses"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    framework: Mapped[str] = mapped_column(String(30), index=True)
    number: Mapped[int] = mapped_column()
    heading: Mapped[str] = mapped_column(String(60))
    page: Mapped[int] = mapped_column()
    text: Mapped[str] = mapped_column(Text)


def split_pages(pages: list[str]) -> list[dict]:
    clauses: dict[int, dict] = {}
    current = None
    for page_no, page in enumerate(pages, 1):
        for line in page.splitlines():
            found = HEADING.match(line)
            if found:
                number = int(found.group(2))
                word = "المادة" if "مادة" in found.group(1) else found.group(1).title()
                current = clauses.setdefault(number, {
                    "number": number, "heading": f"{word} {number}", "page": page_no, "lines": []})
                line = line[found.end():]
            if current and line.strip():
                current["lines"].append(line.strip())
    return [{"number": c["number"], "heading": c["heading"], "page": c["page"],
             "text": c["heading"] + "\n" + "\n".join(c["lines"])} for c in clauses.values()]


def _out(c: RegulationClause) -> dict:
    return {"framework": c.framework, "number": c.number, "heading": c.heading, "page": c.page, "text": c.text}


def _stored(db: Session, framework: str) -> list[RegulationClause]:
    rows = db.scalars(select(RegulationClause).where(RegulationClause.framework == framework)
                      .order_by(RegulationClause.number)).all()
    if not rows:
        raise HTTPException(404, f"no clauses stored for '{framework}'")
    return rows


@router.post("/upload", status_code=201)
def upload(framework: str = Form(pattern=r"^[A-Za-z0-9_.]{1,30}$"), file: UploadFile = File(...),
           _: str = Depends(require_grc), db: Session = Depends(get_db)):
    data = file.file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(413, "PDF is larger than 10 MB")
    try:
        pages = [p.extract_text() or "" for p in PdfReader(io.BytesIO(data)).pages]
    except Exception:  # noqa: BLE001 - any unreadable file is the caller's error
        raise HTTPException(422, "could not read this file as a PDF")
    clauses = split_pages(pages)
    if not clauses:
        raise HTTPException(422, "no article headings found (scanned PDFs are not supported)")
    db.execute(delete(RegulationClause).where(RegulationClause.framework == framework))  # re-upload replaces
    db.add_all(RegulationClause(framework=framework, **c) for c in clauses)
    db.commit()
    return {"framework": framework, "pages": len(pages), "clauses": len(clauses),
            "first": [c["heading"] for c in clauses[:5]]}


@router.get("/search")
def search(q: str, _: str = Depends(require_grc), db: Session = Depends(get_db)):
    """Keyword search over every uploaded regulation, with page citations."""
    rows = {f"{c.framework}:{c.number}": c for c in db.scalars(select(RegulationClause))}
    hits = candidate_matches([Clause(k, c.framework, c.text) for k, c in rows.items()],
                             Clause("query", "", q), top_k=5)
    return [_out(rows[h.clause_id]) for h in hits]


@router.get("/{framework}")
def list_clauses(framework: str, _: str = Depends(require_grc), db: Session = Depends(get_db)):
    return [_out(c) for c in _stored(db, framework)]


@router.post("/{framework}/map/{number}", status_code=201)
def map_uploaded(framework: str, number: int, target: str,
                 service: str = Depends(require_grc), db: Session = Depends(get_db)):
    """Map one uploaded clause to the closest clauses of another uploaded regulation."""
    source = next((c for c in _stored(db, framework) if c.number == number), None)
    if source is None:
        raise HTTPException(404, "no such clause")
    others = {c.number: c for c in _stored(db, target)}
    best = candidate_matches([Clause(str(n), target, c.text) for n, c in others.items()],
                             Clause("source", framework, source.text), top_k=3)
    if not best:
        raise HTTPException(404, "no similar clause found: possible gap, needs human review")
    body = MappingRun(source_framework=framework, source_text=source.text[:6000], target_framework=target,
                      target_text="\n\n".join(others[int(c.clause_id)].text[:6000] for c in best))
    return run_mapping(body, service, db)
