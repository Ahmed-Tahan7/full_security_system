"""
Standard-neutral regulation ingestion + cross-framework mapping.

Fixed per FIX.txt items 19-25 (26-27 remain open: LLM is still a stub,
and this file still needs to be pasted into the repo):

  19. Repeated/duplicate headings are merged into ONE clause (appended
      text) instead of silently colliding under the same clause_id.
      Sub-clauses like "Article 17(1)" now get their own distinct id.
  20. Headings are only recognized at a paragraph boundary (start of
      string, or after a blank line) -- an inline cross-reference like
      "...as required by Article 17." no longer creates a fake clause.
  21. Arabic headings (المادة / الباب / الفصل + digits) are detected, and
      Arabic-script words are kept as valid keywords, not dropped.
  22. Any text before the first detected heading is kept as its own
      "<FRAMEWORK>-PREAMBLE" clause instead of being discarded.
  23. Citation checking now also verifies quoted excerpts actually occur
      verbatim in the cited clause's text, not just that the clause_id
      exists in the corpus.
  24. relationship labels now match the handout exactly: equivalent,
      overlapping, partially_overlapping, framework_specific, conflict,
      gap -- not an invented 4-value set.
  25. Candidate scoring uses Jaccard similarity (intersection / union)
      instead of raw overlap count, so long clauses no longer win purely
      by having more unique words.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# --- heading patterns -------------------------------------------------

_EN_HEADING = r"(?:Article|Section|Clause)\s+\d+(?:\(\d+\))?[A-Za-z]?|\d+(?:\.\d+)+"
_AR_HEADING = r"(?:المادة|الباب|الفصل)\s*\d+(?:\(\d+\))?"

# fix #20: only match at a paragraph boundary (start of text, or after a
# blank line) -- NOT after every single '\n', which caught inline
# cross-references sitting at the start of a wrapped line.
_HEADING_RE = re.compile(
    # (?!\w), not \b: after "Article 17(1)" the next char is often "\n",
    # and \b would backtrack past the "(1)" to find a true word boundary
    # right after "17" instead (')' and '\n' are both non-word, so \b
    # fails there). (?!\w) just requires "not a word char next", which
    # keeps the parenthetical sub-clause intact.
    rf"(?:\A|\n\s*\n)\s*((?:{_EN_HEADING})|(?:{_AR_HEADING}))(?!\w)",
    re.UNICODE,
)

_STOPWORDS = {"the", "a", "an", "of", "to", "and", "or", "shall", "must", "this", "that", "in", "for", "by"}

# fix #21: keyword tokens now include Arabic script (\u0600-\u06FF) as
# well as Latin letters, instead of only matching [a-zA-Z].
_WORD_RE = re.compile(r"[a-zA-Z]{3,}|[\u0600-\u06FF]{2,}", re.UNICODE)

RELATIONSHIPS = {
    "equivalent", "overlapping", "partially_overlapping",
    "framework_specific", "conflict", "gap", "insufficient_evidence",
}


@dataclass
class Clause:
    clause_id: str
    framework: str
    text: str


def extract_clauses(framework: str, raw_text: str) -> list[Clause]:
    matches = list(_HEADING_RE.finditer(raw_text))
    clauses: dict[str, Clause] = {}
    order: list[str] = []

    # fix #22: preamble (anything before the first real heading) is kept,
    # not dropped.
    if matches and matches[0].start() > 0:
        preamble_text = raw_text[: matches[0].start()].strip()
        if preamble_text:
            cid = f"{framework}-PREAMBLE"
            clauses[cid] = Clause(cid, framework, preamble_text)
            order.append(cid)
    elif not matches and raw_text.strip():
        cid = f"{framework}-PREAMBLE"
        clauses[cid] = Clause(cid, framework, raw_text.strip())
        return [clauses[cid]]

    for i, m in enumerate(matches):
        start = m.start()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(raw_text)
        label = re.sub(r"\s+", "", m.group(1))
        cid = f"{framework}-{label}"
        body = raw_text[start:end].strip()

        if cid in clauses:
            # fix #19: merge instead of silently colliding under one id
            clauses[cid].text += "\n---(repeated heading, merged)---\n" + body
        else:
            clauses[cid] = Clause(cid, framework, body)
            order.append(cid)

    return [clauses[cid] for cid in order]


def _keywords(text: str) -> set[str]:
    words = _WORD_RE.findall(text)
    return {w.lower() for w in words if w.lower() not in _STOPWORDS}


def candidate_matches(corpus: list[Clause], target: Clause, top_k: int = 5) -> list[Clause]:
    """fix #25: Jaccard similarity (intersection / union), not raw overlap
    count, so a long clause no longer wins just by containing more
    unique words than a short, precisely-matching one."""
    target_kw = _keywords(target.text)
    scored = []
    for c in corpus:
        if c.framework == target.framework:
            continue
        kw = _keywords(c.text)
        union = target_kw | kw
        if not union:
            continue
        jaccard = len(target_kw & kw) / len(union)
        if jaccard > 0:
            scored.append((jaccard, c))
    scored.sort(key=lambda x: x[0], reverse=True)
    return [c for _, c in scored[:top_k]]


@dataclass
class MappingResult:
    source_clause_id: str
    target_clause_id: str
    relationship: str
    rationale: str
    cited_clause_ids: list[str] = field(default_factory=list)
    quoted_excerpts: list[str] = field(default_factory=list)  # fix #23


def llm_compare_stub(source: Clause, candidate: Clause) -> MappingResult:
    """STUB (fix #26 still open): replace with a real LLM call. Uses the
    corrected label set (fix #24) and never asserts 'equivalent' on its
    own -- forces 'insufficient_evidence' so nothing papers over the
    missing model call."""
    return MappingResult(
        source_clause_id=source.clause_id,
        target_clause_id=candidate.clause_id,
        relationship="insufficient_evidence",
        rationale="LLM comparison not wired up in this environment (stub).",
        cited_clause_ids=[source.clause_id, candidate.clause_id],
        quoted_excerpts=[],
    )


def validate_citations(result: MappingResult, corpus: list[Clause]) -> MappingResult:
    """fix #23: checks BOTH that cited clause_ids exist in the corpus AND
    that any quoted_excerpts the rationale relies on actually appear
    verbatim inside the text of the cited clauses. Either failure demotes
    the result to insufficient_evidence."""
    corpus_by_id = {c.clause_id: c for c in corpus}

    unknown_ids = [cid for cid in result.cited_clause_ids if cid not in corpus_by_id]
    if unknown_ids:
        result.relationship = "insufficient_evidence"
        result.rationale = f"Rejected: cited unknown clause id(s) {unknown_ids}"
        return result

    cited_text = " ".join(corpus_by_id[cid].text for cid in result.cited_clause_ids)
    unsupported = [q for q in result.quoted_excerpts if q not in cited_text]
    if unsupported:
        result.relationship = "insufficient_evidence"
        result.rationale = f"Rejected: quoted excerpt(s) not found verbatim in cited clauses: {unsupported}"

    if result.relationship not in RELATIONSHIPS:
        result.relationship = "insufficient_evidence"
        result.rationale = f"Rejected: '{result.relationship}' is not a valid relationship label"

    return result


def map_clause(corpus: list[Clause], source: Clause, top_k: int = 5) -> list[MappingResult]:
    candidates = candidate_matches(corpus, source, top_k=top_k)
    if not candidates:
        return [MappingResult(source.clause_id, "", "gap", "No candidate clause found in any other framework.")]
    results = []
    for cand in candidates:
        r = llm_compare_stub(source, cand)
        r = validate_citations(r, corpus)
        results.append(r)
    return results
