"""Mapping engine: V1 (unseen regulation), V2 (quality gates), V3 (conflict).
Offline only: the LLM comparison is still a stub, so these test the
extraction, retrieval and the anti-hallucination / human-review gates."""
from app.mapping_engine import (
    Clause, MappingResult, candidate_matches, extract_clauses,
    flag_potential_conflict, map_clause, validate_citations,
)

GDPR = """Preamble before any article.

Article 17
The data subject shall have the right to obtain erasure of personal data without undue delay.

Article 17(3)
Paragraphs 1 and 2 shall not apply to the extent that processing is necessary for a legal obligation.

Article 5
Personal data shall be processed lawfully, fairly and transparently.

Article 5
Personal data shall be kept no longer than necessary.
"""
PDPL = """Article 3
The controller shall retain personal data only as long as necessary and erase it when no longer needed.

As required by Article 9 of this Law, transfers abroad need approval.

المادة 4
يجب على المتحكم حذف البيانات الشخصية عند انتهاء الغرض منها
"""
CIRCULAR = """Section 1
Licensed entities must retain transaction records in Egypt for 5 years.
"""


def corpus():
    return (extract_clauses("GDPR", GDPR) + extract_clauses("PDPL", PDPL)
            + extract_clauses("CIRCULAR", CIRCULAR))


def ids(cs):
    return [c.clause_id for c in cs]


# ---- extraction (V1) ----
def test_subclause_has_its_own_id():
    assert {"GDPR-Article17", "GDPR-Article17(3)"} <= set(ids(extract_clauses("GDPR", GDPR)))


def test_repeated_heading_is_merged_not_duplicated():
    got = ids(extract_clauses("GDPR", GDPR))
    assert got.count("GDPR-Article5") == 1
    art5 = next(c for c in extract_clauses("GDPR", GDPR) if c.clause_id == "GDPR-Article5")
    assert "lawfully" in art5.text and "no longer than necessary" in art5.text


def test_inline_cross_reference_is_not_a_clause():
    assert "PDPL-Article9" not in ids(extract_clauses("PDPL", PDPL))


def test_arabic_heading_detected_and_preamble_kept():
    assert "PDPL-المادة4" in ids(extract_clauses("PDPL", PDPL))
    assert "GDPR-PREAMBLE" in ids(extract_clauses("GDPR", GDPR))


def test_text_with_no_headings_becomes_one_preamble_clause():
    assert ids(extract_clauses("X", "just some text")) == ["X-PREAMBLE"]


# ---- retrieval (V1/V2) ----
def test_erasure_clause_finds_the_matching_retention_erasure_clause():
    c = corpus()
    src = next(x for x in c if x.clause_id == "GDPR-Article17")
    assert "PDPL-Article3" in ids(candidate_matches(c, src))


def test_arabic_clause_can_be_retrieved_from_arabic_text():
    ar = Clause("PDPL-Art4", "PDPL", "يجب على المتحكم حذف البيانات الشخصية")
    src = Clause("X-1", "X", "حذف البيانات الشخصية عند انتهاء الغرض")
    assert ids(candidate_matches([ar], src)) == ["PDPL-Art4"]


def test_no_match_is_reported_as_a_gap_for_human_review():
    c = corpus()
    lonely = Clause("Z-1", "Z", "zzzz qqqq wwww")
    r = map_clause(c + [lonely], lonely)
    assert r[0].relationship == "gap" and r[0].needs_human_review


# ---- anti-hallucination gates (V2) ----
def test_unknown_clause_id_is_rejected():
    r = MappingResult("GDPR-Article17", "PDPL-Article3", "equivalent", "x",
                      cited_clause_ids=["GDPR-Article999"])
    assert validate_citations(r, corpus()).relationship == "insufficient_evidence"


def test_made_up_quote_is_rejected():
    r = MappingResult("GDPR-Article17", "PDPL-Article3", "equivalent", "x",
                      cited_clause_ids=["GDPR-Article17"], quoted_excerpts=["this text is invented"])
    assert validate_citations(r, corpus()).relationship == "insufficient_evidence"


def test_equivalence_without_quoted_evidence_is_not_auto_approved():
    r = MappingResult("GDPR-Article17", "PDPL-Article3", "equivalent", "looks similar",
                      cited_clause_ids=["GDPR-Article17", "PDPL-Article3"])
    out = validate_citations(r, corpus())
    assert out.relationship == "insufficient_evidence" and out.needs_human_review


def test_equivalence_with_verbatim_quote_is_kept():
    r = MappingResult("GDPR-Article17", "PDPL-Article3", "equivalent", "both require erasure",
                      cited_clause_ids=["GDPR-Article17", "PDPL-Article3"],
                      quoted_excerpts=["right to obtain erasure of personal data"])
    assert validate_citations(r, corpus()).relationship == "equivalent"


def test_invalid_label_is_rejected_with_the_real_label_in_the_message():
    r = MappingResult("a", "b", "totally_same", "x")
    out = validate_citations(r, corpus())
    assert out.relationship == "insufficient_evidence" and "totally_same" in out.rationale


def test_stub_never_claims_equivalence():
    c = corpus()
    src = next(x for x in c if x.clause_id == "GDPR-Article17")
    assert all(r.relationship != "equivalent" for r in map_clause(c, src))


# ---- V3 conflict ----
def test_erasure_vs_retention_is_flagged_for_human_with_both_clauses_cited():
    c = corpus()
    src = next(x for x in c if x.clause_id == "GDPR-Article17")
    conflicts = [r for r in map_clause(c, src) if r.relationship == "conflict"]
    assert any(r.target_clause_id == "CIRCULAR-Section1" for r in conflicts)
    r = next(r for r in conflicts if r.target_clause_id == "CIRCULAR-Section1")
    assert set(r.cited_clause_ids) == {"GDPR-Article17", "CIRCULAR-Section1"}
    assert r.needs_human_review and "No side is chosen" in r.rationale
    assert len(r.quoted_excerpts) == 2


def test_same_framework_is_never_a_conflict():
    a = Clause("G-1", "G", "erasure of data"); b = Clause("G-2", "G", "retain data")
    assert flag_potential_conflict(a, b) is None


# ---- Ollama comparer (model call faked; no real model needed) ----
import json as _json

from app import mapping_engine as me


def _pair():
    c = corpus()
    return (next(x for x in c if x.clause_id == "GDPR-Article17"),
            next(x for x in c if x.clause_id == "PDPL-Article3"), c)


def test_ollama_good_reply_with_real_quote_is_kept(monkeypatch):
    a, b, c = _pair()
    monkeypatch.setattr(me, "_ollama_chat", lambda p: _json.dumps({
        "relationship": "overlapping", "rationale": "both cover erasure",
        "quoted_excerpts": ["right to obtain erasure of personal data"]}))
    assert validate_citations(me.llm_compare_ollama(a, b), c).relationship == "overlapping"


def test_ollama_invented_quote_is_demoted(monkeypatch):
    a, b, c = _pair()
    monkeypatch.setattr(me, "_ollama_chat", lambda p: _json.dumps({
        "relationship": "equivalent", "rationale": "x", "quoted_excerpts": ["words nobody wrote"]}))
    assert validate_citations(me.llm_compare_ollama(a, b), c).relationship == "insufficient_evidence"


def test_ollama_garbage_or_offline_never_crashes(monkeypatch):
    a, b, _ = _pair()
    monkeypatch.setattr(me, "_ollama_chat", lambda p: "not json at all")
    assert me.llm_compare_ollama(a, b).relationship == "insufficient_evidence"

    def boom(p): raise ConnectionError("ollama is off")
    monkeypatch.setattr(me, "_ollama_chat", boom)
    r = me.llm_compare_ollama(a, b)
    assert r.relationship == "insufficient_evidence" and r.needs_human_review


def test_env_switch_selects_ollama(monkeypatch):
    a, _, c = _pair()
    monkeypatch.setenv("MAPPING_LLM", "ollama")
    monkeypatch.setattr(me, "_ollama_chat", lambda p: _json.dumps({
        "relationship": "framework_specific", "rationale": "x", "quoted_excerpts": []}))
    assert any(r.relationship == "framework_specific" for r in map_clause(c, a))


def test_retention_limit_that_also_requires_erasure_is_not_flagged():
    c = corpus()
    g17 = next(x for x in c if x.clause_id == "GDPR-Article17")
    p3 = next(x for x in c if x.clause_id == "PDPL-Article3")
    assert flag_potential_conflict(g17, p3) is None


def test_quote_with_different_line_breaks_is_accepted():
    from app.mapping_engine import Clause, MappingResult, validate_citations
    c = Clause("GDPR-Article17", "GDPR", "Article 17\nThe data subject may request erasure.")
    r = MappingResult(c.clause_id, c.clause_id, "equivalent", "x", [c.clause_id],
                      ["Article 17 The data subject may request erasure."])
    assert validate_citations(r, [c]).relationship == "equivalent"
