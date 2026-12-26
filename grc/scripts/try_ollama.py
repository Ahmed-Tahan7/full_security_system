"""Manual check with a real Ollama model:
    set MAPPING_LLM=ollama
    python -m scripts.try_ollama
"""
import os
from app.mapping_engine import extract_clauses, map_clause

GDPR = "Article 17\nThe data subject shall have the right to obtain erasure of personal data without undue delay."
PDPL = "Article 3\nThe controller shall retain personal data only as long as necessary and erase it when no longer needed."

os.environ.setdefault("MAPPING_LLM", "ollama")
corpus = extract_clauses("GDPR", GDPR) + extract_clauses("PDPL", PDPL)
for r in map_clause(corpus, corpus[0]):
    print(r.target_clause_id, "->", r.relationship, "|", r.rationale, "| human review:", r.needs_human_review)
