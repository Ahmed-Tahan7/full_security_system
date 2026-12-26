"""V2 evaluation against the human-labelled reference set.
    python -m scripts.evaluate_mapping            (dev split)
    python -m scripts.evaluate_mapping test       (final run only)
Label non-matching pairs as framework_specific.
"""
import csv
import glob
import sys
from collections import Counter

from app.mapping_engine import (RELATIONSHIPS, Clause, _comparer,
                                flag_potential_conflict, validate_citations)


def predict(row):
    a = Clause("A-" + row["pair_id"], "A", row["clause_a"])
    b = Clause("B-" + row["pair_id"], "B", row["clause_b"])
    result = flag_potential_conflict(a, b) or _comparer()(a, b)
    return validate_citations(result, [a, b]).relationship


def kappa(pairs):
    n = len(pairs)
    observed = sum(x == y for x, y in pairs) / n
    first, second = Counter(x for x, _ in pairs), Counter(y for _, y in pairs)
    expected = sum(first[k] * second[k] for k in first) / n ** 2
    return 1.0 if expected == 1 else (observed - expected) / (1 - expected)


def scores(pairs):
    """pairs = (truth, predicted). Returns {label: (precision, recall, f1)}."""
    out = {}
    for label in sorted({t for t, _ in pairs}):
        tp = sum(t == p == label for t, p in pairs)
        predicted = sum(p == label for _, p in pairs)
        actual = sum(t == label for t, _ in pairs)
        precision, recall = tp / predicted if predicted else 0.0, tp / actual
        f1 = 2 * precision * recall / (precision + recall) if tp else 0.0
        out[label] = (precision, recall, f1)
    return out


def report(name, pairs):
    table = scores(pairs)
    print(f"\n== {name}: {len(pairs)} pairs, macro-F1 {sum(s[2] for s in table.values()) / len(table):.2f}")
    for label, (p, r, f) in table.items():
        print(f"{label:22} P {p:.2f}  R {r:.2f}  F1 {f:.2f}")
    print("confusion (truth -> predicted):", dict(Counter(pairs)))
    others = [p for t, p in pairs if t != "conflict"]
    if others:
        print(f"conflict false-alarm rate: {sum(p == 'conflict' for p in others) / len(others):.2f}")


def main(split="dev"):
    rows = []
    for path in sorted(glob.glob("data/mapping_reference*.csv")):
        with open(path, encoding="utf-8-sig", newline="") as f:
            rows += [r for r in csv.DictReader(f) if r["split"].strip().lower() == split]
    rows = [r for r in rows if r["final_label"].strip()]
    if not rows:
        sys.exit(f"No labelled pairs in split '{split}'.")
    bad = [r["pair_id"] for r in rows if r["final_label"].strip().lower() not in RELATIONSHIPS]
    if bad:
        sys.exit(f"Invalid final_label in: {bad}")
    double = [((r.get("label_a") or "").strip().lower(), (r.get("label_b") or "").strip().lower()) for r in rows
              if (r.get("label_a") or "").strip() and (r.get("label_b") or "").strip()]
    if double:
        print(f"Cohen's kappa ({len(double)} pairs): {kappa(double):.2f}")
    results = []
    for i, r in enumerate(rows, 1):
        results.append((r["lang"].strip().lower(), (r["final_label"].strip().lower(), predict(r))))
        print(f"{i}/{len(rows)}", end="\r", flush=True)
    report("all", [pair for _, pair in results])
    for lang in sorted({lang for lang, _ in results}):
        report(lang, [pair for code, pair in results if code == lang])


if __name__ == "__main__":
    main(*sys.argv[1:2])
