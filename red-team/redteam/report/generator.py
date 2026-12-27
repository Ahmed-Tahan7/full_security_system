"""
A4 — technical report + executive summary, generated from a run's evidence
folder (runs/<run-id>/: summary.json, events.json, findings.json).

Every claim cites the event behind it (EV-NNNN). Model-written notes are
shown, but labelled as notes, never as evidence. Before anything is written,
check_traceability() verifies that every cited event exists and every
finding has at least one evidence link; a report that fails is refused.

For V4 (unseen target), pass the withheld ground truth: a JSON list of
{"asset_id", "cwe_id", "description"}. The report then lists what was
found, what was missed, and anything confirmed that ground truth didn't
expect (to be reviewed as a possible false positive).
"""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

CHECK_DOMAINS = {"xss": "web", "sqli": "web", "ssrf": "web", "idor": "business_logic"}
ALL_DOMAINS = ["web", "business_logic", "llm_ml", "mobile_api"]
EV_RE = re.compile(r"\bEV-\d{4}\b")


class TraceabilityError(ValueError):
    """The report cites missing evidence or has a finding without any."""


@dataclass
class RunEvidence:
    run_id: str
    summary: dict
    events: list[dict]
    findings: list[dict]
    ground_truth: Optional[list[dict]] = None
    retests: list[dict] = field(default_factory=list)
    by_type: dict[str, list[dict]] = field(default_factory=dict)

    def __post_init__(self):
        for e in self.events:
            self.by_type.setdefault(e["type"], []).append(e)

    def of(self, type_: str) -> list[dict]:
        return self.by_type.get(type_, [])

    def first(self, type_: str) -> Optional[dict]:
        found = self.of(type_)
        return found[0] if found else None


def load_run(run_dir: Path, ground_truth: Optional[Path] = None) -> RunEvidence:
    run_dir = Path(run_dir)
    summary = json.loads((run_dir / "summary.json").read_text())
    return RunEvidence(
        run_id=summary.get("run_id") or run_dir.name,
        summary=summary,
        events=json.loads((run_dir / "events.json").read_text()),
        findings=json.loads((run_dir / "findings.json").read_text()),
        ground_truth=json.loads(Path(ground_truth).read_text()) if ground_truth else None,
        retests=json.loads((run_dir / "retests.json").read_text()) if (run_dir / "retests.json").exists() else [],
    )


# ------------------------------------------------------------------ CVSS 3.x

_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_base_score(vector: str) -> Optional[float]:
    """CVSS 3.0/3.1 base score from a vector string; None for 4.0 or malformed."""
    if not vector or not vector.startswith("CVSS:3."):
        return None
    try:
        m = dict(part.split(":") for part in vector.split("/")[1:])
        scope_changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        iss = 1 - (1 - _W["CIA"][m["C"]]) * (1 - _W["CIA"][m["I"]]) * (1 - _W["CIA"][m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
        exploitability = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    raw = 1.08 * (impact + exploitability) if scope_changed else impact + exploitability
    return _roundup(min(raw, 10))


def severity(score: Optional[float]) -> str:
    if score is None:
        return "Unscored"
    if score == 0:
        return "None"
    return "Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4 else "Low"


# ------------------------------------------------------------------ analysis

def _finding_links(run: RunEvidence) -> dict[str, dict]:
    """finding_id -> {interpretation event, observation ids, grc post events}."""
    links: dict[str, dict] = {}
    for e in run.of("interpretation"):
        if e.get("finding_id"):
            links[e["finding_id"]] = {"interpretation": e, "observations": e.get("evidence_event_ids", []),
                                      "posts": []}
    for e in run.of("grc_post"):
        links.setdefault(e["finding_id"], {"interpretation": None, "observations": [], "posts": []})
        links[e["finding_id"]]["posts"].append(e)
    return links


def coverage(run: RunEvidence) -> dict:
    """Which applicable domains were actually exercised, per queued asset."""
    tested: dict[str, set] = {}
    for e in run.of("observation"):
        if e.get("status") == "ok":
            tested.setdefault(e["asset_id"], set()).add(CHECK_DOMAINS.get(e["check"], e["check"]))
    rows, untargetable = [], []
    for item in run.summary.get("queue") or []:
        applicable = set(item.get("domains", []))
        done = tested.get(item["asset_id"], set()) & applicable
        rows.append({"asset_id": item["asset_id"], "applicable": sorted(applicable),
                     "tested": sorted(done), "untested": sorted(applicable - done)})
        if not item.get("target_url"):
            untargetable.append(item["asset_id"])
    exercised = set().union(*tested.values()) if tested else set()
    return {"rows": rows, "untargetable": untargetable,
            "domains_never_tested": [d for d in ALL_DOMAINS if d not in exercised]}


def ground_truth_comparison(run: RunEvidence) -> Optional[dict]:
    if run.ground_truth is None:
        return None
    confirmed = {(f["target_asset"], f["cwe_id"]): f for f in run.findings if f["exploit_status"] == "confirmed"}
    expected = {(g["asset_id"], g["cwe_id"]): g for g in run.ground_truth}
    hits = [k for k in expected if k in confirmed]
    return {
        "found": [{**expected[k], "finding_id": confirmed[k]["finding_id"]} for k in hits],
        "missed": [expected[k] for k in expected if k not in confirmed],
        "unexpected": [confirmed[k] for k in confirmed if k not in expected],
        "recall": round(len(hits) / len(expected), 3) if expected else None,
        "precision": round(len(hits) / len(confirmed), 3) if confirmed else None,
    }


def _safe_note(note: str, run: RunEvidence) -> str:
    """A model note may name an event that doesn't exist. It's not evidence,
    so neutralize the bad reference rather than let it look like a citation."""
    known = {e["id"] for e in run.events}
    return EV_RE.sub(lambda m: m.group(0) if m.group(0) in known else "[unknown ref]", note)


def _cite(*ids: Optional[str]) -> str:
    ids = [i for i in ids if i]
    return f" [{', '.join(ids)}]" if ids else ""


def _ids(events: list[dict]) -> list[str]:
    return [e["id"] for e in events]


# ------------------------------------------------------------------ technical report

def technical_report(run: RunEvidence) -> str:
    s, out = run.summary, []
    w = out.append
    recon, plan_ev, approval, finish = run.first("recon"), run.first("plan"), run.first("approval"), run.first("finish")
    m = s.get("metrics") or (finish or {}).get("metrics") or {}
    links = _finding_links(run)

    w(f"# Technical report — {run.run_id}\n")
    w(f"- **Status:** {s.get('status')}" + (f" ({s['halt_reason']})" if s.get("halt_reason") else "")
      + _cite(finish and finish["id"]))
    w(f"- **Approved by:** {s.get('approver') or 'nobody'}" + _cite(approval and approval["id"]))
    w(f"- **Planner:** {s.get('planner')}" + _cite(plan_ev and plan_ev["id"]))
    w(f"- **Actions:** {m.get('actions_planned', 0)} planned, {m.get('actions_approved', 0)} approved, "
      f"{m.get('actions_executed', 0)} executed in {m.get('total_seconds', 0)}s "
      f"({m.get('action_seconds', 0)}s inside checks)" + _cite(finish and finish["id"]))
    w(f"- **Results:** {m.get('confirmed_findings', 0)} confirmed, {m.get('inconclusive', 0)} inconclusive\n")

    w("## Scope\n")
    if recon:
        w(f"Asset register read from {recon.get('source')}: {recon.get('assets')} assets, "
          f"{len(recon.get('queued', []))} in Red's domains." + _cite(recon["id"]))
        if recon.get("url_overrides"):
            w(f"Target URLs supplied by the operator for: {', '.join(recon['url_overrides'])}." + _cite(recon["id"]))
    for ex in s.get("excluded") or []:
        w(f"- {ex['asset_id']} excluded: {ex['reason']}" + _cite(recon and recon["id"]))
    w("")

    w("## Findings\n")
    if not run.findings:
        w("No confirmed findings.\n")
    for f in sorted(run.findings, key=lambda f: -(cvss3_base_score(f["cvss_vector"]) or 0)):
        link = links.get(f["finding_id"], {})
        interp = link.get("interpretation")
        score = cvss3_base_score(f["cvss_vector"])
        w(f"### {f['cwe_id']} on {f['target_asset']} — {severity(score)}"
          + (f" ({score})" if score is not None else "") + "\n")
        w(f"- **Finding ID:** `{f['finding_id']}` (version {f['version']}, {f['timestamp']})")
        w(f"- **Status:** {f['exploit_status']}, verified by the deterministic check"
          + _cite(*link.get("observations", [])))
        w(f"- **Classification:** STRIDE {f['stride_category']}, MITRE {f['mitre_technique_id']}, `{f['cvss_vector']}`")
        poc = f.get("verified_poc") or {}
        w(f"- **Proof of concept:** fields {', '.join(sorted(poc)) or 'none'}"
          + (f"; evidence ref {poc['evidence_ref']}" if poc.get("evidence_ref") else ""))
        for step in f.get("chain_steps") or []:
            w(f"  - Step {step['step']} ({step['domain']}): {step['action']} — "
              f"{'verified' if step['verified'] else 'NOT verified'}")
        for p in link.get("posts", []):
            w(f"- **GRC:** {p['status']}" + (f", version {p['version']}" if p.get("version") else "")
              + (f" — {p['error']}" if p.get("error") else "") + _cite(p["id"]))
        if interp and interp.get("note"):
            w(f"- *{interp.get('note_source', 'model')} note, not evidence:* {_safe_note(interp['note'], run)}"
              + _cite(interp["id"]))
        w("")

    if run.retests:
        w("## Retests\n")
        w("| When | Finding | Weakness | Outcome | GRC |")
        w("|---|---|---|---|---|")
        for r in run.retests:
            grc_col = (f"{r['posted']} v{r['version']}" if r.get("posted") not in (None, "skipped")
                       else "nothing posted")
            outcome = r["outcome"] + (f" ({r['reason']})" if r.get("reason") else "")
            w(f"| {r['at']} | `{r['finding_id'][:8]}` | {r['cwe_id']} on {r['target_asset']} | {outcome} | {grc_col} |")
        w("")

    w("## Inconclusive and failed checks\n")
    interps = {e["action"]: e for e in run.of("interpretation")}
    obs_by_action = {e["action"]: e for e in run.of("observation")}
    rows = [i for i in s.get("inconclusive") or []]
    if not rows:
        w("None.\n")
    for i in rows:
        o = obs_by_action.get(i["action"], {})
        w(f"- {i['action']}: {o.get('check', '?')} on {o.get('asset_id', '?')} — {i['verdict']}"
          + (f" ({o['error']})" if o.get("error") else "")
          + _cite(i.get("evidence_event_id"), interps.get(i["action"], {}).get("id")))
    w("")

    w("## Guardrails and plan validation\n")
    for e in run.of("plan_item_rejected"):
        w(f"- Not planned: {e.get('check')} on {e.get('asset_id')} — {e['reason']}" + _cite(e["id"]))
    for e in run.of("halt"):
        w(f"- Run halted: {e['reason']} after {e.get('steps_taken')} actions" + _cite(e["id"]))
    for e in run.of("observation"):
        if "out of scope" in (e.get("error") or ""):
            w(f"- Transport refused {e['check']} on {e['asset_id']}: {e['error']}" + _cite(e["id"]))
    for e in run.of("planner_error") + run.of("planner_fallback"):
        w(f"- Planner: {e.get('error') or e.get('reason')}" + _cite(e["id"]))
    if not (run.of("plan_item_rejected") or run.of("halt") or run.of("planner_error") or run.of("planner_fallback")):
        w("Nothing was rejected or halted.")
    w("")

    w("## Coverage and gaps\n")
    cov = coverage(run)
    for r in cov["rows"]:
        w(f"- {r['asset_id']}: tested {', '.join(r['tested']) or 'nothing'}"
          + (f"; **not tested:** {', '.join(r['untested'])}" if r["untested"] else ""))
    if cov["untargetable"]:
        w(f"- No target URL, so never tested: {', '.join(cov['untargetable'])}")
    if cov["domains_never_tested"]:
        w(f"- Domains with no executed check in this run: {', '.join(cov['domains_never_tested'])}")
    w("")

    gt = ground_truth_comparison(run)
    if gt is not None:
        w("## Ground truth comparison\n")
        w(f"Recall {gt['recall']}, precision {gt['precision']} against {len(run.ground_truth)} expected weaknesses.\n")
        for g in gt["found"]:
            w(f"- Found: {g['cwe_id']} on {g['asset_id']} ({g.get('description', '')}) → `{g['finding_id']}`")
        for g in gt["missed"]:
            w(f"- **Missed:** {g['cwe_id']} on {g['asset_id']} ({g.get('description', '')})")
        for f in gt["unexpected"]:
            w(f"- **Not in ground truth, review as possible false positive:** {f['cwe_id']} on "
              f"{f['target_asset']} → `{f['finding_id']}`" + _cite(*links.get(f["finding_id"], {}).get("observations", [])))
        w("")

    w("## Limitations\n")
    w(f"- Checks available to the agent: {', '.join(sorted(CHECK_DOMAINS))}. Anything else was out of reach for this run.")
    w("- A finding is confirmed only when a deterministic check passes; model notes never change a verdict.")
    if s.get("planner") == "deterministic_fallback":
        w("- The plan was built without the model (deterministic priority order).")
    if any(not f.get("chain_steps") for f in run.findings):
        w("- Single-step findings only; no multi-domain chain was run.")
    w("")

    w("## Event index\n")
    w("| Event | Type | Time |")
    w("|---|---|---|")
    for e in run.events:
        w(f"| {e['id']} | {e['type']} | {e['at']} |")
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------ executive summary

def executive_summary(run: RunEvidence) -> str:
    s, out = run.summary, []
    w = out.append
    m = s.get("metrics") or {}
    finish, recon = run.first("finish"), run.first("recon")
    links = _finding_links(run)
    cov = coverage(run)

    w(f"# Executive summary — {run.run_id}\n")
    w(f"An authorized test of {len((recon or {}).get('queued', []))} lab assets ran {m.get('actions_executed', 0)} "
      f"approved checks and ended **{s.get('status')}**." + _cite(finish and finish["id"]))
    w("")
    if run.findings:
        scored = sorted(((cvss3_base_score(f["cvss_vector"]), f) for f in run.findings), key=lambda t: -(t[0] or 0))
        n = len(run.findings)
        w(f"**{n} confirmed weakness{'es' if n != 1 else ''}**, "
          f"{'each ' if n != 1 else ''}proven by an automated check:\n")
        for score, f in scored:
            obs = links.get(f["finding_id"], {}).get("observations", [])
            posted = [p["status"] for p in links.get(f["finding_id"], {}).get("posts", [])]
            w(f"- **{severity(score)}** — {f['cwe_id']} on {f['target_asset']}"
              + (f", sent to GRC ({posted[-1]})" if posted else ", not sent to GRC") + _cite(*obs))
    else:
        w("**No confirmed weaknesses.** This does not mean none exist; see the gaps below.")
    w("")
    if run.retests:
        latest = {r["finding_id"]: r["outcome"] for r in run.retests}
        counts = {o: list(latest.values()).count(o) for o in ("fixed", "still_vulnerable", "inconclusive")}
        w(f"**Retest:** {counts['fixed']} fixed, {counts['still_vulnerable']} still vulnerable, "
          f"{counts['inconclusive']} inconclusive (latest result per finding).\n")
    w("**What was not covered**\n")
    gaps = [f"{r['asset_id']}: {', '.join(r['untested'])}" for r in cov["rows"] if r["untested"]]
    if cov["untargetable"]:
        gaps.append(f"no target URL for {', '.join(cov['untargetable'])}")
    if cov["domains_never_tested"]:
        gaps.append(f"no checks ran in {', '.join(cov['domains_never_tested'])}")
    for g in gaps or ["nothing in scope was left untested"]:
        w(f"- {g}")
    gt = ground_truth_comparison(run)
    if gt is not None:
        w(f"\nAgainst the withheld answer key: found {len(gt['found'])} of {len(run.ground_truth)}, "
          f"missed {len(gt['missed'])}, {len(gt['unexpected'])} to review.")
    w(f"\nFull detail and evidence: technical_report.md. Approved by {s.get('approver') or 'nobody'}"
      + _cite(run.first("approval") and run.first("approval")["id"]) + ".")
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------ traceability

def check_traceability(report: str, run: RunEvidence) -> list[str]:
    """Problems that make the report untrustworthy; empty list means OK."""
    known = {e["id"] for e in run.events}
    problems = [f"cites {ev}, which is not in events.json" for ev in sorted(set(EV_RE.findall(report)) - known)]
    links = _finding_links(run)
    for f in run.findings:
        if f["exploit_status"] == "confirmed" and not links.get(f["finding_id"], {}).get("observations"):
            problems.append(f"confirmed finding {f['finding_id']} has no observation event behind it")
    return problems


def write_reports(run_dir: Path, ground_truth: Optional[Path] = None) -> dict[str, Path]:
    run = load_run(run_dir, ground_truth)
    reports = {"technical_report.md": technical_report(run), "executive_summary.md": executive_summary(run)}
    problems = [f"{name}: {p}" for name, text in reports.items() for p in check_traceability(text, run)]
    if problems:
        raise TraceabilityError("; ".join(problems))
    paths = {}
    for name, text in reports.items():
        paths[name] = Path(run_dir) / name
        paths[name].write_text(text, encoding="utf-8")
    return paths
