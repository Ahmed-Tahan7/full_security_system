"""
A1 — the agent loop, as a LangGraph state machine.

    recon -> plan -> approve -> act -> interpret -> (act | finish)
                         |                 |
                         +-- rejected -----+-> finish

- recon     fetch the GRC asset register, rank targets (A2)
- plan      the model proposes actions; the agent drops anything not allowed
            (unknown asset/check, wrong domain, out-of-scope URL, already
            failed). Falls back to a deterministic plan if the model is
            missing or returns nothing usable.
- approve   human-authorization gate (LangGraph interrupt). Nothing fires
            until a named person approves; they can approve a subset.
- act       one approved action through Track B's execute() (never raw
            HTTP), after checking the stop signal, step budget and time budget
- interpret record the result. The verdict comes ONLY from the deterministic
            check; the model writes a note that links to the observation event
- finish    post confirmed findings to GRC (A3), close out metrics

Every step appends an event with an ID (EV-0001, ...) so the report can link
each claim to the evidence behind it. Heavy objects (executor, model, GRC
client, stop flag) live on the agent, not in graph state, so state stays
plain JSON and can be checkpointed.
"""
from __future__ import annotations

import threading
import time
from typing import Any, Callable, Optional, TypedDict

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from redteam.agent.priority import rank_targets
from redteam.agent.prompts import interpret_prompt, parse_json, plan_prompt
from redteam.agent.state import RunState
from redteam.report.finding import CHECK_METADATA, build_finding
from redteam.verify.registry import CHECK_DOMAINS as CHECKS
from redteam.verify.registry import CHECKS as REGISTRY_SPECS
from redteam.verify.registry import needs_credentials
from redteam.report.json_exporter import utc_now_iso
from redteam.transport.allowlist import OutOfScopeError, check_allowed
from redteam.transport.target_action import ActionKind, Observation, TargetAction

# Checks Track B's execute() can route today, and the domain each belongs to.
# CHECKS (check -> domain) now comes from the verification registry, so every
# check Track B registers is plannable. The multi-domain chain is driven
# directly by the operator/chain path, not planned as a single check.


class AgentState(TypedDict, total=False):
    run_id: str
    status: str                 # running | awaiting_approval | completed | stopped | budget_exhausted | rejected
    halt_reason: Optional[str]
    queue: list[dict]
    excluded: list[dict]
    plan: list[dict]
    planner: str                # "model" | "deterministic_fallback"
    approved: list[dict]
    approver: Optional[str]
    cursor: int
    steps_taken: int
    started_at: float
    last_observation: Optional[dict]
    findings: list[dict]        # confirmed, serialized Finding dicts
    inconclusive: list[dict]
    posts: list[dict]
    events: list[dict]
    metrics: dict


class RedTeamAgent:
    def __init__(
        self,
        run_id: str,
        *,
        executor: Callable[[TargetAction], Observation],
        llm=None,
        grc=None,
        profiles: Optional[dict[str, dict]] = None,
        target_urls: Optional[dict[str, str]] = None,
        credentials: Optional[dict[str, str]] = None,
        checks: Optional[list[str]] = None,
        max_steps: int = 10,
        max_seconds: float = 600.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        if grc is None and profiles is None:
            raise ValueError("need a GRC client or a profiles dict for recon")
        # Known = the whole registry (incl. the multi-domain chain); the
        # default plannable set is CHECKS (single checks, chain excluded so it
        # isn't auto-planned). An operator can request the chain explicitly.
        unknown = set(checks or ()) - set(REGISTRY_SPECS)
        if unknown:
            raise ValueError(f"unknown checks: {sorted(unknown)} (known: {sorted(REGISTRY_SPECS)})")
        self.checks = {c: REGISTRY_SPECS[c].domain for c in checks} if checks else dict(CHECKS)
        self.run_id = run_id
        self.executor = executor
        self.llm = llm
        self.grc = grc
        self.profiles = profiles
        self.target_urls = target_urls or {}
        self.credentials = credentials or {}
        self.max_steps = max_steps
        self.max_seconds = max_seconds
        self.clock = clock
        self.run_state = RunState(run_id)
        self._stop = threading.Event()
        self._stop_reason = ""
        self._config = {"configurable": {"thread_id": run_id}}
        self.graph = self._build().compile(checkpointer=MemorySaver())

    # ----------------------------------------------------------- public API

    def start(self) -> dict:
        """Run recon + plan, then pause at the approval gate. Returns the
        proposed plan for a human to review."""
        out = self.graph.invoke({"run_id": self.run_id, "events": []}, self._config)
        return self._pending_or_final(out)

    def approve(self, approver: str, action_ids: list[str] | str = "all") -> dict:
        if not approver:
            raise ValueError("approval needs the approver's name for the audit trail")
        return self._resume({"decision": "approve", "approver": approver, "action_ids": action_ids})

    def reject(self, approver: str, reason: str = "") -> dict:
        return self._resume({"decision": "reject", "approver": approver, "reason": reason})

    def stop(self, reason: str = "stopped by operator") -> None:
        """Manual stop. Safe to call from another thread mid-run: the loop
        checks it before every action and halts without starting another."""
        self._stop_reason = reason
        self._stop.set()

    @property
    def state(self) -> dict:
        return dict(self.graph.get_state(self._config).values)

    # ----------------------------------------------------------- graph

    def _build(self) -> StateGraph:
        g = StateGraph(AgentState)
        g.add_node("recon", self._recon)
        g.add_node("plan", self._plan)
        g.add_node("approve", self._approve)
        g.add_node("act", self._act)
        g.add_node("interpret", self._interpret)
        g.add_node("finish", self._finish)
        g.add_edge(START, "recon")
        g.add_edge("recon", "plan")
        g.add_edge("plan", "approve")
        g.add_conditional_edges("approve", lambda s: "act" if s.get("approved") else "finish")
        g.add_conditional_edges("act", lambda s: "finish" if s.get("halt_reason") else "interpret")
        g.add_conditional_edges("interpret", self._next_after_interpret)
        g.add_edge("finish", END)
        return g

    def _recon(self, s: AgentState) -> dict:
        events = list(s.get("events", []))
        profiles = self.grc.fetch_profiles() if self.grc is not None else dict(self.profiles)
        profiles = {k: dict(v) for k, v in profiles.items()}
        for asset_id, url in self.target_urls.items():
            if asset_id in profiles:  # never invent assets GRC doesn't have
                profiles[asset_id]["ip_or_url"] = url
        queue, excluded = rank_targets(profiles)
        _event(events, "recon", source="grc" if self.grc is not None else "profiles",
               assets=len(profiles), queued=[i.asset_id for i in queue],
               excluded=[{"asset_id": e.asset_id, "reason": e.reason} for e in excluded],
               url_overrides=sorted(set(self.target_urls) & set(profiles)))
        return {
            "status": "running", "halt_reason": None, "cursor": 0, "steps_taken": 0,
            "started_at": self.clock(), "findings": [], "inconclusive": [], "posts": [],
            "queue": [_item_dict(i) for i in queue],
            "excluded": [{"asset_id": e.asset_id, "reason": e.reason} for e in excluded],
            "events": events,
        }

    def _plan(self, s: AgentState) -> dict:
        events = list(s["events"])
        queue = s["queue"]
        proposed, planner = None, "deterministic_fallback"
        if self.llm is not None:
            tried = {i["asset_id"]: self.run_state.seen.for_planner(i["asset_id"]) for i in queue}
            prompt = plan_prompt(
                [{k: i[k] for k in ("asset_id", "criticality_tier", "mtd_minutes", "domains", "score")}
                 | {"targetable": bool(i["target_url"])} for i in queue],
                self.checks, tried, self.max_steps)
            try:
                reply = parse_json(self.llm.complete(prompt))
            except Exception as exc:  # model down: fall back, don't crash the run
                reply = None
                _event(events, "planner_error", error=f"{type(exc).__name__}: {exc}")
            if reply and isinstance(reply.get("actions"), list):
                proposed, planner = reply["actions"], "model"

        plan, rejected = self._validate_plan(proposed, queue)
        if planner == "model" and not plan:
            _event(events, "planner_fallback", reason="model proposed no usable actions")
            planner = "deterministic_fallback"
            plan, more_rejected = self._validate_plan(None, queue)
            rejected += more_rejected
        for r in rejected:
            _event(events, "plan_item_rejected", **r)
        _event(events, "plan", planner=planner, actions=[a["id"] for a in plan])
        return {"plan": plan, "planner": planner, "events": events}

    def _approve(self, s: AgentState) -> dict:
        decision = interrupt({
            "run_id": s["run_id"], "planner": s["planner"], "plan": s["plan"],
            "excluded": s["excluded"],
        })
        events = list(s["events"])
        approver = decision.get("approver") or ""
        if decision.get("decision") != "approve" or not approver:
            _event(events, "approval", decision="reject", approver=approver, reason=decision.get("reason", ""))
            return {"approved": [], "approver": approver, "status": "rejected",
                    "halt_reason": "plan rejected", "events": events}
        ids = decision.get("action_ids", "all")
        approved = [a for a in s["plan"] if ids == "all" or a["id"] in ids]
        _event(events, "approval", decision="approve", approver=approver,
               actions=[a["id"] for a in approved])
        status = "running" if approved else "rejected"
        return {"approved": approved, "approver": approver, "status": status,
                "halt_reason": None if approved else "no actions approved", "events": events}

    def _act(self, s: AgentState) -> dict:
        events = list(s["events"])
        halt = self._halt_reason(s)
        if halt:
            status = "stopped" if self._stop.is_set() else "budget_exhausted"
            _event(events, "halt", reason=halt, steps_taken=s["steps_taken"])
            return {"halt_reason": halt, "status": status, "events": events}

        action = s["approved"][s["cursor"]]
        target_action = self._target_action(action)
        t0 = self.clock()
        try:
            obs = self.executor(target_action)
        except OutOfScopeError as exc:  # transport guardrail fired
            obs = Observation(status="error", error=f"out of scope: {exc}")
        except Exception as exc:
            obs = Observation(status="error", error=f"{type(exc).__name__}: {exc}")
        duration = round(self.clock() - t0, 3)
        ev = _event(events, "observation", action=action["id"], asset_id=action["asset_id"],
                    check=action["check"], status=obs.status, oob_hits=obs.oob_hits,
                    error=obs.error, duration_seconds=duration)
        return {
            "steps_taken": s["steps_taken"] + 1,
            "last_observation": {"event_id": ev["id"], "action": action, "duration_seconds": duration,
                                 "status": obs.status, "body": obs.body, "error": obs.error,
                                 "oob_hits": obs.oob_hits, "timing": obs.timing},
            "events": events,
        }

    def _interpret(self, s: AgentState) -> dict:
        events = list(s["events"])
        o = s["last_observation"]
        action = o["action"]
        body = o["body"] if isinstance(o["body"], dict) else {}
        # The verdict is the deterministic check's, never the model's.
        confirmed = o["status"] == "ok" and body.get("confirmed") is True
        verdict = "confirmed" if confirmed else ("error" if o["status"] != "ok" else "not_confirmed")
        self.run_state.seen.record(action["asset_id"], action["check"], _payload_key(action),
                                   {"confirmed": "confirmed", "error": "error"}.get(verdict, "failed"))

        findings, inconclusive = list(s["findings"]), list(s["inconclusive"])
        finding_id = None
        if confirmed:
            f = build_finding(action["check"], action["asset_id"], self.run_id, body)
            findings.append(f.to_dict() | {"evidence_event_id": o["event_id"]})
            finding_id = f.finding_id
        else:
            inconclusive.append({"action": action["id"], "verdict": verdict, "evidence_event_id": o["event_id"]})

        note = self._note(action, verdict, o)
        _event(events, "interpretation", action=action["id"], verdict=verdict, verdict_source="deterministic_check",
               finding_id=finding_id, note=note["text"], note_source=note["source"],
               evidence_event_ids=[o["event_id"]])
        return {"findings": findings, "inconclusive": inconclusive, "cursor": s["cursor"] + 1, "events": events}

    def _next_after_interpret(self, s: AgentState) -> str:
        return "act" if s["cursor"] < len(s["approved"]) else "finish"

    def _finish(self, s: AgentState) -> dict:
        events = list(s["events"])
        posts = []
        if self.grc is not None:
            from redteam.report.finding import Finding
            for fd in s.get("findings", []):
                f = Finding(**{k: v for k, v in fd.items() if k != "evidence_event_id"})
                try:
                    r = self.grc.post_finding(f)
                    posts.append({"finding_id": f.finding_id, "status": r.status, "version": r.version,
                                  "http_status": r.http_status})
                except Exception as exc:  # report it; the findings are still in state
                    posts.append({"finding_id": f.finding_id, "status": "error",
                                  "error": f"{type(exc).__name__}: {exc}"})
                _event(events, "grc_post", **posts[-1])

        status = s.get("status", "running")
        if status in ("running", "awaiting_approval"):
            status = "completed"
        durations = [e["duration_seconds"] for e in events if e["type"] == "observation"]
        metrics = {
            "actions_planned": len(s.get("plan", [])),
            "actions_approved": len(s.get("approved", [])),
            "actions_executed": s.get("steps_taken", 0),
            "confirmed_findings": len(s.get("findings", [])),
            "inconclusive": len(s.get("inconclusive", [])),
            "total_seconds": round(self.clock() - s["started_at"], 3) if "started_at" in s else 0.0,
            "action_seconds": round(sum(durations), 3),
        }
        _event(events, "finish", status=status, halt_reason=s.get("halt_reason"), metrics=metrics)
        return {"status": status, "posts": posts, "metrics": metrics, "events": events}

    # ----------------------------------------------------------- helpers

    def _validate_plan(self, proposed: Optional[list], queue: list[dict]) -> tuple[list[dict], list[dict]]:
        by_id = {i["asset_id"]: i for i in queue}
        if proposed is None:  # deterministic: priority order x applicable checks
            proposed = [{"asset_id": i["asset_id"], "check": c,
                         "rationale": f"{i['criticality_tier']} asset, untested {d} domain"}
                        for i in queue for c, d in self.checks.items() if d in i["domains"]]
        plan, rejected, seen = [], [], set()
        for raw in proposed:
            if not isinstance(raw, dict):
                rejected.append({"item": str(raw)[:200], "reason": "not an object"})
                continue
            asset_id, check = raw.get("asset_id"), raw.get("check")
            item = by_id.get(asset_id)
            reason = None
            if item is None:
                reason = "asset not in the ranked queue"
            elif check not in self.checks:
                reason = f"check {check!r} is not available"
            elif self.checks[check] not in item["domains"]:
                reason = f"{check} ({self.checks[check]}) does not apply to {asset_id}"
            elif self.checks[check] == "llm_ml" and self.llm is None:
                reason = f"{check} needs a model (run without --no-llm)"
            elif self.checks[check] != "llm_ml" and not item["target_url"]:
                # LLM checks talk to the model, not a URL, so they need no target.
                reason = "asset has no target URL in the register"
            elif (asset_id, check) in seen:
                reason = "duplicate"
            elif self.run_state.seen.should_skip(asset_id, check, _payload_key({"asset_id": asset_id, "check": check, "base_url": item["target_url"]})):
                reason = "already failed in this run"
            elif needs_credentials(check) and not {"email", "password"} <= set(self.credentials):
                reason = f"{check} needs lab credentials"
            elif item["target_url"]:  # llm checks have no URL to scope-check
                try:
                    check_allowed(item["target_url"])
                except OutOfScopeError as exc:
                    reason = f"out of scope: {exc}"
            if reason:
                rejected.append({"asset_id": asset_id, "check": check, "reason": reason})
                continue
            if len(plan) >= self.max_steps:
                rejected.append({"asset_id": asset_id, "check": check, "reason": "over the step budget"})
                continue
            seen.add((asset_id, check))
            plan.append({"id": f"A{len(plan) + 1}", "asset_id": asset_id, "check": check,
                         "domain": self.checks[check], "base_url": item["target_url"],
                         "rationale": str(raw.get("rationale", ""))[:300]})
        return plan, rejected

    def _halt_reason(self, s: AgentState) -> Optional[str]:
        if self._stop.is_set():
            return self._stop_reason or "stopped by operator"
        if s["steps_taken"] >= self.max_steps:
            return f"step budget reached ({self.max_steps})"
        if self.clock() - s["started_at"] > self.max_seconds:
            return f"time budget reached ({self.max_seconds}s)"
        return None

    def _target_action(self, action: dict) -> TargetAction:
        ta = build_target_action(action, self.run_id, self.credentials)
        if self.checks.get(action["check"]) == "llm_ml" and self.llm is not None:
            # The LLM check's "target" is the model: hand it a free-text
            # completion callable. complete_text if the model has it, else complete.
            ta.request["llm_complete"] = getattr(self.llm, "complete_text", self.llm.complete)
        return ta

    def _note(self, action: dict, verdict: str, o: dict) -> dict:
        fallback = {"text": f"{action['check']} on {action['asset_id']}: {verdict} "
                            f"(see {o['event_id']}).", "source": "template"}
        if self.llm is None:
            return fallback
        try:
            reply = parse_json(self.llm.complete(interpret_prompt(
                action, verdict, {k: o[k] for k in ("status", "error", "oob_hits", "timing")})))
        except Exception:
            return fallback
        if not reply or not isinstance(reply.get("note"), str):
            return fallback
        return {"text": reply["note"][:500], "source": "model"}

    def _resume(self, value: dict) -> dict:
        snap = self.graph.get_state(self._config)
        if not snap.next:
            raise RuntimeError("run is not waiting for approval")
        out = self.graph.invoke(Command(resume=value), self._config)
        return self._pending_or_final(out)

    def _pending_or_final(self, out: dict) -> dict:
        interrupts = out.get("__interrupt__") if isinstance(out, dict) else None
        if interrupts:
            return {"status": "awaiting_approval", **interrupts[0].value}
        return {k: v for k, v in out.items() if k != "__interrupt__"}


# --------------------------------------------------------------- module helpers

def _event(events: list, type_: str, **data: Any) -> dict:
    ev = {"id": f"EV-{len(events) + 1:04d}", "type": type_, "at": utc_now_iso(), **data}
    events.append(ev)
    return ev


def _item_dict(i) -> dict:
    return {"asset_id": i.asset_id, "score": i.score, "criticality_tier": i.criticality_tier,
            "mtd_minutes": i.mtd_minutes, "domains": i.domains, "target_url": i.target_url,
            "components": i.components}


def _payload_key(action: dict) -> str:
    return f"{action.get('base_url', '')}|{action['check']}"


def build_target_action(action: dict, run_id: str, credentials: dict[str, str]) -> TargetAction:
    """One plan item -> the exact TargetAction Track B runs. Shared by the
    agent and by retest, so a retest re-runs precisely what the run did.
    Credentials come from the caller (the environment), never from saved
    evidence, which only holds fingerprints."""
    request = {"check": action["check"], "base_url": action["base_url"]}
    if action["check"] in ("xss", "dom_xss"):
        request["param"] = "q"
    if needs_credentials(action["check"]):
        if not {"email", "password"} <= set(credentials):
            raise ValueError(f"{action['check']} needs lab credentials (LAB_EMAIL / LAB_PASSWORD)")
        request |= {"email": credentials["email"], "password": credentials["password"]}
    return TargetAction(kind=ActionKind.VERIFY_CHECK, target_asset=action["asset_id"],
                        exercise_run_id=run_id,
                        session_key=(action["asset_id"], credentials.get("email", "anonymous"), run_id),
                        request=request)


def make_run_id(year: int, seq: int) -> str:
    """RUN-YYYY-NNN, the format GRC and Blue correlate on."""
    if not 0 < seq < 1000:
        raise ValueError("run sequence must be 1..999")
    return f"RUN-{year:04d}-{seq:03d}"


assert set(CHECKS) <= set(CHECK_METADATA), "every routable check needs Finding metadata"
