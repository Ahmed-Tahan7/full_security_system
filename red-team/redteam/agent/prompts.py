"""
A1 — prompt templates for the local model.

Both prompts ask for JSON only. The agent validates everything that comes
back: unknown assets, checks outside an asset's domains, out-of-scope URLs
and already-failed payloads are dropped and logged, never executed.
"""
import json

PLAN_INSTRUCTIONS = """You are the planning component of an authorized red-team exercise
against an isolated training lab. You may ONLY choose from the checks listed
below, and ONLY for the assets listed. You do not run anything: a human
reviews your plan, and a separate verification layer decides what is real.

Order the work so higher-priority assets come first. Skip anything in
"already_tried" that failed. Propose at most {max_actions} actions.

Reply with JSON only, in exactly this shape:
{{"actions": [{{"asset_id": "AST-NNN", "check": "<check>", "rationale": "<one sentence>"}}]}}
"""

INTERPRET_INSTRUCTIONS = """You are summarizing one result from an authorized red-team exercise
for the technical report. The verification verdict below was produced by a
deterministic check and is final: do not contradict or upgrade it. Describe
what the observation shows and what a reviewer should look at next.

Reply with JSON only: {"note": "<two sentences at most>"}
"""


def plan_prompt(queue: list[dict], checks: dict[str, str], already_tried: dict[str, list],
                max_actions: int) -> str:
    context = {
        "assets_by_priority": queue,
        "available_checks": checks,          # check -> domain
        "already_tried": already_tried,      # asset -> [{sink, outcome}]
    }
    return PLAN_INSTRUCTIONS.format(max_actions=max_actions) + "\n" + json.dumps(context, indent=2)


def interpret_prompt(action: dict, verdict: str, observation: dict) -> str:
    context = {"action": action, "verification_verdict": verdict, "observation": observation}
    return INTERPRET_INSTRUCTIONS + "\n" + json.dumps(context, indent=2, default=str)


def parse_json(text: str) -> dict | None:
    """First JSON object in the model's reply, or None. Models sometimes wrap
    JSON in prose or code fences, so look for the outermost braces."""
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except (TypeError, ValueError):
        pass
    if not isinstance(text, str):
        return None
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        obj = json.loads(text[start:end + 1])
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None
