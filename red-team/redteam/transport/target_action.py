from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class ActionKind(str, Enum):
    """Matches the kinds listed in the PDF's TargetAction interface."""
    HTTP_REQUEST = "http_request"
    BROWSER_ACTION = "browser_action"
    PROXY_REPLAY = "proxy_replay"
    LLM_TURN = "llm_turn"
    # Extra kind used internally to route to our verification checks:
    VERIFY_CHECK = "verify_check"


@dataclass
class TargetAction:
    """
    What the agent sends when it wants an action performed.
    The agent never does raw HTTP itself — it builds one of these and
    calls execute() below.
    """
    kind: ActionKind
    target_asset: str              # e.g. "AST-001", checked against the allowlist
    exercise_run_id: str            # e.g. "RUN-2026-001"
    session_key: Optional[tuple] = None   # (target, account, exercise_run_id)
    # Free-form payload: for VERIFY_CHECK this holds {"check": "xss"|"ssrf"|"idor"|"sqli", "base_url": ...}
    request: dict[str, Any] = field(default_factory=dict)


@dataclass
class Observation:
    """What execute() returns to the agent — a raw observation, not a Finding."""
    status: str                     # "ok" | "error"
    body: dict[str, Any] = field(default_factory=dict)
    timing: Optional[float] = None
    oob_hits: bool = False          # did a callback/listener receive anything?
    error: Optional[str] = None


def execute(action: TargetAction) -> Observation:
    """
    Single entry point the agent calls for every action. Routes to the right
    verification check via the registry, so all checks are reachable without
    this function knowing any of them. The agent still only ever builds a
    TargetAction; it never calls a check directly.

    request fields: check (required), base_url, email/password (checks that
    log in), param (xss), llm_complete (the llm check).
    """
    from redteam.verify.registry import CHECKS, run_check

    if action.kind != ActionKind.VERIFY_CHECK:
        return Observation(status="error", error=f"Unsupported kind: {action.kind}")

    check = action.request.get("check")
    if check not in CHECKS:
        return Observation(status="error", error=f"Unknown check: {check}")

    creds = {k: action.request[k] for k in ("email", "password", "param") if k in action.request}
    try:
        result = run_check(
            check,
            base_url=action.request.get("base_url"),
            run_id=action.exercise_run_id,
            credentials=creds,
            llm_complete=action.request.get("llm_complete"),
        )
    except Exception as exc:
        return Observation(status="error", error=str(exc))

    confirmed = result.get("confirmed", result.get("chain_complete", False))
    return Observation(status="ok", body=result, oob_hits=bool(confirmed))
