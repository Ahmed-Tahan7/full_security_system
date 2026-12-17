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
    Single entry point the agent calls for every action. Routes to the
    right verification check based on action.request["check"].
    """
    from redteam.verify.xss_check import verify_reflected_dom_xss
    from redteam.verify.ssrf_check import verify_blind_ssrf
    from redteam.verify.idor_check import verify_idor_basket
    from redteam.verify.sqli_check import verify_blind_sqli_time_based

    if action.kind != ActionKind.VERIFY_CHECK:
        return Observation(status="error", error=f"Unsupported kind: {action.kind}")

    check = action.request.get("check")
    base_url = action.request.get("base_url")

    try:
        if check == "xss":
            result = verify_reflected_dom_xss(
                f"{base_url}/#/search", param=action.request.get("param", "q")
            )
        elif check == "ssrf":
            result = verify_blind_ssrf(
                base_url,
                email=action.request["email"],
                password=action.request["password"],
                run_id=action.exercise_run_id,
            )
        elif check == "idor":
            result = verify_idor_basket(base_url, run_id=action.exercise_run_id)
        elif check == "sqli":
            result = verify_blind_sqli_time_based(base_url, run_id=action.exercise_run_id)
        else:
            return Observation(status="error", error=f"Unknown check: {check}")
    except Exception as exc:
        return Observation(status="error", error=str(exc))

    return Observation(
        status="ok",
        body=result,
        oob_hits=result.get("confirmed", False),
    )
