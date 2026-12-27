"""
A4 — chain_steps[] serializer, shared with Track B's ChainTracker.

ChainTracker (redteam/verify/chain_tracker.py) uses its own domain labels
("web_session", "auth", "llm", ...). The GRC schema only accepts four:
web | business_logic | llm_ml | mobile_api, and forbids extra keys on a step.
This module is the single place that maps one to the other, so a chain
finding is never quarantined because a label drifted.
"""

SCHEMA_DOMAINS = {"web", "business_logic", "llm_ml", "mobile_api"}

# Track B / internal label -> schema domain. Extend here, nowhere else.
DOMAIN_ALIASES = {
    "web": "web",
    "web_session": "web",
    "auth": "web",
    "session": "web",
    "business_logic": "business_logic",
    "logic": "business_logic",
    "llm_ml": "llm_ml",
    "llm": "llm_ml",
    "ml": "llm_ml",
    "mobile_api": "mobile_api",
    "mobile": "mobile_api",
    "api": "mobile_api",
}

# Keys the schema allows on a chain step (additionalProperties: false).
_ALLOWED_KEYS = ("step", "domain", "action", "state", "verified")


def normalize_domain(label: str) -> str:
    try:
        return DOMAIN_ALIASES[label]
    except KeyError:
        raise ValueError(
            f"unknown chain domain {label!r}; add it to DOMAIN_ALIASES "
            f"(schema allows {sorted(SCHEMA_DOMAINS)})"
        ) from None


def normalize_chain_steps(steps: list[dict]) -> list[dict]:
    """
    Map raw steps (from ChainTracker.to_chain_steps() or hand-built) to the
    schema shape: schema domain names, only the allowed keys, steps numbered
    1..n in order. Anything else (e.g. `evidence`) is dropped, since the
    schema forbids it; evidence belongs in verified_poc.
    """
    out = []
    for i, raw in enumerate(steps, start=1):
        if raw.get("step", i) != i:
            raise ValueError(f"chain steps must be numbered 1..n in order; got {raw.get('step')} at position {i}")
        if not raw.get("action"):
            raise ValueError(f"chain step {i} has no action")
        step = {k: raw[k] for k in _ALLOWED_KEYS if k in raw}
        step["step"] = i
        step["domain"] = normalize_domain(raw["domain"])
        step["verified"] = bool(raw.get("verified", False))
        out.append(step)
    return out
