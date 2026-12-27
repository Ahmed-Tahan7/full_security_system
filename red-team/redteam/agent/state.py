"""
A2 — session state for one exercise run.

- SessionStore: per (target_asset, account, exercise_run_id) cookies, tokens,
  CSRF values, and outcomes, so a chain can reuse a login.
- SeenPayloads: hash(target + sink + payload) -> outcome. The planner asks
  should_skip() and never repeats a payload that already failed there.
- ChainRecord: ordered steps, each holding the exact TargetAction that ran and
  a redacted state snapshot, so any step can be replayed during verification.
  A step can't be added after one that didn't verify (same rule as B4).
- RunState: everything above for one run, saved/loaded as JSON evidence.

Snapshots and saved state never contain raw secrets: token and cookie values
are replaced by a short fingerprint, so the chain_steps[].state GRC receives
obeys the schema's "no secrets" rule while still showing what changed.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, NamedTuple, Optional

from redteam.report.chain_steps import normalize_chain_steps
from redteam.transport.target_action import ActionKind, Observation, TargetAction


class SessionKey(NamedTuple):
    target_asset: str
    account: str
    exercise_run_id: str


def fingerprint(secret: str) -> str:
    return "sha256:" + hashlib.sha256(secret.encode()).hexdigest()[:12]


# --------------------------------------------------------------- sessions

@dataclass
class Session:
    cookies: dict[str, str] = field(default_factory=dict)
    tokens: dict[str, str] = field(default_factory=dict)
    csrf: dict[str, str] = field(default_factory=dict)
    outcomes: list[dict] = field(default_factory=list)

    def snapshot(self) -> dict:
        """Redacted view: names and fingerprints only, safe for evidence."""
        return {
            "cookies": {k: fingerprint(v) for k, v in self.cookies.items()},
            "tokens": {k: fingerprint(v) for k, v in self.tokens.items()},
            "csrf": sorted(self.csrf),
            "outcomes": len(self.outcomes),
        }


class SessionStore:
    def __init__(self):
        self._sessions: dict[SessionKey, Session] = {}

    def get(self, key: SessionKey | tuple) -> Session:
        key = SessionKey(*key)
        return self._sessions.setdefault(key, Session())

    def keys(self) -> list[SessionKey]:
        return list(self._sessions)

    def snapshot(self) -> dict:
        return {"|".join(k): s.snapshot() for k, s in self._sessions.items()}


# --------------------------------------------------------------- payloads

FAILED_OUTCOMES = {"failed", "blocked", "error"}


class SeenPayloads:
    def __init__(self):
        self._seen: dict[str, dict] = {}

    @staticmethod
    def key(target: str, sink: str, payload: str) -> str:
        return hashlib.sha256(f"{target}\x00{sink}\x00{payload}".encode()).hexdigest()

    def record(self, target: str, sink: str, payload: str, outcome: str) -> None:
        self._seen[self.key(target, sink, payload)] = {"target": target, "sink": sink, "outcome": outcome}

    def outcome(self, target: str, sink: str, payload: str) -> Optional[str]:
        hit = self._seen.get(self.key(target, sink, payload))
        return hit["outcome"] if hit else None

    def should_skip(self, target: str, sink: str, payload: str) -> bool:
        """True if this exact payload already failed on this target + sink."""
        return self.outcome(target, sink, payload) in FAILED_OUTCOMES

    def for_planner(self, target: str) -> list[dict]:
        """Compact list for the planner prompt: what was tried where, and how it went."""
        return [{"hash": h[:12], "sink": v["sink"], "outcome": v["outcome"]}
                for h, v in self._seen.items() if v["target"] == target]

    def to_dict(self) -> dict:
        return dict(self._seen)

    @classmethod
    def from_dict(cls, data: dict) -> "SeenPayloads":
        s = cls()
        s._seen = dict(data)
        return s


# --------------------------------------------------------------- chains

@dataclass
class ChainStepRecord:
    step: int
    domain: str
    action: str                      # human description
    target_action: TargetAction      # exactly what ran, for replay
    verified: bool
    state: dict = field(default_factory=dict)          # redacted snapshot
    observation: dict = field(default_factory=dict)    # summary of what came back


class ChainRecord:
    def __init__(self, chain_id: str):
        self.chain_id = chain_id
        self.steps: list[ChainStepRecord] = []

    def add_step(self, domain: str, action: str, target_action: TargetAction,
                 verified: bool, state: dict | None = None,
                 observation: Observation | dict | None = None) -> ChainStepRecord:
        if self.steps and not self.steps[-1].verified:
            raise ValueError(
                f"chain {self.chain_id}: cannot add step {len(self.steps) + 1}, "
                f"step {self.steps[-1].step} did not verify"
            )
        obs = asdict(observation) if isinstance(observation, Observation) else dict(observation or {})
        rec = ChainStepRecord(len(self.steps) + 1, domain, action, target_action,
                              verified, dict(state or {}), _summarize(obs))
        self.steps.append(rec)
        return rec

    def replay(self, step: int, execute: Callable[[TargetAction], Observation]) -> Observation:
        """Re-run one stored step through the execution layer (Track B)."""
        return execute(self.steps[step - 1].target_action)

    def to_chain_steps(self) -> list[dict]:
        """Schema-shaped chain_steps[] for the Finding."""
        return normalize_chain_steps([
            {"step": s.step, "domain": s.domain, "action": s.action,
             "state": s.state or None, "verified": s.verified}
            for s in self.steps
        ])

    def to_dict(self) -> dict:
        return {"chain_id": self.chain_id, "steps": [
            {**asdict(s), "target_action": _action_to_dict(s.target_action)} for s in self.steps
        ]}

    @classmethod
    def from_dict(cls, data: dict) -> "ChainRecord":
        c = cls(data["chain_id"])
        for s in data["steps"]:
            c.steps.append(ChainStepRecord(**{**s, "target_action": _action_from_dict(s["target_action"])}))
        return c


# --------------------------------------------------------------- run

class RunState:
    """All A2 state for one exercise run."""

    def __init__(self, exercise_run_id: str):
        self.exercise_run_id = exercise_run_id
        self.sessions = SessionStore()
        self.seen = SeenPayloads()
        self.chains: dict[str, ChainRecord] = {}

    def chain(self, chain_id: str) -> ChainRecord:
        return self.chains.setdefault(chain_id, ChainRecord(chain_id))

    def to_dict(self) -> dict:
        # Sessions are saved as redacted snapshots only: raw tokens stay in memory.
        return {
            "exercise_run_id": self.exercise_run_id,
            "sessions": self.sessions.snapshot(),
            "seen_payloads": self.seen.to_dict(),
            "chains": {cid: c.to_dict() for cid, c in self.chains.items()},
        }

    def save(self, path: Path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps(self.to_dict(), indent=2, default=str))

    @classmethod
    def load(cls, path: Path) -> "RunState":
        data = json.loads(Path(path).read_text())
        run = cls(data["exercise_run_id"])
        run.seen = SeenPayloads.from_dict(data["seen_payloads"])
        run.chains = {cid: ChainRecord.from_dict(c) for cid, c in data["chains"].items()}
        return run  # sessions must log in again: secrets were never saved


# --------------------------------------------------------------- helpers

_SECRET_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key"}


def _action_to_dict(a: TargetAction) -> dict:
    request = dict(a.request)
    if isinstance(request.get("headers"), dict):
        request["headers"] = {k: (fingerprint(v) if k.lower() in _SECRET_HEADERS else v)
                              for k, v in request["headers"].items()}
    for k in ("password", "token"):
        if k in request:
            request[k] = fingerprint(str(request[k]))
    return {"kind": a.kind.value, "target_asset": a.target_asset,
            "exercise_run_id": a.exercise_run_id,
            "session_key": list(a.session_key) if a.session_key else None,
            "request": request}


def _action_from_dict(d: dict) -> TargetAction:
    return TargetAction(kind=ActionKind(d["kind"]), target_asset=d["target_asset"],
                        exercise_run_id=d["exercise_run_id"],
                        session_key=tuple(d["session_key"]) if d.get("session_key") else None,
                        request=d["request"])


def _summarize(obs: dict[str, Any]) -> dict:
    body = obs.get("body")
    return {k: v for k, v in {
        "status": obs.get("status"),
        "timing": obs.get("timing"),
        "oob_hits": obs.get("oob_hits"),
        "error": obs.get("error"),
        "confirmed": body.get("confirmed") if isinstance(body, dict) else None,
    }.items() if v is not None}
