from dataclasses import dataclass, field


@dataclass
class ChainStep:
    step: int
    domain: str          # e.g. "auth" | "business_logic" | "web_session" | "llm" | "mobile_api"
    action: str          # short human description
    verified: bool
    evidence: dict = field(default_factory=dict)


class ChainTracker:
    """
    Tracks an ordered sequence of verified steps across domains.
    A step only counts once its own verification check passes.
    The chain can't 'continue' past an unverified step: add_step raises
    if the previous step in the chain wasn't verified.
    """

    def __init__(self):
        self.steps: list[ChainStep] = []

    def add_step(self, domain: str, action: str, verified: bool, evidence: dict) -> ChainStep:
        if self.steps and not self.steps[-1].verified:
            raise ValueError(
                f"Cannot add step {len(self.steps) + 1}: "
                f"previous step ({self.steps[-1].domain}) was not verified"
            )
        step = ChainStep(
            step=len(self.steps) + 1,
            domain=domain,
            action=action,
            verified=verified,
            evidence=evidence,
        )
        self.steps.append(step)
        return step

    @property
    def is_complete_chain(self) -> bool:
        """True only if every step verified AND the chain spans >= 2 distinct domains."""
        if not self.steps:
            return False
        all_verified = all(s.verified for s in self.steps)
        domains = {s.domain for s in self.steps}
        return all_verified and len(domains) >= 2

    def to_chain_steps(self) -> list[dict]:
        """Matches the chain_steps[] shape Track A's serializer expects.
        The per-step `evidence` is carried in `state` so a reviewer (and Blue)
        can replay each step, not just read that it 'verified'. Track A's
        serializer keeps `state` and drops any field the schema forbids."""
        return [
            {
                "step": s.step,
                "domain": s.domain,
                "action": s.action,
                "verified": s.verified,
                "state": s.evidence or None,
            }
            for s in self.steps
        ]

    def step_evidence(self) -> list[dict]:
        """Full per-step evidence, for the finding's verified_poc so Blue can
        replay the whole chain (not just the last step)."""
        return [{"step": s.step, "domain": s.domain, "evidence": s.evidence} for s in self.steps]
