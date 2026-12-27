"""Autonomous mode: one agent drives Red, Blue and GRC with no human in the loop.

It still obeys the hard guardrails of the platform:
  * the lab-only allowlist (never attacks anything outside the lab),
  * fixed checks decide what is proven (never the model's opinion),
  * step/time budgets and the stop button on the Red agent,
  * every action is recorded in GRC with the actor "autonomous-agent".

The human-approval path (`redteam.cli run` without --auto, the console) is unchanged;
this is a mode beside it, not a replacement.
"""
from .orchestrator import ACTOR, Autonomous, Fix, fix_for

__all__ = ["ACTOR", "Autonomous", "Fix", "fix_for"]
