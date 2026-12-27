from redteam.verify.sqli_check import verify_blind_sqli_time_based
from redteam.verify.idor_check import verify_idor_basket
from redteam.verify.chain_tracker import ChainTracker


def run_sqli_to_idor_chain(base_url: str, run_id: str = "RUN-2026-001") -> dict:
    """
    Chain: SQLi auth bypass (domain: web/session, auth) ->
           IDOR cross-user basket access (domain: business logic)
    The second step only runs, and only counts, if the first step verified.
    """
    tracker = ChainTracker()

    sqli_result = verify_blind_sqli_time_based(base_url, run_id=run_id)
    tracker.add_step(
        domain="web_session",
        action="SQLi auth bypass on /rest/user/login (logged in as admin with wrong password)",
        verified=sqli_result["confirmed"],
        evidence=sqli_result,
    )

    if not sqli_result["confirmed"]:
        # Can't honestly claim step 2 if step 1 wasn't verified
        return {
            "chain_complete": False,
            "confirmed": False,
            "steps": tracker.to_chain_steps(),
            "step_evidence": tracker.step_evidence(),
        }

    idor_result = verify_idor_basket(base_url, run_id=run_id)
    tracker.add_step(
        domain="business_logic",
        action="IDOR: accessed another user's basket using a token obtained independently",
        verified=idor_result["confirmed"],
        evidence=idor_result,
    )

    complete = tracker.is_complete_chain
    return {
        "chain_complete": complete,
        "confirmed": complete,
        # Per-step evidence travels in verified_poc so Blue can replay every
        # step of the chain, not only the final one.
        "step_evidence": tracker.step_evidence(),
        "steps": tracker.to_chain_steps(),
    }
