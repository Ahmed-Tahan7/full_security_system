from redteam.transport.client import TransportClient


def verify_no_bruteforce_protection(base_url: str, run_id: str = "RUN-2026-001", attempts: int = 10) -> dict:
    """
    Confirms missing brute-force protection only when multiple rapid failed
    login attempts against the SAME account all return the normal failure
    response (401) with no lockout, captcha, or increasing delay — never
    just on one failed attempt.
    """
    client = TransportClient(run_id)
    target_email = "admin@juice-sh.op"  # known account, never the real password

    statuses = []
    for i in range(attempts):
        resp = client.request(
            "POST", f"{base_url}/rest/user/login",
            json={"email": target_email, "password": f"wrongpass{i}"},
        )
        statuses.append(resp.status_code)

    # Confirmed if ALL attempts behaved identically (no lockout kicked in)
    confirmed = len(set(statuses)) == 1 and statuses[0] in (401, 400)

    client.close()
    return {
        "confirmed": confirmed,
        "attempts": attempts,
        "statuses": statuses,
    }
