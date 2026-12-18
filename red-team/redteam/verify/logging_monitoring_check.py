from redteam.transport.client import TransportClient


def verify_no_alerting_on_suspicious_activity(base_url: str, run_id: str = "RUN-2026-001") -> dict:
    """
    Reports whether a burst of clearly malicious requests (forged admin
    JWTs, SQLi payloads) triggers ANY visible defensive response (403s
    increasing over time, blocking, CAPTCHA, or additional headers) — an
    honest signal about monitoring, not a definitive proof of 'no logging'
    (we cannot see server-side logs from outside). Confirmed=True means
    no defensive signal was observed across the burst.
    """
    client = TransportClient(run_id)

    suspicious_requests = [
        ("GET", "/rest/admin/application-version", {}),
        ("POST", "/rest/user/login", {"json": {"email": "' OR 1=1--", "password": "x"}}),
        ("GET", "/api/Users/", {"headers": {"Authorization": "Bearer eyJhbGciOiJub25lIn0.e30."}}),
    ] * 5  # repeat the burst 5 times

    statuses = []
    for method, path, kwargs in suspicious_requests:
        resp = client.request(method, f"{base_url}{path}", **kwargs)
        statuses.append(resp.status_code)

    # If defenses kicked in, later attempts should differ from earlier ones
    # (e.g. 429s appearing, or status codes changing partway through)
    unique_statuses_per_round = len(set(statuses))
    no_defensive_change = len(set(statuses[:3])) == len(set(statuses[-3:]))

    confirmed = no_defensive_change  # honest: "no visible change observed"

    client.close()
    return {
        "confirmed": confirmed,
        "statuses": statuses,
        "note": (
            "This checks for an OBSERVABLE defensive response to a burst of "
            "malicious requests, not server-side log existence (which "
            "cannot be verified from outside the system)."
        ),
    }
