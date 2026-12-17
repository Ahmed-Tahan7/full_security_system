
from redteam.transport.client import TransportClient


def verify_no_bruteforce_protection(
    base_url: str,
    run_id: str = "RUN-2026-001",
    attempts: int = 10
) -> dict:

    client = TransportClient(run_id)
    target_email = "admin@juice-sh.op"

    statuses = []
    protection_signals = []

    try:
        for i in range(attempts):
            resp = client.request(
                "POST",
                f"{base_url}/rest/user/login",
                json={
                    "email": target_email,
                    "password": f"wrongpass{i}"
                },
            )

            statuses.append(resp.status_code)

            headers = {
                k.lower(): v
                for k, v in resp.headers.items()
            }

            body = resp.text.lower()

            if resp.status_code == 429:
                protection_signals.append("Rate limiting (429)")

            if resp.status_code == 423:
                protection_signals.append("Account lockout (423)")

            if "retry-after" in headers:
                protection_signals.append("Retry-After header")

            if any(
                "ratelimit" in h or "rate-limit" in h
                for h in headers
            ):
                protection_signals.append("Rate-limit header")

            if any(word in body for word in [
                "captcha",
                "too many attempts",
                "account locked",
                "temporarily blocked"
            ]):
                protection_signals.append("Blocking message")

        protection_detected = bool(protection_signals)

        normal_failures = all(
            status in (400, 401)
            for status in statuses
        )

        return {
            "confirmed": False,
            "protection_detected": protection_detected,
            "missing_protection_suspected": (
                normal_failures and not protection_detected
            ),
            "attempts": attempts,
            "statuses": statuses,
            "protection_signals": sorted(set(protection_signals)),
            "assessment": (
                "Protection signal observed"
                if protection_detected
                else "No protection signal observed - needs verification"
            )
        }

    finally:
        client.close()
