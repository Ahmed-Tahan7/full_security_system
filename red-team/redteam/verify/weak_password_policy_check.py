import secrets

from redteam.transport.client import TransportClient


def verify_weak_password_policy(base_url: str, run_id: str = "RUN-2026-001") -> dict:
    """
    Confirms a weak password policy only when registration with clearly
    weak passwords (single character, short numeric, repeated characters)
    SUCCEEDS with 201 — never on a 400/422 rejection, which would mean a
    minimum complexity policy is actually enforced.
    """
    client = TransportClient(run_id)

    weak_passwords = {
        "single_char": "a",
        "three_digits": "123",
        "repeated_char": "aaaaaa",
        "repeated_digit": "000000",
    }

    results = {}
    for name, pw in weak_passwords.items():
        email = f"weakpw_{secrets.token_hex(3)}@example.com"
        resp = client.request(
            "POST", f"{base_url}/api/Users",
            json={"email": email, "password": pw, "role": "customer"},
        )
        accepted = resp.status_code == 201
        results[name] = {
            "password": pw,
            "status_code": resp.status_code,
            "accepted": accepted,
        }

    client.close()
    any_weak_accepted = any(r["accepted"] for r in results.values())
    return {"confirmed": any_weak_accepted, "results": results}
