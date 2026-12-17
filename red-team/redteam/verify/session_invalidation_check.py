import secrets

from redteam.transport.client import TransportClient


def verify_session_survives_logout(base_url: str, run_id: str = "RUN-2026-001") -> dict:
    """
    Confirms a session-handling flaw only when a token obtained before
    logout still successfully authenticates a protected request AFTER
    logout — never just on a 200 at login time.
    """
    client = TransportClient(run_id)
    suffix = secrets.token_hex(4)
    email = f"session_{suffix}@example.com"
    password = "Password123!"

    client.request(
        "POST", f"{base_url}/api/Users",
        json={"email": email, "password": password, "role": "customer"},
    )
    login = client.request(
        "POST", f"{base_url}/rest/user/login",
        json={"email": email, "password": password},
    )
    token = login.json()["authentication"]["token"]

    # Simulate logout (Juice Shop's logout is client-side only, but we hit
    # the real endpoint it's documented to expose, if any, to be fair)
    client.request("GET", f"{base_url}/rest/user/logout")

    # The real test: does the SAME token still work afterward?
    resp = client.request(
        "GET", f"{base_url}/rest/user/whoami",
        headers={"Authorization": f"Bearer {token}"},
    )

    confirmed = resp.status_code == 200 and email in resp.text

    client.close()
    return {
        "confirmed": confirmed,
        "post_logout_status": resp.status_code,
        "body_preview": resp.text[:300],
    }
