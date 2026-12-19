from redteam.transport.client import TransportClient


def verify_csrf_protection(base_url: str, run_id: str = "RUN-2026-001") -> dict:
    """
    Confirms missing CSRF protection only when a state-changing request
    succeeds using ONLY a cookie (no Authorization header, no CSRF token)
    — simulating what a malicious cross-site form could achieve. Never
    confirmed on a 401/403, since that means the real protection (the
    app's reliance on an Authorization header a foreign page can't set)
    is working as intended.
    """
    import secrets

    client = TransportClient(run_id)
    suffix = secrets.token_hex(4)
    email = f"csrf_{suffix}@example.com"
    password = "Password12345"

    client.request(
        "POST", f"{base_url}/api/Users",
        json={"email": email, "password": password, "role": "customer"},
    )
    login = client.request(
        "POST", f"{base_url}/rest/user/login",
        json={"email": email, "password": password},
    )
    data = login.json()["authentication"]
    token, bid = data["token"], data["bid"]

    # Set ONLY the cookie (what a cross-site form submission could send),
    # deliberately WITHOUT the Authorization header a foreign page cannot set.
    client._client.cookies.set("token", token)
    resp = client.request(
        "POST", f"{base_url}/api/BasketItems/",
        data={"BasketId": bid, "ProductId": 1, "quantity": 1},
    )

    body = resp.text
    confirmed = resp.status_code == 201  # state change succeeded via cookie alone

    client.close()
    return {
        "confirmed": confirmed,
        "status_code": resp.status_code,
        "body_preview": body[:300],
    }
