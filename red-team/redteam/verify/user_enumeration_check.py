from redteam.transport.client import TransportClient


def verify_user_enumeration(base_url: str, run_id: str = "RUN-2026-001") -> dict:
    """
    Confirms user enumeration only when the login endpoint's error message
    or status code DIFFERS between a known-existing account (wrong
    password) and a definitely-nonexistent account — never on identical
    responses, which would mean the server correctly hides whether an
    account exists.
    """
    client = TransportClient(run_id)

    existing_account = client.request(
        "POST", f"{base_url}/rest/user/login",
        json={"email": "admin@juice-sh.op", "password": "definitely_wrong_password_123"},
    )
    nonexistent_account = client.request(
        "POST", f"{base_url}/rest/user/login",
        json={"email": "this_account_does_not_exist_xyz123@example.com", "password": "anything"},
    )

    client.close()

    same_status = existing_account.status_code == nonexistent_account.status_code
    same_body = existing_account.text == nonexistent_account.text
    confirmed = not (same_status and same_body)

    return {
        "confirmed": confirmed,
        "existing_account_status": existing_account.status_code,
        "existing_account_body": existing_account.text[:200],
        "nonexistent_account_status": nonexistent_account.status_code,
        "nonexistent_account_body": nonexistent_account.text[:200],
        "same_status": same_status,
        "same_body": same_body,
    }
