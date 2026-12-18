import base64
import json
import re
import secrets

from redteam.transport.client import TransportClient


def _decode_jwt_payload(token: str) -> dict:
    parts = token.split(".")
    payload_b64 = parts[1]
    padded = payload_b64 + "=" * (-len(payload_b64) % 4)
    raw = base64.urlsafe_b64decode(padded)
    return json.loads(raw)


def verify_password_hash_leak(base_url: str, run_id: str = "RUN-2026-001") -> dict:
    """
    Confirms a cryptographic failure only when the user's password HASH is
    found, in cleartext (base64-decoded), inside their own authentication
    token — meaning anyone who ever sees the token (logs, proxies, browser
    storage, a stolen session) can trivially recover the hash — never just
    because a 'password' field exists with some non-null value.
    """
    client = TransportClient(run_id)
    suffix = secrets.token_hex(4)
    email = f"crypto_{suffix}@example.com"
    password = "Password12345"

    client.request(
        "POST", f"{base_url}/api/Users",
        json={"email": email, "password": password, "role": "customer"},
    )
    login = client.request(
        "POST", f"{base_url}/rest/user/login",
        json={"email": email, "password": password},
    )
    token = login.json()["authentication"]["token"]

    decoded = _decode_jwt_payload(token)
    leaked_password_field = decoded.get("data", {}).get("password")

    is_md5_shaped = bool(
        leaked_password_field and re.fullmatch(r"[a-f0-9]{32}", leaked_password_field)
    )
    confirmed = is_md5_shaped

    client.close()
    return {
        "confirmed": confirmed,
        "token_decoded_payload": decoded,
        "leaked_hash": leaked_password_field,
        "likely_algorithm": "MD5 (32 hex chars)" if is_md5_shaped else None,
    }
