from redteam.transport.client import TransportClient


def verify_cors_misconfiguration(base_url: str, run_id: str = "RUN-2026-001") -> dict:
    """
    Confirms a CORS misconfiguration only when the server reflects an
    arbitrary attacker-controlled Origin back in Access-Control-Allow-Origin
    AND allows credentials — never on a generic '*' wildcard alone (which,
    without credentials, is not exploitable the same way).
    """
    client = TransportClient(run_id)
    evil_origin = "http://evil-attacker.example"

    resp = client.request(
        "GET", f"{base_url}/rest/user/whoami",
        headers={"Origin": evil_origin},
    )

    allow_origin = resp.headers.get("access-control-allow-origin")
    allow_credentials = resp.headers.get("access-control-allow-credentials")

    confirmed = (
        allow_origin == evil_origin  # reflected our exact attacker origin back
        and allow_credentials == "true"
    )

    client.close()
    return {
        "confirmed": confirmed,
        "sent_origin": evil_origin,
        "allow_origin_header": allow_origin,
        "allow_credentials_header": allow_credentials,
    }
