from redteam.transport.client import TransportClient


def verify_version_disclosure(base_url: str, run_id: str = "RUN-2026-001") -> dict:
    """
    Confirms a component/version disclosure only when an admin-prefixed
    endpoint reveals the exact application version to a request with NO
    authentication at all — never just because the endpoint exists, since
    a 401 there would be the expected, safe behavior.
    """
    client = TransportClient(run_id)

    resp = client.request("GET", f"{base_url}/rest/admin/application-version")
    body = resp.text

    confirmed = resp.status_code == 200 and '"version"' in body

    client.close()
    return {
        "confirmed": confirmed,
        "status_code": resp.status_code,
        "body": body,
        "risk_note": (
            "Unauthenticated version disclosure lets an attacker look up "
            "known CVEs for this exact version without any guesswork."
        ),
    }
