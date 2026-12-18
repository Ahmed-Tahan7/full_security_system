from redteam.transport.client import TransportClient


def verify_clickjacking_protection_missing(base_url: str, run_id: str = "RUN-2026-001") -> dict:
    """
    Confirms missing clickjacking protection only when BOTH X-Frame-Options
    and a CSP frame-ancestors directive are absent from the response headers
    on the main page — never just on one missing header, since either alone
    can provide protection.
    """
    client = TransportClient(run_id)

    resp = client.request("GET", f"{base_url}/")
    headers = {k.lower(): v for k, v in resp.headers.items()}

    xfo = headers.get("x-frame-options")
    csp = headers.get("content-security-policy", "")
    has_frame_ancestors = "frame-ancestors" in csp.lower()

    confirmed = xfo is None and not has_frame_ancestors

    client.close()
    return {
        "confirmed": confirmed,
        "status_code": resp.status_code,
        "x_frame_options": xfo,
        "csp_header": csp,
        "has_frame_ancestors_directive": has_frame_ancestors,
    }
