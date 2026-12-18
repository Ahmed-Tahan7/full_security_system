from redteam.transport.client import TransportClient


def verify_security_headers(base_url: str, run_id: str = "RUN-2026-001") -> dict:
    """
    Reports which important security headers are present/missing on the
    main page response. Never claims a single missing header alone is
    'confirmed' exploitable — headers are defense-in-depth signals, not
    standalone vulnerabilities, so this check reports facts honestly
    rather than forcing a true/false verdict.
    """
    client = TransportClient(run_id)
    resp = client.request("GET", f"{base_url}/")
    headers = {k.lower(): v for k, v in resp.headers.items()}

    checks = {
        "x-content-type-options": headers.get("x-content-type-options"),
        "strict-transport-security": headers.get("strict-transport-security"),
        "x-frame-options": headers.get("x-frame-options"),
        "content-security-policy": headers.get("content-security-policy"),
        "x-powered-by": headers.get("x-powered-by"),  # presence = info leak, not absence
    }

    missing = [name for name, val in checks.items() if val is None and name != "x-powered-by"]
    info_leak = checks["x-powered-by"] is not None

    client.close()
    return {
        "status_code": resp.status_code,
        "headers_present": {k: v for k, v in checks.items() if v is not None},
        "missing_security_headers": missing,
        "server_info_leak": info_leak,  # X-Powered-By reveals tech stack
    }
