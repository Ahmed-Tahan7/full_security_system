from redteam.transport.client import TransportClient


def verify_open_redirect(base_url: str, run_id: str = "RUN-2026-001") -> dict:
    """
    Confirms open redirect only when the server actually issues a redirect
    (3xx status with our attacker URL in the Location header) to a URL
    NOT on its own allowlist — never on a 406/4xx rejection, which means
    the allowlist is doing its job. Also tests common allowlist-bypass
    tricks (path suffix, @ symbol, query param) separately.
    """
    client = TransportClient(run_id)

    attempts = {
        "plain_external": "http://evil-attacker.example",
        "whitelisted_domain_as_path": "http://evil-attacker.example/github.com",
        "at_symbol_trick": "http://github.com@evil-attacker.example",
        "whitelisted_in_query": "http://evil-attacker.example?x=github.com",
    }

    results = {}
    for name, target in attempts.items():
        resp = client.request("GET", f"{base_url}/redirect?to={target}")
        is_redirect = resp.status_code in (301, 302, 303, 307, 308)
        location = resp.headers.get("location", "")
        confirmed = is_redirect and target in location
        results[name] = {
            "status_code": resp.status_code,
            "confirmed": confirmed,
            "location_header": location,
        }

    client.close()
    any_confirmed = any(r["confirmed"] for r in results.values())
    return {"confirmed": any_confirmed, "results": results}
