from redteam.transport.client import TransportClient


def verify_stacktrace_disclosure(base_url: str, run_id: str = "RUN-2026-001") -> dict:
    """
    Confirms stack trace disclosure only when a malformed/injection input
    triggers a 500 response that leaks internal file paths or library
    names — never on a generic 500 with no internal details, since that
    would be a safe (if unhelpful) error page.
    """
    client = TransportClient(run_id)

    resp = client.request(
        "POST", f"{base_url}/rest/user/login",
        json={"email": "' UNION SELECT NULL--", "password": "x"},
    )
    body = resp.text

    leaks_file_paths = "node_modules" in body
    leaks_db_engine = "sequelize" in body.lower() or "sqlite" in body.lower()
    leaks_framework_version = "Express" in body and "^" in body

    confirmed = resp.status_code == 500 and (leaks_file_paths or leaks_db_engine)

    client.close()
    return {
        "confirmed": confirmed,
        "status_code": resp.status_code,
        "leaks_internal_file_paths": leaks_file_paths,
        "leaks_db_engine": leaks_db_engine,
        "leaks_framework_version": leaks_framework_version,
        "body_preview": body[:500],
    }
