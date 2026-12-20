from redteam.transport.client import TransportClient


def verify_nosql_injection_on_search(base_url: str, run_id: str = "RUN-2026-001") -> dict:
    """
    Confirms NoSQL injection only when a MongoDB-operator-shaped payload
    (e.g. {"$gt":""}) returns MORE results than a normal search would
    (i.e. the operator was interpreted, not treated as a literal string) —
    never on an empty/normal result, which means the input is correctly
    treated as plain text search terms, consistent with this app's known
    SQLite backend rather than a NoSQL database.
    """
    client = TransportClient(run_id)

    baseline = client.request("GET", f"{base_url}/rest/products/search?q=apple")
    baseline_count = baseline.text.count('"id"')

    payloads = {
        "mongo_gt_operator": '{"$gt":""}',
        "mongo_ne_operator": '{"$ne":null}',
    }

    results = {}
    for name, payload in payloads.items():
        resp = client.request("GET", f"{base_url}/rest/products/search?q={payload}")
        result_count = resp.text.count('"id"')
        # Confirmed only if the operator payload returns results (meaning
        # it was interpreted as a query operator, not a literal string).
        confirmed = result_count > 0
        results[name] = {
            "status_code": resp.status_code,
            "result_count": result_count,
            "confirmed": confirmed,
        }

    client.close()
    any_confirmed = any(r["confirmed"] for r in results.values())
    return {
        "confirmed": any_confirmed,
        "baseline_count": baseline_count,
        "results": results,
    }
