from redteam.verify.nosql_injection_check import verify_nosql_injection_on_search


def test_nosql_injection_not_applicable_on_juice_shop():
    """
    MongoDB-operator-shaped payloads return zero results, same as any
    nonsense string would — the search endpoint treats them as literal
    text, not query operators. Confirmed=False is the honest result: this
    app's SQLite-backed search isn't vulnerable to NoSQL injection.
    """
    result = verify_nosql_injection_on_search("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is False
