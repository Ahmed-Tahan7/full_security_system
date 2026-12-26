def test_dashboard_page_loads(client):
    r = client.get("/dashboard")
    assert r.status_code == 200 and "GRC dashboard" in r.text
