from .conftest import auth


def test_policy_three_tiers_and_baselines(client):
    r = client.get("/api/v1/policies/access-control", headers=auth("grc"))
    assert all(x in r.text for x in ("POL-ACCESS-CONTROL", "STD-", "SOP-"))
    assert len(client.get("/api/v1/baselines", headers=auth("grc")).json()) == 7
    assert client.get("/api/v1/policies/nope", headers=auth("grc")).status_code == 404
    assert client.get("/api/v1/baselines", headers=auth("red")).status_code == 403
