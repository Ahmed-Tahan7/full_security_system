from .conftest import auth

URL = "/api/v1/continuity"


def site(client, budget):
    return client.post(f"{URL}/site/AST-001", json={"budget": budget}, headers=auth("grc")).json()


def test_cheapest_site_that_meets_mtd(client):
    assert site(client, 200000)["recommended"] == "Hot"  # MTD 240 minutes
    assert site(client, 50000)["recommended"] is None


def test_sla_flags_vague_and_unmeasured_clauses(client):
    text = ("Uptime is 99.9 percent per month. Incidents are handled on a best effort basis. "
            "The vendor will restore service quickly.")
    r = client.post(f"{URL}/sla", json={"text": text}, headers=auth("grc")).json()
    assert r["clauses_checked"] == 3 and len(r["issues"]) == 2
    assert r["has_penalty_clause"] is False
