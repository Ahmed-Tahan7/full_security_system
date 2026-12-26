from .conftest import auth

URL = "/api/v1/assets/profile"
CONTRACT_FIELDS = {
    "asset_id", "ip_or_url", "asset_type", "owner", "authorized_scope",
    "criticality_tier", "mtd_minutes", "rpo_minutes",
    "applicable_standards", "telemetry_sources",
}


def test_health_needs_no_token(client):
    assert client.get("/health").status_code == 200


def test_missing_token_is_401(client):
    assert client.get(URL).status_code == 401


def test_wrong_token_is_401(client):
    r = client.get(URL, headers={"Authorization": "Bearer nope"})
    assert r.status_code == 401


def test_list_returns_seven_assets_with_contract_fields(client):
    r = client.get(URL, headers=auth("red"))
    assert r.status_code == 200
    data = r.json()
    assert [a["asset_id"] for a in data] == [f"AST-00{i}" for i in range(1, 8)]
    assert CONTRACT_FIELDS <= set(data[0])


def test_seed_values_match_proposal(client):
    a = client.get(URL, params={"asset_id": "AST-003"}, headers=auth("blue")).json()[0]
    assert (a["criticality_tier"], a["mtd_minutes"], a["rpo_minutes"]) == ("Critical", 240, 15)


def test_filter_by_tier(client):
    r = client.get(URL, params={"criticality_tier": "Critical"}, headers=auth("blue"))
    assert {a["asset_id"] for a in r.json()} == {"AST-001", "AST-003", "AST-005"}


def test_unknown_asset_is_404(client):
    r = client.get(f"{URL}/AST-999", headers=auth("red"))
    assert r.status_code == 404


def test_bad_asset_id_format_is_422(client):
    assert client.get(f"{URL}/XYZ", headers=auth("red")).status_code == 422


BODY = {
    "ip_or_url": "http://10.10.0.12:3000",
    "asset_type": "Web application",
    "owner": "Red lead (provisions)",
    "authorized_scope": "Approved web tests only",
    "criticality_tier": "High",
    "mtd_minutes": 240,
    "rpo_minutes": 30,
    "applicable_standards": ["PCI DSS"],
    "telemetry_sources": ["Proxy logs"],
}


def test_red_cannot_modify_register(client):
    r = client.put(f"{URL}/AST-002", json=BODY, headers=auth("red"))
    assert r.status_code == 403


def test_grc_can_update_and_version_bumps(client):
    before = client.get(f"{URL}/AST-002", headers=auth("grc")).json()["version"]
    r = client.put(f"{URL}/AST-002", json=BODY, headers=auth("grc"))
    assert r.status_code == 200
    body = r.json()
    assert body["ip_or_url"] == "http://10.10.0.12:3000"
    assert body["version"] == before + 1


def test_invalid_tier_is_422(client):
    bad = {**BODY, "criticality_tier": "Super"}
    assert client.put(f"{URL}/AST-002", json=bad, headers=auth("grc")).status_code == 422


def test_hostname_can_be_set_and_read(client):
    body = client.get("/api/v1/assets/profile/AST-007", headers=auth("grc")).json()
    assert "hostname" in body
    update = {k: v for k, v in body.items() if k not in ("asset_id", "version")}
    update["hostname"] = "fw01.lab.local"
    assert client.put("/api/v1/assets/profile/AST-007", json=update, headers=auth("grc")).status_code == 200
    assert client.get("/api/v1/assets/profile/AST-007", headers=auth("red")).json()["hostname"] == "fw01.lab.local"
