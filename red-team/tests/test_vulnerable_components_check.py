from redteam.verify.vulnerable_components_check import verify_version_disclosure


def test_unauthenticated_version_disclosure_on_juice_shop():
    result = verify_version_disclosure("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is True
