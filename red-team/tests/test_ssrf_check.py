from redteam.verify.ssrf_check import verify_blind_ssrf


def test_ssrf_on_juice_shop_profile_image():
    result = verify_blind_ssrf(
        "http://127.0.0.1:3000",
        email="redteam_test@example.com",
        password="RedTeam123!",
    )
    print(result)
    assert result["confirmed"] is True
