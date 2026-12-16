from redteam.verify.sqli_check import verify_blind_sqli_time_based


def test_sqli_on_juice_shop_login():
    result = verify_blind_sqli_time_based("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is True
