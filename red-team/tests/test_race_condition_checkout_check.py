from redteam.verify.race_condition_checkout_check import verify_checkout_race_condition


def test_checkout_race_condition_on_juice_shop():
    result = verify_checkout_race_condition("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is True
