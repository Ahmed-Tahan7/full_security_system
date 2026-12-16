from redteam.verify.idor_check import verify_idor_basket


def test_idor_on_juice_shop_basket():
    result = verify_idor_basket("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is True
