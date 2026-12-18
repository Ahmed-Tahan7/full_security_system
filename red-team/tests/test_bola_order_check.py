from redteam.verify.bola_order_check import verify_bola_order_tracking


def test_bola_order_tracking_on_juice_shop():
    result = verify_bola_order_tracking("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is True
