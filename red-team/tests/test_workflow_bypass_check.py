from redteam.verify.workflow_bypass_check import verify_price_tampering


def test_price_tampering_is_not_exploitable_on_juice_shop():
    """
    Juice Shop's /api/BasketItems/ endpoint silently ignores any client-sent
    'price' field — it never appears in the response, meaning the server
    recalculates price server-side rather than trusting the client. This
    check correctly returns confirmed=False here: a true negative, not a bug.
    """
    result = verify_price_tampering("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is False
