from redteam.verify.cors_check import verify_cors_misconfiguration


def test_cors_on_juice_shop_whoami_is_not_vulnerable():
    """
    Juice Shop's whoami endpoint uses Access-Control-Allow-Origin: * with no
    credentials allowed, which is NOT exploitable. This check correctly
    returns confirmed=False here — a true negative, not a bug.
    """
    result = verify_cors_misconfiguration("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is False
    assert result["allow_origin_header"] == "*"
