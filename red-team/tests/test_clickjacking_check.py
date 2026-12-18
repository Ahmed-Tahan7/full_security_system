from redteam.verify.clickjacking_check import verify_clickjacking_protection_missing


def test_clickjacking_protection_present_on_juice_shop():
    """
    Juice Shop sends X-Frame-Options: SAMEORIGIN on its main page, which
    blocks framing from other origins. This check correctly returns
    confirmed=False: a true negative, protection is in place.
    """
    result = verify_clickjacking_protection_missing("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is False
    assert result["x_frame_options"] == "SAMEORIGIN"
