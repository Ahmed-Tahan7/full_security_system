from redteam.verify.open_redirect_check import verify_open_redirect


def test_open_redirect_blocked_on_juice_shop():
    """
    Juice Shop's /redirect endpoint rejects any target URL not on its own
    allowlist with 406, and this holds even against common bypass tricks
    (path suffix, @ symbol, query param). Confirmed=False is the honest
    result: the allowlist is robust against these attempts.
    """
    result = verify_open_redirect("http://127.0.0.1:3000")
    for name, r in result["results"].items():
        print(f"{name}: confirmed={r['confirmed']} status={r['status_code']}")
    assert result["confirmed"] is False
