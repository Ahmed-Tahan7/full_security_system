from redteam.verify.csrf_check import verify_csrf_protection


def test_csrf_protection_present_on_juice_shop():
    """
    State-changing requests require the Authorization header, which a
    cross-site form cannot set — only the cookie could be sent, and the
    server correctly rejects that with 401. This check correctly returns
    confirmed=False: a true negative, CSRF is mitigated by design.
    """
    result = verify_csrf_protection("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is False
    assert result["status_code"] == 401
