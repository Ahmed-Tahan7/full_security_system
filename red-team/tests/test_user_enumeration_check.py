from redteam.verify.user_enumeration_check import verify_user_enumeration


def test_user_enumeration_blocked_on_juice_shop():
    """
    The login endpoint returns the IDENTICAL status code (401) and error
    message ("Invalid email or password.") for both a known-existing
    account and a nonexistent one. This check correctly returns
    confirmed=False: a true negative, the server does not leak account
    existence via login error responses.
    """
    result = verify_user_enumeration("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is False
    assert result["same_status"] is True
    assert result["same_body"] is True
