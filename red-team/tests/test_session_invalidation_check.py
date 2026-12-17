from redteam.verify.session_invalidation_check import verify_session_survives_logout


def test_session_invalidated_properly_on_juice_shop():
    """
    After calling /rest/user/logout, the same token no longer resolves to
    the user's data on /rest/user/whoami (empty user object returned).
    This check correctly returns confirmed=False: a true negative.
    """
    result = verify_session_survives_logout("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is False
