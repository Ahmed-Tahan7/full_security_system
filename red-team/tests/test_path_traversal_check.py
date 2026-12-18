from redteam.verify.path_traversal_check import verify_ftp_path_traversal


def test_ftp_path_traversal_blocked_on_juice_shop():
    """
    The /ftp/ endpoint rejects double-encoded traversal with a 403 and an
    explicit extension-whitelist error message. This check correctly
    returns confirmed=False: a true negative, protection is in place.
    """
    result = verify_ftp_path_traversal("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is False
    assert result["whitelist_enforced"] is True
