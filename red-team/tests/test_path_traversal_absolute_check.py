from redteam.verify.path_traversal_absolute_check import verify_ftp_absolute_path_bypass


def test_ftp_absolute_path_bypass_blocked_on_juice_shop():
    """
    All three absolute-path bypass attempts (/etc/passwd, an absolute app
    file path, and a double-slash variant) are uniformly rejected with 403
    — the /ftp/ route's protection covers absolute paths, not just relative
    '../' traversal. This check correctly returns any_confirmed=False: a
    true negative, protection is consistent.
    """
    result = verify_ftp_absolute_path_bypass("http://127.0.0.1:3000")
    for name, r in result["results"].items():
        print(f"{name}: confirmed={r['confirmed']} status={r['status_code']}")
    assert result["any_confirmed"] is False
