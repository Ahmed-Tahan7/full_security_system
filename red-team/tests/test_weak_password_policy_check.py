from redteam.verify.weak_password_policy_check import verify_weak_password_policy


def test_weak_password_policy_on_juice_shop():
    """
    Registration accepts a single-character password, a 3-digit password,
    and repeated-character passwords — all with 201 success. This check
    correctly returns confirmed=True: no meaningful minimum complexity
    policy is enforced.
    """
    result = verify_weak_password_policy("http://127.0.0.1:3000")
    for name, r in result["results"].items():
        print(f"{name} ({r['password']!r}): accepted={r['accepted']} status={r['status_code']}")
    assert result["confirmed"] is True
