from redteam.verify.privesc_check import verify_privilege_escalation


def test_privesc_on_juice_shop_users_list():
    result = verify_privilege_escalation("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is True
