from redteam.verify.bruteforce_check import verify_no_bruteforce_protection


def test_bruteforce_protection_missing_on_juice_shop():
    result = verify_no_bruteforce_protection("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is True
