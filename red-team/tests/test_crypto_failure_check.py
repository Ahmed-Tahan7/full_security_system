from redteam.verify.crypto_failure_check import verify_password_hash_leak


def test_password_hash_leaked_in_jwt_on_juice_shop():
    result = verify_password_hash_leak("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is True
    assert result["likely_algorithm"] == "MD5 (32 hex chars)"
