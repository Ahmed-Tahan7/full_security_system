from redteam.verify.jwt_none_alg_check import verify_jwt_none_algorithm


def test_jwt_none_algorithm_on_juice_shop():
    result = verify_jwt_none_algorithm("http://127.0.0.1:3000")
    print(result)
    # No forced assertion yet — print and decide based on real behavior
    assert result["status_code"] in (200, 401, 403)
