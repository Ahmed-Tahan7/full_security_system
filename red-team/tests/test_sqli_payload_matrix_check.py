from redteam.verify.sqli_payload_matrix_check import verify_sqli_payload_matrix


def test_sqli_payload_matrix_on_juice_shop_login():
    result = verify_sqli_payload_matrix("http://127.0.0.1:3000")
    for name, r in result["results"].items():
        print(f"{name}: confirmed={r['confirmed']} status={r['status_code']}")
    assert result["any_payload_confirmed"] is True
