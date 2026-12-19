from redteam.verify.dom_xss_hash_check import verify_dom_based_xss_via_hash


def test_dom_based_xss_via_url_hash_on_juice_shop():
    result = verify_dom_based_xss_via_hash("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is True
