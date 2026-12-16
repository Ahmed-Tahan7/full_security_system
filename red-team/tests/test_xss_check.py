from redteam.verify.xss_check import verify_reflected_dom_xss


def test_xss_on_juice_shop_search():
    result = verify_reflected_dom_xss(
        "http://127.0.0.1:3000/#/search", param="q"
    )
    print(result)
    assert result["confirmed"] is True
