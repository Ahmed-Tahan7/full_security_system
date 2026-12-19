from redteam.verify.os_command_injection_check import verify_os_command_injection_simple


def test_os_command_injection_not_exploitable_on_juice_shop_b2b():
    """
    The /b2b/v2/orders endpoint's orderLinesData field accepts ANY base64
    string (valid YAML, invalid YAML, or plain garbage) and always returns
    200 with a generated order number — proven by sending plain garbage
    text and getting the identical response shape. This means the
    endpoint does not meaningfully parse the content in a way that could
    trigger YAML deserialization RCE in this version. Confirmed=False is
    the honest result: this specific gadget doesn't fire here.
    """
    result = verify_os_command_injection_simple("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is False
