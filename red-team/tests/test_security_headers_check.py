from redteam.verify.security_headers_check import verify_security_headers


def test_security_headers_mixed_posture_on_juice_shop():
    """
    Juice Shop sends X-Content-Type-Options and X-Frame-Options (good),
    does not send HSTS/CSP (expected on local HTTP, not necessarily a flaw
    in production), and does not leak X-Powered-By. This check honestly
    reports a mixed posture rather than forcing a single verdict.
    """
    result = verify_security_headers("http://127.0.0.1:3000")
    print(result)
    assert result["status_code"] == 200
    assert result["headers_present"]["x-content-type-options"] == "nosniff"
    assert result["server_info_leak"] is False
