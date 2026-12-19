from redteam.verify.ssrf_internal_scan_check import verify_ssrf_internal_network_scan


def test_ssrf_can_target_arbitrary_internal_listener():
    result = verify_ssrf_internal_network_scan(
        "http://127.0.0.1:3000",
        email="ssrfscan_test2@example.com",
        password="Password12345",
    )
    print(result)
    assert result["confirmed"] is True
