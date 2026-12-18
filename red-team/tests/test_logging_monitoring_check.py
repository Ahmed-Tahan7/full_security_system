from redteam.verify.logging_monitoring_check import verify_no_alerting_on_suspicious_activity


def test_no_visible_defensive_response_to_attack_burst():
    result = verify_no_alerting_on_suspicious_activity("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is True
