from redteam.verify.stacktrace_disclosure_check import verify_stacktrace_disclosure


def test_stacktrace_disclosure_on_juice_shop_sqli_error():
    result = verify_stacktrace_disclosure("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is True
    assert result["leaks_internal_file_paths"] is True
    assert result["leaks_db_engine"] is True
