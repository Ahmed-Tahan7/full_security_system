from redteam.verify.sqli_to_idor_chain import run_sqli_to_idor_chain


def test_sqli_to_idor_chain_completes():
    result = run_sqli_to_idor_chain("http://127.0.0.1:3000")
    print(result)
    assert result["chain_complete"] is True
    assert len(result["steps"]) == 2
    assert {s["domain"] for s in result["steps"]} == {"web_session", "business_logic"}
