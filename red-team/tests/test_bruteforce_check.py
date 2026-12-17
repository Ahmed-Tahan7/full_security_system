
from redteam.verify.bruteforce_check import (
    verify_no_bruteforce_protection
)


def test_bruteforce_protection_missing_on_juice_shop():
    result = verify_no_bruteforce_protection(
        "http://127.0.0.1:3000"
    )

    print(result)

    assert result["attempts"] == 10
    assert len(result["statuses"]) == 10
    assert result["assessment"] in (
        "Protection signal observed",
        "No protection signal observed - needs verification"
    )
