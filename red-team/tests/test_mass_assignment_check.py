from redteam.verify.mass_assignment_check import verify_mass_assignment_role


def test_mass_assignment_on_juice_shop_registration():
    result = verify_mass_assignment_role("http://127.0.0.1:3000")
    print(result)
    assert result["confirmed"] is True
