from redteam.verify.file_upload_check import verify_unrestricted_file_upload


def test_unrestricted_file_upload_on_juice_shop():
    result = verify_unrestricted_file_upload("http://127.0.0.1:3000")
    for name, r in result["results"].items():
        print(f"{name}: accepted={r['accepted']} status={r['status_code']}")
    assert result["confirmed"] is True
