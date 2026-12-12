import pytest
from redteam.transport.allowlist import check_allowed, OutOfScopeError


def test_localhost_allowed():
    check_allowed("http://127.0.0.1:3000/rest/products")


def test_external_blocked():
    with pytest.raises(OutOfScopeError):
        check_allowed("http://example.com/")


def test_tricky_host_blocked():
    with pytest.raises(OutOfScopeError):
        check_allowed("http://127.0.0.1.evil.com/")
