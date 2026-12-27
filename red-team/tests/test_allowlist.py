import pytest
from redteam.transport import allowlist
from redteam.transport.allowlist import (
    OutOfScopeError,
    allow_host,
    check_allowed,
    disallow_host,
)


@pytest.fixture(autouse=True)
def _clean_runtime_scope():
    """The runtime host set is a module global; keep tests independent of each other."""
    before = set(allowlist._RUNTIME_HOSTS)
    yield
    allowlist._RUNTIME_HOSTS.clear()
    allowlist._RUNTIME_HOSTS.update(before)


def test_localhost_allowed():
    check_allowed("http://127.0.0.1:3000/rest/products")


def test_external_blocked():
    with pytest.raises(OutOfScopeError):
        check_allowed("http://example.com/")


def test_tricky_host_blocked():
    with pytest.raises(OutOfScopeError):
        check_allowed("http://127.0.0.1.evil.com/")


def test_extra_host_allowed_via_env(monkeypatch):
    monkeypatch.setenv("REDTEAM_ALLOWED_HOSTS", "app.example.com, staging.example.com")
    check_allowed("https://app.example.com/login")
    check_allowed("https://staging.example.com/")


def test_host_not_in_env_still_blocked(monkeypatch):
    monkeypatch.setenv("REDTEAM_ALLOWED_HOSTS", "app.example.com")
    with pytest.raises(OutOfScopeError):
        check_allowed("https://other.example.com/")


def test_extra_subnet_allowed_via_env(monkeypatch):
    monkeypatch.setenv("REDTEAM_ALLOWED_SUBNETS", "203.0.113.0/24")
    check_allowed("http://203.0.113.10/")
    with pytest.raises(OutOfScopeError):
        check_allowed("http://203.0.114.10/")


def test_runtime_host_allowed_then_removed():
    with pytest.raises(OutOfScopeError):
        check_allowed("https://app.example.com/")
    allow_host("App.Example.com")  # case-insensitive
    check_allowed("https://app.example.com/login")
    disallow_host("app.example.com")
    with pytest.raises(OutOfScopeError):
        check_allowed("https://app.example.com/")


def test_runtime_host_blank_is_ignored():
    allow_host("   ")
    with pytest.raises(OutOfScopeError):
        check_allowed("https://example.com/")
