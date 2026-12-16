import pytest
from redteam.transport.allowlist import OutOfScopeError
from redteam.transport.client import TransportClient, RateLimitExceeded


def test_blocks_out_of_scope_before_sending():
    c = TransportClient("RUN-2026-001")
    with pytest.raises(OutOfScopeError):
        c.request("GET", "http://example.com/")


def test_budget_enforced():
    c = TransportClient("RUN-2026-001", max_requests=0)
    with pytest.raises(RateLimitExceeded):
        c.request("GET", "http://127.0.0.1:1/")
