import ipaddress
from urllib.parse import urlparse

ALLOWED_HOSTS = {"localhost", "127.0.0.1"}
ALLOWED_SUBNETS = [ipaddress.ip_network("127.0.0.0/8")]  # ضيف الـ lab subnet لما تتحدد


class OutOfScopeError(Exception):
    """Raised when a request targets a host outside the allowlist."""


def check_allowed(url: str) -> None:
    host = urlparse(url).hostname
    if host is None:
        raise OutOfScopeError(f"No host in URL: {url!r}")
    if host in ALLOWED_HOSTS:
        return
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise OutOfScopeError(f"Host not allowed: {host}") from None
    if not any(ip in net for net in ALLOWED_SUBNETS):
        raise OutOfScopeError(f"IP not allowed: {host}")
