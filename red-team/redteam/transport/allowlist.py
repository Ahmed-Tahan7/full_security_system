import ipaddress
import os
from urllib.parse import urlparse

# The lab is always in scope.
ALLOWED_HOSTS = {"localhost", "127.0.0.1"}
ALLOWED_SUBNETS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("172.17.0.0/16"),  # Docker bridge network (lab subnet)
]


class OutOfScopeError(Exception):
    """Raised when a request targets a host outside the allowlist."""


# Hosts the operator added at run time (e.g. from the console, after confirming they
# are authorized to test them). In-process only; the console persists them to disk and
# re-adds them on start. The lab defaults above can never be removed from here.
_RUNTIME_HOSTS: set[str] = set()


def allow_host(host: str) -> None:
    """Add a host the operator has confirmed they are authorized to test."""
    host = (host or "").strip().lower()
    if host:
        _RUNTIME_HOSTS.add(host)


def disallow_host(host: str) -> None:
    _RUNTIME_HOSTS.discard((host or "").strip().lower())


def runtime_hosts() -> set[str]:
    """Only the hosts added at run time (what the console manages and persists)."""
    return set(_RUNTIME_HOSTS)


def extra_hosts() -> set[str]:
    """Every operator-added host (run time + environment), for the scope check and listing."""
    return set(_RUNTIME_HOSTS) | _extra_hosts()


def _extra_hosts():
    """Extra hostnames you are authorized to test, from REDTEAM_ALLOWED_HOSTS.

    Comma-separated, e.g. REDTEAM_ALLOWED_HOSTS="app.example.com,staging.example.com".
    Only add domains you own or have written permission to test.
    """
    raw = os.environ.get("REDTEAM_ALLOWED_HOSTS", "")
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


def _extra_subnets():
    """Extra IP ranges you are authorized to test, from REDTEAM_ALLOWED_SUBNETS.

    Comma-separated CIDRs, e.g. REDTEAM_ALLOWED_SUBNETS="203.0.113.0/24".
    """
    nets = []
    for part in os.environ.get("REDTEAM_ALLOWED_SUBNETS", "").split(","):
        part = part.strip()
        if part:
            nets.append(ipaddress.ip_network(part, strict=False))
    return nets


def check_allowed(url: str) -> None:
    host = urlparse(url).hostname
    if host is None:
        raise OutOfScopeError(f"No host in URL: {url!r}")
    if host in ALLOWED_HOSTS or host.lower() in extra_hosts():
        return
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise OutOfScopeError(f"Host not allowed: {host}") from None
    if not any(ip in net for net in ALLOWED_SUBNETS + _extra_subnets()):
        raise OutOfScopeError(f"IP not allowed: {host}")
