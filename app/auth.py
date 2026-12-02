import hmac

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .config import load_tokens

_bearer = HTTPBearer(auto_error=False)


def identify(creds: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> str:
    """Return the service-account name (grc / red / blue) or raise 401."""
    if creds is None:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Missing bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    presented = creds.credentials.encode()
    for name, token in load_tokens().items():
        if hmac.compare_digest(presented, token.encode()):
            return name
    raise HTTPException(
        status.HTTP_401_UNAUTHORIZED,
        "Invalid bearer token",
        headers={"WWW-Authenticate": "Bearer"},
    )


def require_grc(service: str = Depends(identify)) -> str:
    """Only the GRC service account may change the register."""
    if service != "grc":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only GRC can modify the register")
    return service


def require_ciso(service: str = Depends(identify)) -> str:
    """fix #4: sign-off requires a SEPARATE 'ciso' token -- a plain 'grc'
    token can no longer approve a treatment on its own."""
    if service != "ciso":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only the CISO account can sign off treatments")
    return service


def require_service(*allowed: str):
    """Dependency factory: only the named service accounts may call the endpoint."""

    def _dep(service: str = Depends(identify)) -> str:
        if service not in allowed:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                f"Service '{service}' is not allowed here (allowed: {', '.join(allowed)})",
            )
        return service

    return _dep
