"""
A3 — GRC integration service. The ONLY module that talks to GRC.

  GET  /api/v1/assets/profile[/{id}]   asset register (cached per exercise)
  POST /api/v1/findings                 serialized Finding -> IngestResult

Response handling matches GRC's real ingest rules (grc/app/ingest.py), which
differ from the planning doc in two places:
  201 accepted (new, or a higher version)   200 duplicate_ignored
  202 quarantined (asset not in register)   409 stale version, stored state kept
  401 bad token   403 wrong service account   422 payload failed validation

Idempotency: a local ledger keyed by finding_id remembers the version and
timestamp last sent. An unchanged finding is never re-posted; a changed one
goes out as version + 1. The timestamp is reused for an unchanged resend,
because a new timestamp at the same version is "different content" to GRC
and would be refused as stale (409).

Retest (V5): re-run the stored PoC; if the weakness is gone, repost the same
finding_id at version + 1 with exploit_status "disproved" (GRC's convention,
grc/app/compliance.py). GRC keeps every version in its ingest log, and the
ledger keeps a local history, so nothing is erased.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable, Optional

import httpx
from jsonschema import Draft202012Validator

from redteam.report.finding import Finding
from redteam.report.json_exporter import to_grc_json, utc_now_iso

DEFAULT_BASE_URL = "http://127.0.0.1:8000"
_SCHEMA_PATH = Path(__file__).resolve().parents[2] / "contracts" / "schemas" / "finding.schema.json"
_RETRY_STATUSES = {429, 500, 502, 503, 504}


# ----------------------------------------------------------------- errors

class GRCError(Exception):
    """Base for every GRC client failure."""


class GRCAuthError(GRCError):
    """401 (bad/missing token) or 403 (not the red service account). Not retried."""


class SchemaRejectedError(GRCError):
    """Payload failed validation (locally before sending, or GRC's 422). Not retried."""


class StaleVersionError(GRCError):
    """409: GRC holds an equal/newer version with different content. Not retried."""


class UnknownAssetError(GRCError):
    """Refused locally: target_asset is not in the profile we fetched from GRC."""


class GRCUnavailableError(GRCError):
    """Network errors / 5xx / 429 persisted through every retry."""


class RetestInconclusiveError(GRCError):
    """The re-run errored or didn't say confirmed true/false. Nothing posted."""


# ----------------------------------------------------------------- results

@dataclass
class PostResult:
    status: str                 # accepted | duplicate_ignored | quarantined | skipped
    finding_id: str
    version: int
    http_status: Optional[int] = None   # None when skipped (nothing was sent)
    reason: Optional[str] = None

    @property
    def stored(self) -> bool:
        """True when GRC holds this version in its register."""
        return self.status in {"accepted", "duplicate_ignored", "skipped"}


@dataclass
class RetestResult:
    still_vulnerable: bool
    post: PostResult
    rerun_result: dict = field(default_factory=dict)


# ----------------------------------------------------------------- client

class GRCClient:
    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        token: str = "",
        *,
        http: Optional[httpx.Client] = None,
        timeout: float = 10.0,
        max_retries: int = 3,
        backoff: float = 0.5,
        sleep: Callable[[float], None] = time.sleep,
        ledger_path: Optional[Path] = None,
    ):
        if not token:
            raise ValueError("GRC red service-account token is required")
        self._owns_http = http is None
        self._http = http or httpx.Client(base_url=base_url, timeout=timeout)
        self._headers = {"Authorization": f"Bearer {token}"}
        self._max_retries = max_retries
        self._backoff = backoff
        self._sleep = sleep
        self._validator = Draft202012Validator(json.loads(_SCHEMA_PATH.read_text()))
        self._ledger_path = Path(ledger_path) if ledger_path else None
        self.profiles: dict[str, dict] = {}
        self.ledger: dict[str, dict] = self._load_ledger()

    @classmethod
    def from_env(cls, **kwargs) -> "GRCClient":
        """GRC_BASE_URL (default http://127.0.0.1:8000) and GRC_RED_TOKEN."""
        return cls(
            base_url=os.getenv("GRC_BASE_URL", DEFAULT_BASE_URL),
            token=os.getenv("GRC_RED_TOKEN", ""),
            **kwargs,
        )

    # ------------------------------------------------------------ assets

    def fetch_profiles(self) -> dict[str, dict]:
        """Poll once at exercise start; the register only changes between runs."""
        resp = self._request("GET", "/api/v1/assets/profile")
        self.profiles = {p["asset_id"]: p for p in resp.json()}
        return self.profiles

    def get_profile(self, asset_id: str) -> Optional[dict]:
        """Cached profile, or fetch one. None if GRC says it isn't registered."""
        if asset_id in self.profiles:
            return self.profiles[asset_id]
        try:
            resp = self._request("GET", f"/api/v1/assets/profile/{asset_id}")
        except _NotFound:
            return None
        self.profiles[asset_id] = resp.json()
        return self.profiles[asset_id]

    # ------------------------------------------------------------ findings

    def post_finding(self, finding: Finding) -> PostResult:
        if not self.profiles:
            self.fetch_profiles()
        if finding.target_asset not in self.profiles:
            raise UnknownAssetError(
                f"{finding.target_asset} is not in the GRC asset register; "
                "only post assets returned by the profile API"
            )

        content_hash = _content_hash(finding)
        entry = self.ledger.get(finding.finding_id)

        if entry and entry["sent"]["hash"] == content_hash:
            if entry["stored"]:
                return PostResult("skipped", finding.finding_id, entry["sent"]["version"])
            # Same content, previous attempt didn't land: resend identically.
            version, timestamp = entry["sent"]["version"], entry["sent"]["timestamp"]
        else:
            last_stored = entry["stored_version"] if entry else None
            version, timestamp = (last_stored or 0) + 1, utc_now_iso()

        payload = to_grc_json(finding, version=version, timestamp=timestamp)
        errors = sorted(self._validator.iter_errors(payload), key=lambda e: list(e.path))
        if errors:
            raise SchemaRejectedError(
                "; ".join(f"{'.'.join(map(str, e.path)) or 'finding'}: {e.message}" for e in errors)
            )

        # Record the attempt before sending, so a crash mid-request resends
        # the identical payload rather than minting a new version.
        entry = self._record_attempt(finding, content_hash, version, timestamp)
        try:
            resp = self._request("POST", "/api/v1/findings", json=payload)
        except StaleVersionError:
            self._append_history(entry, version, finding.exploit_status, None, "rejected_stale")
            raise

        body = resp.json()
        result = PostResult(
            status=body["status"],
            finding_id=finding.finding_id,
            version=body.get("version") or version,
            http_status=resp.status_code,
            reason=body.get("reason"),
        )
        if result.stored:
            entry["stored"] = True
            entry["stored_version"] = version
        self._append_history(entry, version, finding.exploit_status, resp.status_code, result.status)
        return result

    def retest(self, finding_id: str, rerun: Callable[[dict], dict]) -> RetestResult:
        """
        Re-run a stored finding's PoC after remediation. `rerun` is Track B's
        replay: it takes the verified_poc and returns a check result with a
        boolean "confirmed". Still vulnerable -> nothing new to post (status
        unchanged). Fixed -> repost as "disproved" at version + 1.
        """
        entry = self.ledger.get(finding_id)
        if not entry or not entry["stored"]:
            raise GRCError(f"{finding_id} has no stored version in GRC to retest")
        original = Finding(**entry["finding"])
        if original.exploit_status != "confirmed":
            raise GRCError(f"{finding_id} is {original.exploit_status!r}; only confirmed findings are retested")

        rerun_result = rerun(original.verified_poc)
        # Only a definite answer counts. A timeout or error is not proof the
        # weakness is fixed, so nothing is posted (it would read as "disproved").
        if not isinstance(rerun_result, dict) or not isinstance(rerun_result.get("confirmed"), bool):
            raise RetestInconclusiveError(
                f"{finding_id}: retest gave no definite result ({rerun_result!r:.200}); nothing posted"
            )
        still_vulnerable = rerun_result["confirmed"]
        if still_vulnerable:
            post = PostResult("skipped", finding_id, entry["stored_version"],
                              reason="retest still confirms the weakness; status unchanged")
        else:
            # Keep the original PoC so the fix can be re-checked later.
            post = self.post_finding(replace(original, exploit_status="disproved"))
        entry = self.ledger[finding_id]
        entry["history"].append({
            "event": "retest", "at": utc_now_iso(),
            "still_vulnerable": still_vulnerable, "version": post.version,
        })
        self._save_ledger()
        return RetestResult(still_vulnerable, post, rerun_result)

    def history(self, finding_id: str) -> list[dict]:
        return list(self.ledger.get(finding_id, {}).get("history", []))

    def close(self) -> None:
        if self._owns_http:  # never close a client the caller handed us
            self._http.close()

    # ------------------------------------------------------------ http

    def _request(self, method: str, path: str, **kwargs) -> httpx.Response:
        last_error = ""
        for attempt in range(self._max_retries + 1):
            if attempt:
                self._sleep(self._backoff * 2 ** (attempt - 1))
            try:
                resp = self._http.request(method, path, headers=self._headers, **kwargs)
            except httpx.TransportError as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                continue
            if resp.status_code in _RETRY_STATUSES:
                last_error = f"HTTP {resp.status_code}"
                continue
            return _check(resp)
        raise GRCUnavailableError(
            f"{method} {path} failed after {self._max_retries + 1} attempts ({last_error})"
        )

    # ------------------------------------------------------------ ledger

    def _record_attempt(self, finding: Finding, content_hash: str, version: int, timestamp: str) -> dict:
        entry = self.ledger.setdefault(finding.finding_id, {
            "stored": False, "stored_version": None, "history": [],
        })
        if entry.get("sent", {}).get("hash") != content_hash:
            entry["stored"] = False  # new content: not stored until GRC says so
        entry["sent"] = {"version": version, "timestamp": timestamp, "hash": content_hash}
        entry["finding"] = finding.to_dict()
        self._save_ledger()
        return entry

    def _append_history(self, entry, version, exploit_status, http_status, outcome) -> None:
        entry["history"].append({
            "event": "post", "at": utc_now_iso(), "version": version,
            "exploit_status": exploit_status, "http_status": http_status, "outcome": outcome,
        })
        self._save_ledger()

    def _load_ledger(self) -> dict:
        if self._ledger_path and self._ledger_path.exists():
            return json.loads(self._ledger_path.read_text())
        return {}

    def _save_ledger(self) -> None:
        if self._ledger_path:
            self._ledger_path.parent.mkdir(parents=True, exist_ok=True)
            self._ledger_path.write_text(json.dumps(self.ledger, indent=2))


# ----------------------------------------------------------------- helpers

class _NotFound(GRCError):
    pass


def _check(resp: httpx.Response) -> httpx.Response:
    code = resp.status_code
    if code in (401, 403):
        raise GRCAuthError(f"HTTP {code}: {_detail(resp)}")
    if code == 404:
        raise _NotFound(_detail(resp))
    if code == 409:
        raise StaleVersionError(_detail(resp))
    if code == 422:
        raise SchemaRejectedError(f"GRC rejected the payload: {_detail(resp)}")
    if code >= 400:
        raise GRCError(f"HTTP {code}: {_detail(resp)}")
    return resp


def _detail(resp: httpx.Response) -> str:
    try:
        return str(resp.json().get("detail", resp.text))
    except ValueError:
        return resp.text


def _content_hash(finding: Finding) -> str:
    """Hash of what the finding says, ignoring version + timestamp."""
    return hashlib.sha256(json.dumps(finding.to_dict(), sort_keys=True).encode()).hexdigest()
