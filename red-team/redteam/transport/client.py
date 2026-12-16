import time
import threading

import httpx

from redteam.transport.allowlist import check_allowed


class RateLimitExceeded(Exception):
    """Raised when the per-run request budget is used up."""


class TransportClient:
    def __init__(self, exercise_run_id, max_requests=500, min_interval=0.05, timeout=10.0):
        self.exercise_run_id = exercise_run_id
        self.max_requests = max_requests
        self.min_interval = min_interval
        self._count = 0
        self._last = 0.0
        self._lock = threading.Lock()
        # follow_redirects=False so a redirect can't escape the allowlist
        self._client = httpx.Client(timeout=timeout, follow_redirects=False)

    def request(self, method, url, headers=None, **kwargs):
        check_allowed(url)  # guardrail first, before anything else
        with self._lock:
            if self._count >= self.max_requests:
                raise RateLimitExceeded("request budget exhausted")
            wait = self.min_interval - (time.monotonic() - self._last)
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()
            self._count += 1
        hdrs = dict(headers or {})
        hdrs["X-Exercise-Run-ID"] = self.exercise_run_id
        return self._client.request(method, url, headers=hdrs, **kwargs)

    def close(self):
        self._client.close()
