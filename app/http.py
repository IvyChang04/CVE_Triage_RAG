"""Small HTTP helper with retry/backoff. Shared by KEV and NVD fetchers.

Retries 403/429/5xx with exponential backoff, per the project rules.
"""
from __future__ import annotations

import time
from typing import Optional

import requests

RETRY_STATUS = {403, 429, 500, 502, 503, 504}
# Generic client name. Never put the user's identity/email in the User-Agent.
DEFAULT_UA = "cve-triage-rag/0.1 (defensive security research)"


def get_with_retry(
    url: str,
    *,
    headers: Optional[dict] = None,
    params: Optional[dict] = None,
    timeout: float = 30.0,
    max_retries: int = 5,
    backoff: float = 1.0,
) -> requests.Response:
    """GET with exponential backoff on 403/429/5xx and transport errors.

    Raises the last error if all attempts fail. On a non-retryable 4xx it raises
    immediately via raise_for_status().
    """
    hdrs = {"User-Agent": DEFAULT_UA, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)

    last_exc: Optional[Exception] = None
    for attempt in range(max_retries):
        resp: Optional[requests.Response] = None
        try:
            resp = requests.get(url, headers=hdrs, params=params, timeout=timeout)
        except requests.RequestException as exc:
            last_exc = exc

        if resp is not None:
            if resp.status_code not in RETRY_STATUS:
                resp.raise_for_status()  # ok, or raise on a non-retryable 4xx
                return resp
            last_exc = requests.HTTPError(
                f"{resp.status_code} from {url}", response=resp
            )

        if attempt < max_retries - 1:
            time.sleep(backoff * (2 ** attempt))

    assert last_exc is not None
    raise last_exc
