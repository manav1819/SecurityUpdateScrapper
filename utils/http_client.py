"""
Shared HTTP utilities.

Provides a single `get()` wrapper around requests that:
  - sends a polite User-Agent
  - honours per-host rate limits
  - retries transient failures with exponential back-off
  - returns (response | None) so callers never crash on network errors
"""

import logging
import time
from typing import Optional, Dict, Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

import config

logger = logging.getLogger(__name__)

# ── per-host timestamp tracking for rate limiting ──
_last_request_time: Dict[str, float] = {}


def _rate_limit(url: str) -> None:
    """Sleep if we've hit the same host too recently."""
    from urllib.parse import urlparse
    host = urlparse(url).netloc
    now = time.time()
    last = _last_request_time.get(host, 0.0)
    wait = config.RATE_LIMIT_SECONDS - (now - last)
    if wait > 0:
        logger.debug("Rate-limiting %s for %.1f s", host, wait)
        time.sleep(wait)
    _last_request_time[host] = time.time()


def _build_session() -> requests.Session:
    """Build a requests Session with retry logic on 5xx and connection errors."""
    session = requests.Session()
    retries = Retry(
        total=3,
        backoff_factor=2,          # 0 s, 2 s, 4 s between retries
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET"],
    )
    adapter = HTTPAdapter(max_retries=retries)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers.update({
        "User-Agent": config.USER_AGENT,
        "Accept": "application/json, application/xml, text/xml, */*",
    })
    return session


# Module-level session (reused for connection pooling)
_session = _build_session()


def get(url: str, params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: int = config.REQUEST_TIMEOUT) -> Optional[requests.Response]:
    """
    Perform a rate-limited GET request.

    Returns the Response on success, or None on any error.
    Callers should check `response is not None` before using the result.
    """
    _rate_limit(url)
    try:
        resp = _session.get(url, params=params, headers=headers, timeout=timeout)
        resp.raise_for_status()
        return resp
    except requests.RequestException as exc:
        logger.error("HTTP GET failed for %s: %s", url, exc)
        return None
