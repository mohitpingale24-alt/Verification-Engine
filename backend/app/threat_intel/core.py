"""Core bounded-fetch and freshness helpers for P6 threat intelligence.

Follows the OSV conventions in backend/app/data_collection/sbom.py:
urllib, a hard timeout, bounded attempts with backoff, byte caps, and
fail-closed errors. A failed fetch raises; it never returns partial data
presented as complete. Standard library only.
"""

from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

USER_AGENT = "CloudSentinel-X/4.0 P6-threat-intel"
TIMEOUT_SECONDS = 15
MAX_ATTEMPTS = 3
BACKOFF_SECONDS = (2, 4)
DEFAULT_MAX_BYTES = 5 * 1024 * 1024


class ThreatIntelError(Exception):
    """Base class for threat-intel failures (fetch or schema)."""


class FetchError(ThreatIntelError):
    """The source could not be retrieved (network, timeout, HTTP, size)."""


class SchemaError(ThreatIntelError):
    """The source was retrieved but fails schema validation."""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch_bytes(url: str, *, timeout: int = TIMEOUT_SECONDS,
                max_attempts: int = MAX_ATTEMPTS,
                max_bytes: int = DEFAULT_MAX_BYTES,
                headers: dict | None = None) -> bytes:
    """GET a URL inside the timeout/attempt/size bounds.

    Returns the full body. Raises FetchError on any failure, including a
    non-200 status, a timeout, or a body over max_bytes. Retries only
    transient failures (URLError, TimeoutError, 5xx); a 4xx other than
    429 is raised at once. A 429 raises FetchError("rate_limited") with
    the Retry-After value when the server sends one.
    """
    last_error: Exception | None = None
    merged_headers = {"User-Agent": USER_AGENT}
    private_headers = {}
    for name, value in (headers or {}).items():
        destination = private_headers if name.lower() == "apikey" else merged_headers
        destination[name] = value
    for attempt in range(1, max_attempts + 1):
        try:
            request = urllib.request.Request(url, headers=merged_headers)
            for name, value in private_headers.items():
                request.add_unredirected_header(name, value)
            with urllib.request.urlopen(request, timeout=timeout) as handle:
                body = handle.read(max_bytes + 1)
        except urllib.error.HTTPError as exc:
            # urlopen raises HTTPError for non-200; 429 is rate limiting.
            if exc.code == 429:
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                raise FetchError(
                    f"rate_limited: {url} returned HTTP 429"
                    + (f" (retry after {retry_after}s)" if retry_after else "")) from exc
            raise FetchError(f"{url} returned HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            last_error = exc
            if attempt < max_attempts:
                time.sleep(BACKOFF_SECONDS[attempt - 1])
            continue
        if len(body) > max_bytes:
            raise FetchError(f"{url} body over the {max_bytes}-byte cap")
        if not body:
            raise FetchError(f"{url} returned an empty body")
        return body
    raise FetchError(f"{url} unreachable after {max_attempts} attempts: {last_error}")


def fetch_json(url: str, **kwargs) -> dict:
    """GET a URL and parse the body as a JSON object (never a bare value)."""
    raw = fetch_bytes(url, **kwargs)
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise SchemaError(f"{url} is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise SchemaError(f"{url} returned a JSON {type(parsed).__name__}, not an object")
    return parsed


def fetched_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def freshness(fetched_at_iso: str | None, max_age_seconds: int,
              now: datetime | None = None) -> str:
    """'fresh' | 'stale' | 'unknown' for a cached fetch timestamp.

    fetched_at_iso None (never fetched) is 'unknown'. A timestamp that
    does not parse is 'unknown' too — an unparseable timestamp is not
    evidence of freshness.
    """
    if not fetched_at_iso:
        return "unknown"
    try:
        fetched = datetime.fromisoformat(fetched_at_iso)
    except ValueError:
        return "unknown"
    moment = now or datetime.now(timezone.utc)
    if fetched.tzinfo is None:
        fetched = fetched.replace(tzinfo=timezone.utc)
    age = (moment - fetched).total_seconds()
    if age < 0:
        return "unknown"
    return "fresh" if age <= max_age_seconds else "stale"
