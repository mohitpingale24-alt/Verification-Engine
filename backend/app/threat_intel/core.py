"""Core bounded-fetch and freshness helpers for P6 threat intelligence.

Follows the OSV conventions in backend/app/data_collection/sbom.py:
urllib, a hard timeout, bounded attempts with backoff, byte caps, and
fail-closed errors. A failed fetch raises; it never returns partial data
presented as complete. Standard library only.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import time
import urllib.error
import urllib.request
import zlib
from datetime import datetime, timezone
from urllib.parse import urlsplit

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


_FEED_HOSTS = {
    "www.cisa.gov", "epss.cyentia.com", "epss.empiricalsecurity.com",
    "api.first.org", "raw.githubusercontent.com", "services.nvd.nist.gov",
    "cveawg.mitre.org", "api.osv.dev", "ndownloader.figshare.com",
    "api.github.com",
}


def _feed_url(url):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.netloc not in _FEED_HOSTS or parsed.fragment:
        raise FetchError("Threat intelligence feed location is not authorized")
    return parsed


class _FeedRedirects(urllib.request.HTTPRedirectHandler):
    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        original, target = _feed_url(req.full_url), _feed_url(newurl)
        epss_relocation = (
            original.netloc == "epss.cyentia.com"
            and original.path == "/epss_scores-current.csv.gz"
            and target.netloc == "epss.empiricalsecurity.com"
            and target.path == "/epss_scores-current.csv.gz"
            and not target.query
        )
        if target.netloc != original.netloc and not epss_relocation:
            raise FetchError("Threat intelligence cross-origin redirect was refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_feed_opener() -> urllib.request.OpenerDirector:
    """Opener for threat-intel feeds — and nothing else that can read a URL:
    no FileHandler, no FTPHandler, no DataHandler. UnknownHandler IS
    included: it serves nothing, it is what raises URLError for an unknown
    scheme — without it, open() returns None instead of raising.
    ProxyHandler is included so the opener keeps urlopen's
    environment-proxy behaviour; where no proxy is configured it is
    inert. Built fresh per call: no shared mutable handler state.
    (Same layer-conformant form as data_collection.osv_http.)"""
    opener = urllib.request.OpenerDirector()
    opener.add_handler(_FeedRedirects())
    opener.add_handler(urllib.request.ProxyHandler())
    opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.UnknownHandler())
    return opener


def open_feed(request, *, timeout):
    _feed_url(request.full_url)
    return _build_feed_opener().open(request, timeout=timeout)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decompress_capped(data: bytes, *, max_bytes: int) -> bytes:
    """Gunzip `data`, aborting the moment the output passes `max_bytes`.

    Streams through a gzip decompressobj in 64 KB input chunks with a
    running total (the output of each decompress call is bounded by
    the remaining headroom, so the worst allocation is max_bytes +
    one chunk, never the bomb's full expansion). Raises SchemaError
    naming the cap and the bytes seen — before returning anything, so
    partial output is always discarded. A truncated stream raises
    EOFError (as gzip.decompress does), never returns partial output.
    Corrupt input raises OSError from the decompressobj, as before
    (zlib.error is translated to gzip.BadGzipFile, an OSError, so the
    callers' existing except clauses cover it unchanged).
    No default for max_bytes: each caller passes its module's cap
    explicitly. Returns bytes; callers keep their own .decode().

    Merged 2026-12-08 (Hold 15, B5) into the live core.py, which
    already carries its own redirect policy (open_feed). Only this
    helper was added; the live policy is untouched.
    """
    obj = zlib.decompressobj(31)  # 31 = gzip wrapper around deflate
    parts: list[bytes] = []
    total = 0

    def _decompress(pending: bytes) -> bytes:
        try:
            return obj.decompress(pending, max_bytes - total + 1)
        except zlib.error as exc:
            raise gzip.BadGzipFile(f"invalid gzip data: {exc}") from exc

    def _take(piece: bytes) -> None:
        nonlocal total
        total += len(piece)
        if total > max_bytes:
            raise SchemaError(
                f"decompressed data over the {max_bytes}-byte cap "
                f"({total} bytes seen)")
        parts.append(piece)

    offset = 0
    while offset < len(data):
        chunk = data[offset:offset + 65536]
        offset += len(chunk)
        pending = chunk
        while True:
            piece = _decompress(pending)
            pending = obj.unconsumed_tail
            _take(piece)
            if obj.eof or not pending:
                break
        if obj.eof:
            break
    while not obj.eof:
        piece = _decompress(b"")
        if not piece:
            break
        _take(piece)
    try:
        _take(obj.flush())
    except zlib.error as exc:
        raise gzip.BadGzipFile(f"invalid gzip data: {exc}") from exc
    if not obj.eof:
        raise EOFError("truncated gzip stream: end of stream not reached")
    if obj.unused_data:
        # Trailing bytes after the gzip member (gzip.decompress rejects
        # these too): fail closed rather than silently ignoring them.
        raise OSError("trailing data after the gzip stream")
    return b"".join(parts)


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
            with open_feed(request, timeout=timeout) as handle:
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
