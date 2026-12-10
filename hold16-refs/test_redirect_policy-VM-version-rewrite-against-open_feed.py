"""L-1 redirect-policy tests — no external network.

Policy unit tests call redirect_allowed() directly (no sockets).
Integration tests use two in-process stdlib HTTP servers on 127.0.0.1
(they run on http, so the opener is built with scheme="http" — the
production callers always use the default "https").

Run: python -m pytest tests/test_redirect_policy.py -q -m "not live"
"""

from __future__ import annotations

import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from threat_intel.core import (FetchError, build_restricted_opener,  # noqa: E402
                               fetch_bytes, redirect_allowed)

EPSS_FROM = "https://epss.cyentia.com/epss_scores-current.csv.gz"
EPSS_GOOD = "https://files.empiricalsecurity.com/epss_scores-2026-12-07.csv.gz"
EPSS_BAD_PATH = "https://files.empiricalsecurity.com/epss_scores-current.csv.gz"
EPSS_BAD_HOST = "https://evil.example.com/epss_scores-2026-12-07.csv.gz"


# ---------------------------------------------------------------- policy unit tests

@pytest.mark.parametrize("from_url,to_url,expected", [
    ("https://a.example/x", "https://a.example/y", True),
    ("https://a.example:443/x", "https://a.example/y", True),  # 443 == default
    ("https://a.example/x", "https://a.example:8443/y", False),  # port is origin
    ("https://a.example/x", "https://b.example/x", False),
    ("https://a.example/x", "http://a.example/x", False),  # downgrade
    ("https://a.example/x", "file:///etc/passwd", False),
    ("https://a.example/x", "ftp://a.example/x", False),
    ("https://a.example/x", "data:text/plain,hi", False),
    (EPSS_FROM, EPSS_GOOD, True),
    (EPSS_FROM, EPSS_BAD_PATH, False),  # allowlisted host, wrong path
    (EPSS_FROM, EPSS_BAD_HOST, False),  # right path, wrong host
    ("https://ndownloader.figshare.com/files/58057744",
     "https://s3.ap-southeast-2.amazonaws.com/figshare-data-uofa/58057744/gml.tar.gz"
     "?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=10", True),
    ("https://ndownloader.figshare.com/files/58057744",
     "https://s3.ap-southeast-2.amazonaws.com/figshare-data-uofa/58057744/other.tar.gz", False),
    ("https://ndownloader.figshare.com/files/58057744",
     "https://s3.us-east-1.amazonaws.com/figshare-data-uofa/58057744/gml.tar.gz", False),
])
def test_redirect_allowed_cases(from_url, to_url, expected):
    allowed, reason = redirect_allowed(from_url, to_url)
    assert allowed is expected, f"{from_url} -> {to_url}: {reason}"
    if not expected:
        assert reason in ("non-https scheme",
                          "cross-host redirect not allowlisted",
                          "redirect target does not match the allowlisted pattern",
                          "too many redirects")


def test_redirect_allowed_reasons_are_exact():
    _, reason = redirect_allowed("https://a.example/x", "http://a.example/x")
    assert reason == "non-https scheme"
    _, reason = redirect_allowed("https://a.example/x", "file:///etc/passwd")
    assert reason == "non-https scheme"
    _, reason = redirect_allowed("https://a.example/x", "https://b.example/x")
    assert reason == "cross-host redirect not allowlisted"
    _, reason = redirect_allowed(EPSS_FROM, EPSS_BAD_PATH)
    assert reason == "redirect target does not match the allowlisted pattern"
    _, reason = redirect_allowed("https://a.example/x", "https://a.example/y", hops=3)
    assert reason == "too many redirects"
    allowed, _ = redirect_allowed("https://a.example/x", "https://a.example/y", hops=2)
    assert allowed is True  # the third hop is still allowed


def test_redirect_allowed_relative_target_resolved_by_caller():
    # The handler resolves relative Locations with urljoin before
    # calling the policy; the pure function itself takes absolute URLs.
    allowed, _ = redirect_allowed("https://a.example/x", "https://a.example/y")
    assert allowed is True


# ---------------------------------------------------------------- local servers

def _make_server(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


class _CountingHandler(BaseHTTPRequestHandler):
    """Serves what the class attributes say; counts every request."""
    routes = {}
    hits: list = []
    protocol_version = "HTTP/1.1"

    def _serve(self):
        _CountingHandler.hits.append((self.path, self.headers.get("Host")))
        route = _CountingHandler.routes.get(self.path)
        if route is None:
            body = b"not found"
            self.send_response(404)
        else:
            status, headers, body = route
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = _serve
    do_HEAD = _serve

    def log_message(self, *args):
        pass


@pytest.fixture()
def servers():
    _CountingHandler.hits = []
    _CountingHandler.routes = {}
    a = _make_server(_CountingHandler)
    b = _make_server(_CountingHandler)
    yield a, b
    a.shutdown()
    b.shutdown()


def _url(server, path):
    host, port = server.server_address
    return f"http://{host}:{port}{path}"


def test_same_host_redirect_followed_and_logged(servers, caplog):
    a, _b = servers
    _CountingHandler.routes = {
        "/start": (301, {"Location": "/end"}, b""),
        "/end": (200, {}, b"hello"),
    }
    with caplog.at_level(logging.INFO, logger="threat_intel.core"):
        # fetch_bytes builds its own opener (default https scheme), so
        # the http test goes through the opener factory directly.
        opener = build_restricted_opener(scheme="http")
        with opener.open(_url(a, "/start"), timeout=5) as handle:
            body = handle.read()
    assert body == b"hello"
    assert any("redirect followed:" in r.getMessage()
               and "/start -> " in r.getMessage()
               and "(HTTP 301)" in r.getMessage()
               for r in caplog.records)


def test_cross_host_redirect_refused_without_retry(servers, caplog):
    a, b = servers
    target = _url(b, "/end")
    # Requested as localhost, redirected to 127.0.0.1: a different host
    # string on the same machine.
    _CountingHandler.routes = {
        "/start": (301, {"Location": target}, b""),
        "/end": (200, {}, b"must-not-be-read"),
    }
    before = len(_CountingHandler.hits)
    opener = build_restricted_opener(scheme="http")
    with caplog.at_level(logging.WARNING, logger="threat_intel.core"):
        with pytest.raises(FetchError) as excinfo:
            opener.open("http://localhost:%d/start" % a.server_address[1],
                        timeout=5)
    message = str(excinfo.value)
    assert message.startswith("redirect refused: ")
    assert "http://localhost:" in message and target in message
    assert "cross-host redirect not allowlisted" in message
    assert any("redirect refused:" in r.getMessage() for r in caplog.records)
    # The second server saw zero requests: the refusal is immediate.
    assert not [h for h in _CountingHandler.hits[before:]
                if h[0] == "/end"]


def test_file_redirect_refused(servers):
    a, _b = servers
    _CountingHandler.routes = {
        "/start": (301, {"Location": "file:///etc/passwd"}, b""),
    }
    opener = build_restricted_opener(scheme="http")
    with pytest.raises(FetchError) as excinfo:
        opener.open(_url(a, "/start"), timeout=5)
    message = str(excinfo.value)
    assert "redirect refused:" in message
    assert "file:///etc/passwd" in message
    assert "non-http scheme" in message


def test_redirect_chain_cap(servers):
    a, _b = servers
    _CountingHandler.routes = {
        "/0": (301, {"Location": "/1"}, b""),
        "/1": (301, {"Location": "/2"}, b""),
        "/2": (301, {"Location": "/3"}, b""),
        "/3": (301, {"Location": "/end"}, b""),
        "/end": (200, {}, b"too-far"),
    }
    opener = build_restricted_opener(scheme="http")
    with pytest.raises(FetchError) as excinfo:
        opener.open(_url(a, "/0"), timeout=5)
    assert "too many redirects" in str(excinfo.value)


def test_fetch_bytes_refused_redirect_is_not_retried(servers):
    # fetch_bytes retries transient failures 3 times; a refused
    # redirect must surface at once. The local server is http, so the
    # redirect is refused for scheme — and /start must be hit exactly
    # once, proving fetch_bytes did not retry the refusal.
    a, _b = servers
    _CountingHandler.routes = {
        "/start": (301, {"Location": "/end"}, b""),
        "/end": (200, {}, b"must-not-be-read"),
    }
    before = len(_CountingHandler.hits)
    with pytest.raises(FetchError) as excinfo:
        fetch_bytes(_url(a, "/start"), timeout=5)
    assert "redirect refused:" in str(excinfo.value)
    assert "non-https scheme" in str(excinfo.value)
    starts = [h for h in _CountingHandler.hits[before:] if h[0] == "/start"]
    assert len(starts) == 1
    assert not [h for h in _CountingHandler.hits[before:] if h[0] == "/end"]


# ---------------------------------------------------------------- opener construction
# Regression test for the build_opener defect (2026-12-08):
# build_opener adds a default handler for every class not covered by
# the passed handlers, so the first form of build_restricted_opener
# silently contained FileHandler, FTPHandler, UnknownHandler and
# DataHandler despite its docstring claiming otherwise. These tests
# would have caught it: they assert on the built opener itself, not
# on the redirect policy (which the tests above already prove).

def test_restricted_opener_has_no_file_ftp_or_data_handlers():
    opener = build_restricted_opener()
    kinds = {type(h).__name__ for h in opener.handlers}
    assert "FileHandler" not in kinds
    assert "FTPHandler" not in kinds
    assert "DataHandler" not in kinds
    # UnknownHandler IS present on purpose: it serves nothing, it is
    # the handler that raises URLError for an unknown scheme. Without
    # it, OpenerDirector.open returns None instead of raising (bare
    # OpenerDirector returns None for file:// — verified empirically).
    assert "UnknownHandler" in kinds
    assert "RestrictedRedirectHandler" in kinds
    assert "HTTPHandler" in kinds
    assert "HTTPSHandler" in kinds
    assert "ProxyHandler" in kinds
    assert "HTTPDefaultErrorHandler" in kinds
    assert "HTTPErrorProcessor" in kinds


def test_restricted_opener_refuses_file_ftp_and_data_urls_directly():
    # No handler in the opener can serve these schemes, so the open
    # must fail closed — never return bytes. (With the old
    # build_opener form, the file:// open returned the file.)
    import urllib.error

    opener = build_restricted_opener()
    for url in ("file:///etc/passwd", "ftp://example.com/x",
                "data:text/plain,hi"):
        with pytest.raises(urllib.error.URLError):
            opener.open(url, timeout=5)
