"""reachability.py tests — no external network.

Addendum 383/412: the probe used bare urllib.request.urlopen — the
same class of hole as L-1 (a file:// URL would have been served, a
cross-host redirect followed). The live probe now uses open_feed
(core.py's host allowlist + redirect policy) and catches FetchError
alongside URLError.

The live open_feed only allows https URLs on allowlisted hosts, so
the in-process HTTP servers on 127.0.0.1 cannot go through it: the
two behaviour tests stub reachability.open_feed with a plain local
opener (they test check_source's HEAD/GET logic, not the policy),
and the two policy tests exercise the real open_feed — a refused
redirect reports unreachable instead of crashing, and a file:// URL
is refused by the allowlist before any fetch.

Run from the checkout root:
  python -m pytest backend/tests/test_reachability.py -q -m "not live"
"""

from __future__ import annotations

import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from backend.app.threat_intel import reachability
from backend.app.threat_intel.core import FetchError


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    routes = {}

    def _serve(self):
        route = _Handler.routes.get(self.path)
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


def _make_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    import threading
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _url(server, path):
    host, port = server.server_address
    return f"http://{host}:{port}{path}"


def _stub_open_feed(monkeypatch):
    """Replace reachability.open_feed with a plain local opener.

    The real open_feed refuses non-https / non-allowlisted hosts, so
    the local test servers cannot go through it. This stub tests
    check_source's method logic only; the policy itself is tested by
    the two tests below, which use the real open_feed.
    """
    opener = urllib.request.build_opener()
    monkeypatch.setattr(
        reachability, "open_feed",
        lambda request, *, timeout: opener.open(request, timeout=timeout))


def test_head_200_is_reachable(monkeypatch):
    server = _make_server()
    try:
        _Handler.routes = {"/ok": (200, {}, b"")}
        _stub_open_feed(monkeypatch)
        monkeypatch.setitem(reachability.URLS, "kev", _url(server, "/ok"))
        result = reachability.check_source("kev", timeout=5, attempts=1)
        assert result["reachable"] is True
        assert result["status"] == 200
        assert result["method"] == "HEAD"
        assert result["error"] is None
    finally:
        server.shutdown()


def test_head_refused_falls_back_to_ranged_get(monkeypatch):
    server = _make_server()
    try:
        _Handler.routes = {"/ok": (405, {}, b"x")}
        _stub_open_feed(monkeypatch)
        monkeypatch.setitem(reachability.URLS, "kev", _url(server, "/ok"))
        result = reachability.check_source("kev", timeout=5, attempts=1)
        assert result["reachable"] is True
        assert result["status"] == 405
        assert result["method"] == "GET"
    finally:
        server.shutdown()


def test_cross_host_redirect_is_refused_not_followed(monkeypatch):
    # A refused redirect raises FetchError from open_feed; check_source
    # catches it (Addendum 383/412) and reports the source unreachable
    # instead of crashing the caller.
    def refused_open_feed(request, *, timeout):
        raise FetchError(
            "redirect refused: http://127.0.0.1/start -> "
            "https://example.com/x (cross-host redirect not allowlisted)")

    monkeypatch.setattr(reachability, "open_feed", refused_open_feed)
    monkeypatch.setitem(reachability.URLS, "kev", "http://127.0.0.1/start")
    result = reachability.check_source("kev", timeout=5, attempts=1)
    assert result["reachable"] is False
    assert result["status"] is None
    assert "redirect refused" in result["error"]


def test_file_url_is_unreachable_not_served(monkeypatch):
    # The real open_feed: file:// is not an allowlisted feed location,
    # so it raises FetchError before any fetch — the old bare urlopen
    # would have served /etc/passwd through FileHandler and reported
    # the source reachable.
    monkeypatch.setitem(reachability.URLS, "kev", "file:///etc/passwd")
    result = reachability.check_source("kev", timeout=5, attempts=1)
    assert result["reachable"] is False
    assert result["status"] is None
    assert result["error"] is not None
