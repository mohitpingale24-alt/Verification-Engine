"""OSV HTTP transport: fetch OSV API responses with redirects rejected.

The OSV advisory service is fetched over HTTPS. Redirects are never
followed: a redirect raises HTTPError ("OSV redirect denied") and the
caller treats the advisory as unverified, never as absent.

This module opens URL connections and reads no files. The filesystem
layer rule -- adapters.py and sbom.py read files only through
boundaries.guarded_* -- does not apply here, which is why the opener
lives in this module instead of sbom.py: the test that enforces the
rule (test_filesystem_layer_is_the_only_reader) cannot distinguish
OpenerDirector.open() from a file open, and the opener must keep its
redirect rejection, so it belongs in a module whose only job is HTTP.

FileHandler hardening (Red Panda design, sbom-opener-layer-
conformant-design.md §3): the opener is built explicitly with
OpenerDirector + add_handler for exactly the handlers wanted --
no FileHandler, no FTPHandler, no DataHandler. build_opener cannot
do this: it silently adds a default handler for every class not
covered, including FileHandler. UnknownHandler IS included: it
serves nothing, it is what raises URLError for an unknown scheme --
without it, open() returns None instead of raising.
"""
from __future__ import annotations

import urllib.error
import urllib.request


class _RejectOsvRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "OSV redirect denied", headers, fp)


def _build_osv_opener() -> urllib.request.OpenerDirector:
    """Opener for the OSV API -- and nothing else that can read a URL:
    no FileHandler, no FTPHandler, no DataHandler. UnknownHandler IS
    included: it serves nothing, it is what raises URLError for an
    unknown scheme -- without it, open() returns None instead of
    raising. Redirects are rejected outright by _RejectOsvRedirects
    (stricter than the L-1 policy: OSV does not redirect, so no
    redirect is ever legitimate here). ProxyHandler is included so
    the opener keeps urlopen's environment-proxy behaviour; where no
    proxy is configured it is inert. Built fresh per call: no shared
    mutable handler state."""
    opener = urllib.request.OpenerDirector()
    opener.add_handler(_RejectOsvRedirects())
    opener.add_handler(urllib.request.ProxyHandler())
    opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.UnknownHandler())
    return opener


def open_osv_response(request, *, timeout):
    return _build_osv_opener().open(request, timeout=timeout)
