"""Step 1 (c) — V1 / RemoteDisconnected contract (LOW).

The r4 verdict sentence on this residual was wrong: it claimed
except-ConnectionError handlers do NOT catch RemoteDisconnected. In
fact http.client.RemoteDisconnected subclasses builtin ConnectionError
(RemoteDisconnected -> ConnectionResetError -> OSError ->
ConnectionError), so the handlers DID catch it and behaviour was safe.
The residual was only the unwrapped-type contract violation: the
docstrings of _osv_vuln_detail / osv_query promise "any failure is a
ConnectionError", and a RemoteDisconnected raised by handle.read()
(a dropped connection mid-response — URLError wrapping happens only
inside urlopen() itself) escaped unconverted. The fix names
http.client.RemoteDisconnected in both except tuples.

These tests prove the conversion with an exact-type assertion
(`type(exc) is ConnectionError` — isinstance would pass even unfixed,
because RemoteDisconnected IS a ConnectionError) and prove
refresh_advisories still falls back to cache on that path.
"""
import http.client

import pytest

from backend.app.data_collection import sbom as sbom_module
from backend.app.data_collection.service import refresh_advisories
from backend.tests.gate_helpers import sign_in, workspace
from backend.tests.test_data_collection_g2_osv_correctness import (
    REQUESTS,
    detail_fetcher_factory,
    minimal_batch,
)


class _DisconnectingHandle:
    """urlopen stand-in whose read() drops the connection mid-response."""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, *args):
        raise http.client.RemoteDisconnected("Connection closed by OSV mid-response")


def _drop_connection(request, timeout=None):
    return _DisconnectingHandle()


def test_osv_query_converts_remote_disconnected_to_connection_error(monkeypatch):
    monkeypatch.setattr(sbom_module, "_open_osv_response", _drop_connection)
    with pytest.raises(ConnectionError) as excinfo:
        sbom_module.osv_query([REQUESTS])
    # Exact type: the documented contract is that the OSV layer raises
    # ConnectionError itself — a raw RemoteDisconnected (a subclass)
    # escaping would also satisfy isinstance, so only the exact type
    # proves the conversion.
    assert type(excinfo.value) is ConnectionError
    assert "OSV advisory service unreachable" in str(excinfo.value)


def test_osv_vuln_detail_converts_remote_disconnected_to_connection_error(monkeypatch):
    monkeypatch.setattr(sbom_module, "_open_osv_response", _drop_connection)
    with pytest.raises(ConnectionError) as excinfo:
        sbom_module._osv_vuln_detail("GHSA-9hjg-9r4m-mvj7")
    assert type(excinfo.value) is ConnectionError
    assert "GHSA-9hjg-9r4m-mvj7" in str(excinfo.value)


def test_refresh_advisories_falls_back_to_cache_on_remote_disconnected(workspace, monkeypatch):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    # Seed the advisory cache with a live-shape stubbed fetch.
    findings, _fetched_at, stale = refresh_advisories(
        app.state.session_factory, [REQUESTS],
        fetcher=lambda payload: minimal_batch(["GHSA-9hjg-9r4m-mvj7"]),
        detail_fetcher=detail_fetcher_factory())
    assert stale is False
    assert [f["advisory_id"] for f in findings] == ["GHSA-9hjg-9r4m-mvj7"]
    # Now the network drops mid-response on the real urlopen path.
    monkeypatch.setattr(sbom_module, "_open_osv_response", _drop_connection)
    cached, _fetched_at, stale = refresh_advisories(
        app.state.session_factory, [REQUESTS],
        detail_fetcher=detail_fetcher_factory())
    assert [f["advisory_id"] for f in cached] == ["GHSA-9hjg-9r4m-mvj7"]
    assert stale is False


def test_osv_advisory_transport_refuses_redirects():
    import urllib.error
    import urllib.request

    request = urllib.request.Request(sbom_module.OSV_URL)
    with pytest.raises(urllib.error.HTTPError, match="OSV redirect denied"):
        sbom_module._RejectOsvRedirects().redirect_request(
            request, None, 302, "Found", {}, "https://example.invalid/other"
        )


def test_invalid_osv_identifier_never_opens_transport(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("The invalid identifier reached the transport")

    monkeypatch.setattr(sbom_module, "_open_osv_response", unexpected)
    with pytest.raises(ConnectionError, match="identifier is invalid"):
        sbom_module._osv_vuln_detail("invalid/id")
