"""Exercise the production HTTPS opener with an in-memory transport."""

from email.message import Message
from io import BytesIO
from urllib import error, request, response

import pytest

from backend.app.threat_intel.core import FetchError, fetch_bytes, open_feed

EPSS_SOURCE = "https://epss.cyentia.com/epss_scores-current.csv.gz"
EPSS_TARGET = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
NVD = "https://services.nvd.nist.gov"


@pytest.fixture
def https_responses(monkeypatch):
    routes = {}
    calls = []

    def https_open(handler, req):
        calls.append(req)
        status, location = routes[req.full_url]
        headers = Message()
        if location:
            headers["Location"] = location
        body = BytesIO(b"feed data" if status == 200 else b"")
        result = response.addinfourl(body, headers, req.full_url, status)
        result.msg = "OK" if status == 200 else "Redirect"
        return result

    monkeypatch.setattr(request, "getproxies", lambda: {})
    monkeypatch.setattr(request.HTTPSHandler, "https_open", https_open)
    return routes, calls


def test_same_host_relative_redirect_does_not_forward_api_key(https_responses):
    routes, calls = https_responses
    routes[NVD + "/feed"] = (302, "/current")
    routes[NVD + "/current"] = (200, None)

    assert fetch_bytes(NVD + "/feed", headers={"apiKey": "fixture"}) == b"feed data"
    assert [req.full_url for req in calls] == [NVD + "/feed", NVD + "/current"]
    assert calls[0].get_header("Apikey") == "fixture"
    assert calls[1].get_header("Apikey") is None


def test_exact_epss_relocation_is_followed(https_responses):
    routes, calls = https_responses
    routes[EPSS_SOURCE] = (301, EPSS_TARGET)
    routes[EPSS_TARGET] = (200, None)

    with open_feed(request.Request(EPSS_SOURCE), timeout=2) as handle:
        assert handle.read() == b"feed data"
    assert [req.full_url for req in calls] == [EPSS_SOURCE, EPSS_TARGET]


@pytest.mark.parametrize("target", [
    "https://epss.empiricalsecurity.com/other.csv.gz",
    EPSS_TARGET + "?variant=1",
    "https://api.first.org/data/v1/epss",
    "https://example.invalid/feed",
    "http://epss.cyentia.com/epss_scores-current.csv.gz",
])
def test_refused_redirect_never_contacts_target_or_retries(https_responses, target):
    routes, calls = https_responses
    routes[EPSS_SOURCE] = (302, target)

    with pytest.raises(FetchError):
        fetch_bytes(EPSS_SOURCE, timeout=2)
    assert [req.full_url for req in calls] == [EPSS_SOURCE]


def test_unapproved_initial_location_never_reaches_transport(https_responses):
    _, calls = https_responses
    with pytest.raises(FetchError):
        open_feed(request.Request("https://example.invalid/feed"), timeout=2)
    assert calls == []


def test_redirect_hop_limit_never_contacts_fourth_destination(https_responses):
    routes, calls = https_responses
    for hop in range(4):
        routes[f"{NVD}/{hop}"] = (302, f"/{hop + 1}")

    with pytest.raises(error.HTTPError):
        open_feed(request.Request(NVD + "/0"), timeout=2)
    assert [req.full_url for req in calls] == [f"{NVD}/{hop}" for hop in range(4)]


def test_feed_opener_has_no_file_ftp_or_data_handler():
    from backend.app.threat_intel.core import _build_feed_opener

    handlers = [type(handler) for handler in _build_feed_opener().handlers]
    assert request.FileHandler not in handlers
    assert request.FTPHandler not in handlers
    assert request.DataHandler not in handlers
    assert request.UnknownHandler in handlers
    assert request.HTTPSHandler in handlers
