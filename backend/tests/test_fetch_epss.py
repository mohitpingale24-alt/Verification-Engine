"""fetch_epss.py tests — no network.

Covers the two L-1/L-2 changes in the standalone script: the restricted
opener (a refused redirect fails at once, no retry, script failure
format) and the capped decompression (bomb -> the script's existing
size-cap failure; truncated gz -> the existing cannot-decompress
failure; the real recorded gz -> a 0 summary).

Run from the checkout root:
  python -m pytest backend/tests/test_fetch_epss.py -q -p no:cacheprovider

"""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest

from backend.app.threat_intel.core import FetchError
from scripts import fetch_epss

ROOT = Path(__file__).resolve().parents[2]

RECORDED_GZ = ROOT / "datasets" / "raw" / "epss_scores-current.csv.gz"


def _recorded_gz() -> bytes:
    return RECORDED_GZ.read_bytes()


def test_main_real_file_returns_zero_and_summary(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(fetch_epss, "fetch_bytes", _recorded_gz)
    out = tmp_path / "epss-summary.json"
    assert fetch_epss.main(["--out", str(out)]) == 0
    summary = json.loads(out.read_text())
    assert summary["rows"] == 419895
    assert summary["model_version"] == "v2026.06.15"
    assert summary["score_date"] == "2026-12-06T12:03:03Z"
    assert summary["url"] == fetch_epss.EPSS_URL  # the requested URL, not a target
    printed = json.loads(capsys.readouterr().out)
    assert printed["rows"] == 419895


def test_main_bomb_maps_to_existing_size_cap_failure(monkeypatch, capsys):
    # 60 MB of zeros compresses to ~60 KB and expands past the real
    # 50 MB cap: the helper must abort during decompression, and main
    # must map it to the script's existing size-cap failure.
    bomb = gzip.compress(b"\x00" * 60_000_000)
    monkeypatch.setattr(fetch_epss, "fetch_bytes", lambda: bomb)
    with pytest.raises(SystemExit) as excinfo:
        fetch_epss.main([])
    assert excinfo.value.code == 1
    assert "decompressed EPSS file over the size cap" in capsys.readouterr().err


def test_main_truncated_gz_maps_to_cannot_decompress(monkeypatch, capsys):
    raw = _recorded_gz()
    monkeypatch.setattr(fetch_epss, "fetch_bytes", lambda: raw[: len(raw) // 2])
    with pytest.raises(SystemExit) as excinfo:
        fetch_epss.main([])
    assert excinfo.value.code == 1
    assert "cannot decompress EPSS file" in capsys.readouterr().err


def test_fetch_bytes_refused_redirect_fails_at_once_no_retry(monkeypatch, capsys):
    calls = []

    def refuse_redirect(request, *, timeout):
        calls.append((request.full_url, timeout))
        raise FetchError("Threat intelligence cross-origin redirect was refused")

    monkeypatch.setattr(fetch_epss, "open_feed", refuse_redirect)
    with pytest.raises(SystemExit) as excinfo:
        fetch_epss.fetch_bytes()
    assert excinfo.value.code == 1
    assert calls == [(fetch_epss.EPSS_URL, fetch_epss.TIMEOUT_SECONDS)]
    assert capsys.readouterr().err == (
        "fetch_epss: FAILED: Threat intelligence cross-origin redirect was refused\n"
    )
