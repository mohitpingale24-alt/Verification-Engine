"""L-11 zoo-source tests — no network.

The figshare archive is never downloaded here (unreachable from the
sandbox); the tests build a fake gml.tar.gz from the recorded raw GML
files and stub acquire_zoo.fetch_bytes. The live reachability question
is answered by the disposable-dir re-fetch check, not by these tests.

Run from the checkout root:
  python3 -m pytest datasets/tests/test_acquire_zoo.py -q -p no:cacheprovider
"""

from __future__ import annotations

import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path

import pytest

WORK_DIR = Path(__file__).resolve().parent.parent
ROOT = WORK_DIR.parent
P6_DIR = ROOT / "backend" / "app"

sys.path.insert(0, str(P6_DIR))
sys.path.insert(0, str(WORK_DIR))

import threat_intel.core  # noqa: E402

import acquire_zoo  # noqa: E402

RECORDED_RAW = WORK_DIR / "raw"
COMMIT = "a" * 40  # fake 40-hex commit sha for the fallback tests


def _recorded(name: str) -> bytes:
    return (RECORDED_RAW / f"zoo-{name}.gml").read_bytes()


def _make_archive(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _real_archive() -> bytes:
    return _make_archive({f"{name}.gml": _recorded(name)
                          for name in acquire_zoo.NETWORKS})


def _stub_fetch(monkeypatch, routes: dict[str, bytes]):
    """Stub acquire_zoo.fetch_bytes: exact-URL lookup, records calls."""
    calls: list[str] = []

    def fake_fetch(url, **kwargs):
        calls.append(url)
        if url in routes:
            return routes[url]
        raise RuntimeError(f"stub has no route for {url}")

    monkeypatch.setattr(acquire_zoo, "fetch_bytes", fake_fetch)
    return calls


# ---------------------------------------------------------------- extraction

def test_l11_extract_real_files_and_verify():
    files = acquire_zoo._extract_networks(_real_archive())
    assert set(files) == {"Noel", "Cernet", "Cogentco"}
    verified = acquire_zoo._verify_networks(files, source="test")
    assert verified["Noel"]["nodes"] == 19 and verified["Noel"]["edges"] == 25
    assert verified["Cernet"]["nodes"] == 41 and verified["Cernet"]["edges"] == 59
    assert verified["Cogentco"]["nodes"] == 197 and verified["Cogentco"]["edges"] == 245
    assert verified["Noel"]["sha256"].startswith("5e917850")


def test_l11_extract_accepts_directory_prefixed_members():
    archive = _make_archive({f"gml/{name}.gml": _recorded(name)
                             for name in acquire_zoo.NETWORKS})
    files = acquire_zoo._extract_networks(archive)
    assert set(files) == {"Noel", "Cernet", "Cogentco"}


def test_l11_extract_missing_member_fails():
    archive = _make_archive({"Noel.gml": _recorded("Noel")})
    with pytest.raises(RuntimeError, match="does not contain"):
        acquire_zoo._extract_networks(archive)


def test_l11_extract_rejects_unsafe_members():
    # A `..` member whose basename is wanted: refused, not followed.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in [("../Noel.gml", _recorded("Noel")),
                           ("Cernet.gml", _recorded("Cernet")),
                           ("Cogentco.gml", _recorded("Cogentco"))]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    with pytest.raises(RuntimeError, match="unsafe member path"):
        acquire_zoo._extract_networks(buf.getvalue())
    # An oversize member: refused before it is read out.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo("Noel.gml")
        info.size = 5 * 1024 * 1024 + 1
        tar.addfile(info, io.BytesIO(b"x" * (5 * 1024 * 1024 + 1)))
    with pytest.raises(RuntimeError, match="over the .* per-member cap"):
        acquire_zoo._extract_networks(buf.getvalue())


def test_l11_verify_rejects_wrong_hash_and_wrong_counts(monkeypatch):
    files = {name: _recorded(name) for name in acquire_zoo.NETWORKS}
    tampered = dict(files)
    tampered["Noel"] = files["Noel"].replace(b"Noel", b"Noex", 1)
    with pytest.raises(RuntimeError, match="sha256 mismatch"):
        acquire_zoo._verify_networks(tampered, source="test")
    # The count check runs after the hash check, so it is only reachable
    # when the hash matches but the expected counts are wrong (e.g. a
    # stale EXPECTED table): prove it fires then.
    monkeypatch.setitem(acquire_zoo.EXPECTED["Cernet"], "nodes", 999)
    with pytest.raises(RuntimeError, match="count mismatch"):
        acquire_zoo._verify_networks(files, source="test")


# ---------------------------------------------------------------- figshare path (stubbed)

def test_l11_figshare_path_writes_archive_summary(tmp_path, monkeypatch):
    archive = _real_archive()
    monkeypatch.setattr(acquire_zoo, "FIGSHARE_ARCHIVE_MD5",
                        hashlib.md5(archive).hexdigest())
    monkeypatch.setattr(acquire_zoo, "FIGSHARE_ARCHIVE_SIZE", len(archive))
    monkeypatch.setattr(acquire_zoo, "RAW_DIR", tmp_path / "raw")
    _stub_fetch(monkeypatch, {acquire_zoo.FIGSHARE_DOWNLOAD_URL: archive})
    assert acquire_zoo.main() == 0
    raw = tmp_path / "raw"
    for name in acquire_zoo.NETWORKS:
        assert (raw / f"zoo-{name}.gml").read_bytes() == _recorded(name)
    summary = json.loads((raw / "zoo-summary.json").read_text())
    assert summary["archive"]["figshare_file_id"] == 58057744
    assert summary["archive"]["download_url"] == acquire_zoo.FIGSHARE_DOWNLOAD_URL
    assert summary["networks"]["Noel"]["url"] == acquire_zoo.FIGSHARE_DOWNLOAD_URL
    assert summary["networks"]["Noel"]["extracted_from"] == "gml.tar.gz"
    assert "mirror_commit" not in summary
    # The presigned S3 URL is never recorded.
    assert "s3.ap-southeast-2.amazonaws.com" not in json.dumps(summary)
    assert "X-Amz-Algorithm" not in json.dumps(summary)


def test_l11_figshare_md5_mismatch_fails_without_fallback(tmp_path, monkeypatch):
    archive = _real_archive()
    monkeypatch.setattr(acquire_zoo, "RAW_DIR", tmp_path / "raw")
    calls = _stub_fetch(monkeypatch, {acquire_zoo.FIGSHARE_DOWNLOAD_URL: archive})
    # The stubbed archive's real md5 != the figshare pin: fail, and do
    # NOT fall back to the mirror (integrity failure, not reachability).
    assert acquire_zoo.main() == 1
    assert calls == [acquire_zoo.FIGSHARE_DOWNLOAD_URL]
    assert not list((tmp_path / "raw").glob("zoo-*.gml"))
    assert not (tmp_path / "raw" / "zoo-summary.json").exists()


# ---------------------------------------------------------------- fallback path (stubbed)

def test_l11_fallback_pins_commit_and_records_reason(tmp_path, monkeypatch):
    monkeypatch.setattr(acquire_zoo, "RAW_DIR", tmp_path / "raw")
    routes = {
        acquire_zoo.MIRROR_API_URL: json.dumps(
            {"sha": COMMIT, "commit": {"message": "fake"}}).encode(),
    }
    for name in acquire_zoo.NETWORKS:
        routes[f"{acquire_zoo.MIRROR_BASE_URL}/{COMMIT}/gml/{name}.gml"] = _recorded(name)
    calls: list[str] = []

    def fake_fetch(url, **kwargs):
        calls.append(url)
        if url == acquire_zoo.FIGSHARE_DOWNLOAD_URL:
            raise ConnectionError("S3 download host refused (simulated 403)")
        return routes[url]

    monkeypatch.setattr(acquire_zoo, "fetch_bytes", fake_fetch)
    assert acquire_zoo.main() == 0
    raw = tmp_path / "raw"
    for name in acquire_zoo.NETWORKS:
        assert (raw / f"zoo-{name}.gml").read_bytes() == _recorded(name)
    summary = json.loads((raw / "zoo-summary.json").read_text())
    assert summary["mirror_commit"] == COMMIT
    assert summary["mirror_commit_short"] == COMMIT[:7]
    assert summary["mirror_commit_url"].endswith(f"/commit/{COMMIT}")
    assert "figshare archive unreachable" in summary["figshare_unreachable"]
    assert "archive" not in summary  # no figshare archive was fetched
    pinned = f"{acquire_zoo.MIRROR_BASE_URL}/{COMMIT}/gml/Noel.gml"
    assert summary["networks"]["Noel"]["url"] == pinned
    assert "master" not in summary["networks"]["Noel"]["url"]  # never unpinned
    # The fetch went to the commit-pinned URLs (and the commit API),
    # never to master.
    assert all(f"/{COMMIT}/gml/" in url
               or url in (acquire_zoo.FIGSHARE_DOWNLOAD_URL,
                          acquire_zoo.MIRROR_API_URL)
               for url in calls)


def test_l11_fallback_fails_when_mirror_bytes_drift(tmp_path, monkeypatch):
    monkeypatch.setattr(acquire_zoo, "RAW_DIR", tmp_path / "raw")
    routes = {
        acquire_zoo.MIRROR_API_URL: json.dumps({"sha": COMMIT}).encode(),
        f"{acquire_zoo.MIRROR_BASE_URL}/{COMMIT}/gml/Noel.gml": b"drifted bytes",
        f"{acquire_zoo.MIRROR_BASE_URL}/{COMMIT}/gml/Cernet.gml": _recorded("Cernet"),
        f"{acquire_zoo.MIRROR_BASE_URL}/{COMMIT}/gml/Cogentco.gml": _recorded("Cogentco"),
    }

    def fake_fetch(url, **kwargs):
        if url == acquire_zoo.FIGSHARE_DOWNLOAD_URL:
            raise ConnectionError("S3 download host refused (simulated 403)")
        return routes[url]

    monkeypatch.setattr(acquire_zoo, "fetch_bytes", fake_fetch)
    assert acquire_zoo.main() == 1
    assert not (tmp_path / "raw" / "zoo-summary.json").exists()
