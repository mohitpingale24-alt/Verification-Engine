"""L-3 + L-4 tests for acquire_records.py — no network.

The dataset scripts hardcode P6_DIR to the VM p6 tree, so the tests
preload the Mac-layout threat_intel package (backend/app/threat_intel)
and fetch_epss (scripts/) into sys.modules first: the scripts'
`from threat_intel import ...` then resolves to the Mac copies, not
the VM copy.

Run from the checkout root:
  PYTHONPATH=. python3 -m pytest datasets/tests/test_acquire_records.py -q -p no:cacheprovider
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

WORK_DIR = Path(__file__).resolve().parent.parent
ROOT = WORK_DIR.parent
P6_DIR = ROOT / "backend" / "app"
SCRIPTS_DIR = ROOT / "scripts"

sys.path.insert(0, str(P6_DIR))
sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(WORK_DIR))

# Preload the Mac-layout copies before acquire_records inserts the VM
# P6_DIR on sys.path (sys.modules wins over sys.path).
import fetch_epss  # noqa: E402  (imported for the side effect only)
import threat_intel.core  # noqa: E402
import threat_intel.cve_records  # noqa: E402

import acquire_records  # noqa: E402

RECORDED_RAW = WORK_DIR / "raw"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_recorded(name: str) -> bytes:
    return (RECORDED_RAW / name).read_bytes()


# ---------------------------------------------------------------- stubs

class FakeResponse:
    def __init__(self, body: bytes, status: int = 200):
        self._body = body
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, n: int = -1) -> bytes:
        return self._body


class FakeOpener:
    """Stands in for open_feed(): records every open()."""

    def __init__(self, body: bytes):
        self.body = body
        self.calls: list[str] = []

    def open(self, request, timeout=None):
        self.calls.append(request.full_url)
        return FakeResponse(self.body)


@pytest.fixture()
def raw_dir(tmp_path, monkeypatch):
    """Point acquire_records at a disposable raw/ + manifests/."""
    raw = tmp_path / "raw"
    raw.mkdir()
    manifests = tmp_path / "manifests"
    manifests.mkdir()
    monkeypatch.setattr(acquire_records, "RAW_DIR", raw)
    monkeypatch.setattr(acquire_records, "MANIFESTS_DIR", manifests)
    return raw


@pytest.fixture()
def fetch_stub(monkeypatch):
    """Stub core.fetch_bytes (used by nvd/cveorg lookups); records calls."""
    calls: list[str] = []

    def fake_fetch(url, **kwargs):
        calls.append(url)
        if "cveId=" in url:
            cve_id = url.split("cveId=")[1].split("&")[0]
            return _read_recorded(f"nvd-{cve_id}.json")
        if "cveawg.mitre.org" in url:
            cve_id = url.rsplit("/", 1)[1]
            return _read_recorded(f"cveorg-{cve_id}.json")
        raise AssertionError(f"unexpected URL in fetch stub: {url}")

    monkeypatch.setattr(acquire_records, "fetch_bytes", fake_fetch)
    return calls


def _osv_opener(monkeypatch, body: bytes) -> FakeOpener:
    opener = FakeOpener(body)

    def fake_open_feed(request, *, timeout=None):
        return opener.open(request, timeout=timeout)

    monkeypatch.setattr(acquire_records, "open_feed", fake_open_feed)
    return opener


def _seed_manifest(raw_dir, filename: str, sha: str):
    manifests = raw_dir.parent / "manifests"
    (manifests / "dataset-manifest.json").write_text(json.dumps(
        {"artifacts": [{"file": f"raw/{filename}", "sha256": sha}]}),
        encoding="utf-8")


# ---------------------------------------------------------------- L-3

MALICIOUS_ALIASES = [
    "CVE-2021-44228/../../admin",       # path traversal (CVE.org) + filename
    "CVE-2021-44228&resultsPerPage=2000",  # query-parameter injection (NVD)
    "CVE-2021-44228#fragment",          # fragment truncation (NVD)
    "CVE-2021-44228%2f..%2f",           # encoded traversal
    "cve-2021-44228",                    # lowercase
    "CVE-2021-442",                      # too few digits
    "CVE-2021-44228000",                 # too many digits (8)
    "CVE-2021-44228 ",                   # trailing space
    "CVE-2021-44228\n",                  # newline smuggling
    "../x",                              # pure traversal, no CVE prefix
    "CVE-2021-44228/../../x",           # filename traversal
]


@pytest.mark.parametrize("alias", MALICIOUS_ALIASES)
def test_l3_malicious_alias_refused_before_any_request(
        raw_dir, tmp_path, fetch_stub, alias):
    for lookup in (acquire_records.nvd_lookup, acquire_records.cve_org_lookup):
        with pytest.raises(ValueError, match="bad CVE id"):
            lookup(alias)
    assert fetch_stub == []  # no request was made, by either lookup
    # No file was created anywhere under tmp_path (no file outside raw/).
    assert [p for p in tmp_path.rglob("*") if p.is_file()] == []


@pytest.mark.parametrize("cve_id", ["CVE-2020-14343", "CVE-2023-32681"])
def test_l3_valid_id_still_fetches(raw_dir, fetch_stub, cve_id):
    nvd = acquire_records.nvd_lookup(cve_id)
    assert nvd["id"] == cve_id
    assert nvd["resumed"] is False
    cveorg = acquire_records.cve_org_lookup(cve_id)
    assert cveorg["id"] == cve_id
    assert cveorg["resumed"] is False
    assert len(fetch_stub) == 2
    # The raw files were written under raw/ only.
    assert (raw_dir / f"nvd-{cve_id}.json").exists()
    assert (raw_dir / f"cveorg-{cve_id}.json").exists()


def test_l3_filename_no_file_outside_raw(raw_dir, tmp_path, fetch_stub):
    with pytest.raises(ValueError, match="bad CVE id"):
        acquire_records.nvd_lookup("CVE-2021-44228/../../x")
    with pytest.raises(ValueError, match="bad CVE id"):
        acquire_records.cve_org_lookup("CVE-2021-44228/../../x")
    assert [p for p in tmp_path.rglob("*") if p.is_file()] == []


def test_l3_check_cve_id_is_anchored():
    # Live cve_records keeps the validator private (_check_cve_id);
    # the public check_cve_id alias is a follow-up for MacBook. The
    # anchoring behaviour is what this test proves.
    assert acquire_records.cve_records._check_cve_id is not None
    acquire_records.cve_records._check_cve_id("CVE-1999-0001")
    for bad in MALICIOUS_ALIASES:
        with pytest.raises(ValueError, match="bad CVE id"):
            acquire_records.cve_records._check_cve_id(bad)


# ---------------------------------------------------------------- L-4

GHSA = "GHSA-8q59-q68h-6hv4"
PYSEC = "PYSEC-2023-74"


def test_l4_corrupt_resume_quarantined_and_refetched(
        raw_dir, tmp_path, monkeypatch):
    good = _read_recorded(f"osv-{GHSA}.json")
    (raw_dir / f"osv-{GHSA}.json").write_bytes(good[: len(good) // 2])  # truncated
    opener = _osv_opener(monkeypatch, good)
    record = acquire_records.osv_lookup(GHSA)
    assert record["id"] == GHSA
    assert record["resumed"] is False
    assert len(opener.calls) == 1
    quarantined = list(raw_dir.glob(f"osv-{GHSA}.json.corrupt-*"))
    assert len(quarantined) == 1
    assert (raw_dir / f"osv-{GHSA}.json").read_bytes() == good


def test_l4_wrong_id_resume_quarantined_and_refetched(
        raw_dir, monkeypatch):
    good = _read_recorded(f"osv-{GHSA}.json")
    other = _read_recorded(f"osv-{PYSEC}.json")
    (raw_dir / f"osv-{GHSA}.json").write_bytes(other)  # wrong file, right name
    opener = _osv_opener(monkeypatch, good)
    record = acquire_records.osv_lookup(GHSA)
    assert record["id"] == GHSA
    assert record["aliases"] and "CVE-2020-14343" in record["aliases"]
    assert record["resumed"] is False
    assert len(opener.calls) == 1
    assert len(list(raw_dir.glob(f"osv-{GHSA}.json.corrupt-*"))) == 1


def test_l4_tampered_aliases_layer1_passes_layer2_catches(
        raw_dir, monkeypatch):
    good = _read_recorded(f"osv-{GHSA}.json")
    tampered = dict(json.loads(good))
    tampered["aliases"] = ["CVE-2020-14344"]  # id intact, alias edited
    tampered_bytes = json.dumps(tampered).encode()
    assert tampered_bytes != good
    (raw_dir / f"osv-{GHSA}.json").write_bytes(tampered_bytes)
    opener = _osv_opener(monkeypatch, good)
    # Layer 1 alone (no previous manifest): the id matches, so the
    # tampered file is resumed — the stated residual, documented here
    # rather than pretended otherwise.
    record = acquire_records.osv_lookup(GHSA)
    assert record["id"] == GHSA
    assert record["aliases"] == ["CVE-2020-14344"]
    assert record["resumed"] is True
    assert opener.calls == []
    # Layer 2 (a previous manifest pins the original hash): the same
    # file is quarantined and re-fetched.
    _seed_manifest(raw_dir, f"osv-{GHSA}.json", _sha256(good))
    record = acquire_records.osv_lookup(GHSA)
    assert record["id"] == GHSA
    assert record["aliases"] and "CVE-2020-14343" in record["aliases"]
    assert record["resumed"] is False
    assert len(opener.calls) == 1
    assert len(list(raw_dir.glob(f"osv-{GHSA}.json.corrupt-*"))) == 1


def test_l4_clean_resume_costs_nothing(raw_dir, monkeypatch):
    good = _read_recorded(f"osv-{GHSA}.json")
    path = raw_dir / f"osv-{GHSA}.json"
    path.write_bytes(good)
    mtime_before = path.stat().st_mtime
    opener = _osv_opener(monkeypatch, good)
    record = acquire_records.osv_lookup(GHSA)
    assert record["id"] == GHSA
    assert "CVE-2020-14343" in record["aliases"]
    assert record["resumed"] is True
    assert opener.calls == []  # zero fetches
    assert path.read_bytes() == good  # not rewritten
    assert path.stat().st_mtime == mtime_before
    assert not list(raw_dir.glob("*.corrupt-*"))
    # fetched_at is the file's mtime, not now.
    from datetime import datetime, timezone
    assert record["fetched_at"] == datetime.fromtimestamp(
        mtime_before, tz=timezone.utc).isoformat()


def test_l4_fresh_mismatch_fails_at_once(raw_dir, monkeypatch):
    other = _read_recorded(f"osv-{PYSEC}.json")
    opener = _osv_opener(monkeypatch, other)  # source returns the wrong id
    with pytest.raises(RuntimeError) as excinfo:
        acquire_records.osv_lookup(GHSA)
    assert f"OSV record id {PYSEC!r} != requested {GHSA!r}" in str(excinfo.value)
    assert len(opener.calls) == 1  # exactly one fetch, no re-fetch loop
    assert not (raw_dir / f"osv-{GHSA}.json").exists()  # nothing saved


def test_l4_resumed_marker_on_nvd_and_cveorg(raw_dir, fetch_stub):
    # Resume path: recorded bytes, no fetch, resumed True.
    for name in (f"nvd-CVE-2020-14343.json", f"cveorg-CVE-2020-14343.json"):
        (raw_dir / name).write_bytes(_read_recorded(name))
    nvd = acquire_records.nvd_lookup("CVE-2020-14343")
    assert nvd["id"] == "CVE-2020-14343" and nvd["resumed"] is True
    cveorg = acquire_records.cve_org_lookup("CVE-2020-14343")
    assert cveorg["id"] == "CVE-2020-14343" and cveorg["resumed"] is True
    assert fetch_stub == []
    # Fresh path: stubbed fetch, resumed False.
    (raw_dir / "nvd-CVE-2020-14343.json").unlink()
    (raw_dir / "cveorg-CVE-2020-14343.json").unlink()
    nvd = acquire_records.nvd_lookup("CVE-2020-14343")
    assert nvd["resumed"] is False
    cveorg = acquire_records.cve_org_lookup("CVE-2020-14343")
    assert cveorg["resumed"] is False
    assert len(fetch_stub) == 2
