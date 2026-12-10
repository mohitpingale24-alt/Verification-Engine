"""L-5 manifest-pin verification — runs in scratch copies, never the
live tree. Each test copies the work-dir dataset tree to tmp_path,
mutates one byte (or deletes one file), and asserts the check catches
it. No network.

Run from the checkout root:
  python3 -m pytest datasets/tests/test_manifest_pins.py -q -p no:cacheprovider
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

WORK_DIR = Path(__file__).resolve().parent.parent
DATASET_DIR = WORK_DIR


def _copy_tree(tmp_path: Path) -> Path:
    dest = tmp_path / "dataset"
    shutil.copytree(DATASET_DIR, dest,
                    ignore=shutil.ignore_patterns("__pycache__", "tests"))
    return dest


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _run_builder(tree: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "build_manifest.py"],
                          cwd=tree, capture_output=True, text=True)


def _check_sums(tree: Path) -> subprocess.CompletedProcess:
    return subprocess.run(["sha256sum", "-c", "manifests/SHA256SUMS"],
                          cwd=tree, capture_output=True, text=True)


def _flip_one_byte(path: Path) -> None:
    data = bytearray(path.read_bytes())
    assert data, f"{path} is empty"
    # Flip a byte that is not a newline (keeps line counts intact, so
    # only the hash changes — the check must catch a pure content edit).
    for i, byte in enumerate(data):
        if byte not in (0x0A, 0x0D):
            data[i] = byte ^ 0x01
            break
    path.write_bytes(bytes(data))


# ---------------------------------------------------------------- 6.1 normalized bytes

@pytest.mark.parametrize("rel", ["normalized/epss.jsonl", "normalized/kev.jsonl"])
def test_l5_one_changed_normalized_byte_is_caught(tmp_path, rel):
    tree = _copy_tree(tmp_path)
    _flip_one_byte(tree / rel)
    result = _check_sums(tree)
    assert result.returncode != 0
    assert f"{rel}: FAILED" in result.stdout
    assert "manifests/dataset-manifest.json: OK" in result.stdout
    failed = [line for line in result.stdout.splitlines() if line.endswith("FAILED")]
    assert failed == [f"{rel}: FAILED"]  # every other line passes


# ---------------------------------------------------------------- 6.2 adapter bytes

@pytest.mark.parametrize("rel", ["adapters/normalize_epss.py", "adapters/common.py"])
def test_l5_one_changed_adapter_byte_is_caught(tmp_path, rel):
    tree = _copy_tree(tmp_path)
    # A comment-only change: the hash moves even though behaviour does
    # not — the pin is on the bytes, not on the behaviour.
    path = tree / rel
    text = path.read_text(encoding="utf-8")
    assert text.startswith('"""')
    path.write_text(text.replace('"""', '""" ', 1), encoding="utf-8")
    result = _check_sums(tree)
    assert result.returncode != 0
    assert f"{rel}: FAILED" in result.stdout
    failed = [line for line in result.stdout.splitlines() if line.endswith("FAILED")]
    assert failed == [f"{rel}: FAILED"]


# ---------------------------------------------------------------- 6.3 cross-check

def test_l5_normalized_records_name_their_raw_input(tmp_path):
    tree = _copy_tree(tmp_path)
    manifest = json.loads((tree / "manifests/dataset-manifest.json").read_text())
    # A source can have several raw artifacts (osv: 2, nvd: 2,
    # cve-org: 2, zoo: 3): each record must name one of its source's
    # artifact hashes — the corresponding raw artifact, not just any.
    raw_by_source: dict[str, set] = {}
    for entry in manifest["artifacts"]:
        raw_by_source.setdefault(entry["source"], set()).add(entry["sha256"])
    for entry in manifest["normalized"]:
        assert entry["source"] in raw_by_source, entry
        records = [json.loads(line) for line in
                   (tree / entry["file"]).read_text(encoding="utf-8").splitlines()]
        assert len(records) == entry["records"]
        for record in records:
            assert record["sha256"] in raw_by_source[entry["source"]], (
                entry["file"], record.get("sha256"))
        # And every artifact of the source is named by at least one record.
        named = {r["sha256"] for r in records}
        assert named == raw_by_source[entry["source"]], entry["file"]
    assert sum(e["records"] for e in manifest["normalized"]) == 2532


# ---------------------------------------------------------------- 6.4 missing file

@pytest.mark.parametrize("rel,marker", [
    ("normalized/kev.jsonl", "NORMALIZED FILE MISSING for normalized/kev.jsonl"),
    ("adapters/normalize_kev.py", "ADAPTER MISSING for adapters/normalize_kev.py"),
])
def test_l5_missing_file_refuses_build_and_writes_nothing(tmp_path, rel, marker):
    tree = _copy_tree(tmp_path)
    manifest_before = _sha256(tree / "manifests/dataset-manifest.json")
    sums_before = _sha256(tree / "manifests/SHA256SUMS")
    (tree / rel).unlink()
    result = _run_builder(tree)
    assert result.returncode != 0
    assert marker in result.stderr or marker in result.stdout
    assert _sha256(tree / "manifests/dataset-manifest.json") == manifest_before
    assert _sha256(tree / "manifests/SHA256SUMS") == sums_before


# ---------------------------------------------------------------- builder reproducibility

def test_l5_builder_reproduces_the_new_sections(tmp_path):
    """A fresh builder run in a scratch copy produces the same
    normalized/adapters sections as the shipped v2 manifest, and the
    same artifact sha256s and byte counts. The rebuild reproduces
    the shipped manifest exactly when the raw summaries on disk are
    the ones the shipped manifest was built from (differing == []).
    When the raw summaries were rewritten after the shipped manifest
    was built, exactly three entries differ, and only in the
    documented ways: the two NVD entries gain record_sha256 (the
    builder now emits it), and the two CVE-2023-32681 entries'
    fetched_at is microseconds earlier in the rebuild."""
    tree = _copy_tree(tmp_path)
    result = _run_builder(tree)
    assert result.returncode == 0, result.stderr
    shipped = json.loads((WORK_DIR / "manifests/dataset-manifest.json").read_text())
    rebuilt = json.loads((tree / "manifests/dataset-manifest.json").read_text())
    assert rebuilt["version"] == 2
    assert rebuilt["manifest_id"] == "csx-srb-dataset-v1"
    assert rebuilt["normalized"] == shipped["normalized"]
    assert rebuilt["adapters"] == shipped["adapters"]
    shipped_art = {e["file"]: e for e in shipped["artifacts"]}
    rebuilt_art = {e["file"]: e for e in rebuilt["artifacts"]}
    assert set(shipped_art) == set(rebuilt_art)
    for filename in shipped_art:
        assert shipped_art[filename]["sha256"] == rebuilt_art[filename]["sha256"]
        assert shipped_art[filename]["bytes"] == rebuilt_art[filename]["bytes"]
    differing = [f for f in shipped_art
                 if shipped_art[f] != rebuilt_art[f]]
    # No entry may differ except the three documented ones, and a
    # differing entry may gain only the record_sha256 key (the NVD
    # entries) or differ only in fetched_at (the CVE-2023-32681
    # entries). Every artifact sha256 and byte count is identical
    # in both forms (asserted above).
    assert set(differing) <= {"raw/cveorg-CVE-2023-32681.json",
                             "raw/nvd-CVE-2020-14343.json",
                             "raw/nvd-CVE-2023-32681.json"}
    for filename in differing:
        new_keys = set(rebuilt_art[filename]) - set(shipped_art[filename])
        assert new_keys <= {"record_sha256"}, (filename, new_keys)
        differing_keys = [k for k in shipped_art[filename]
                          if shipped_art[filename][k] != rebuilt_art[filename][k]]
        assert set(differing_keys) <= {"fetched_at"}, (filename, differing_keys)
