"""Manifest checker tests (P4 design section A.2, R2 extended pin).

Derived from the P5-candidate test_manifest (``base/test_manifest.py``),
rewritten for the patched module: the app pin is not in this module,
so these tests verify the engine pin and the extended pin instead.
Two tests at the end check the delivered R2 manifest files when they
are present (they skip cleanly where the manifests were not copied,
e.g. on the Mac before landing).
"""

import json
import os
import shutil
from pathlib import Path

import pytest

from manifest import check_manifest, hash_file, manifest_entry, read_manifest, write_manifest
from refinement_scope import (
    EXTENDED_REVIEWED_FINGERPRINT,
    REVIEWED_FINGERPRINT,
)

ENGINE = Path(os.environ["CSX_REFINE_QUAL_ENGINE"])
V4_WORK = Path(__file__).resolve().parents[3]
GAPS_RECOVERY_SRC = Path(os.environ.get(
    "CSX_R2_GAPS_RECOVERY",
    V4_WORK / "dev-v4/backend/app/gaps_recovery.py"))
SCHEMAS_SRC = Path(os.environ.get(
    "CSX_R2_SCHEMAS",
    V4_WORK / "security-review-20261207/mac/schemas.py"))
EXTERNAL_MODEL_SRC = Path(os.environ.get(
    "CSX_R2_EXTERNAL_MODEL",
    V4_WORK / "dev-v4/backend/validation/external_recovery_model.py"))
RECOVERY_PROPERTIES_SRC = Path(os.environ.get(
    "CSX_R2_RECOVERY_PROPERTIES",
    V4_WORK / "p5-policy-synthesis/mac-reads/recovery_properties.py"))
MANIFESTS_DIR = Path(os.environ.get(
    "CSX_R2_MANIFESTS",
    V4_WORK / "p4-extend/r2/manifests"))
# Base dir the manifest dependency paths are relative to. Defaults to
# V4_WORK (correct when this file sits three levels under v4-work);
# the verify-tree run sets it explicitly.
MANIFEST_BASE = Path(os.environ.get("CSX_R2_V4_WORK", V4_WORK))


def _backend_dir(tmp_path):
    backend = tmp_path / "backend"
    (backend / "app").mkdir(parents=True)
    (backend / "validation").mkdir(parents=True)
    shutil.copyfile(GAPS_RECOVERY_SRC, backend / "app" / "gaps_recovery.py")
    shutil.copyfile(SCHEMAS_SRC, backend / "app" / "schemas.py")
    shutil.copyfile(EXTERNAL_MODEL_SRC, backend / "validation" / "external_recovery_model.py")
    shutil.copyfile(RECOVERY_PROPERTIES_SRC, backend / "validation" / "recovery_properties.py")
    return backend


def test_manifest_current_then_stale_on_edit(tmp_path):
    target = tmp_path / "a.py"
    target.write_text("x = 1\n")
    entry = manifest_entry("test-record", None, REVIEWED_FINGERPRINT,
                           {"a.py": hash_file(target)},
                           extended_fingerprint=EXTENDED_REVIEWED_FINGERPRINT)
    assert check_manifest(entry, tmp_path)["state"] == "current"
    target.write_text("x = 2\n")
    result = check_manifest(entry, tmp_path)
    assert result["state"] == "stale"
    assert result["dependencies"] == {"a.py": "stale"}


def test_manifest_missing_file(tmp_path):
    entry = manifest_entry("test-record", None, REVIEWED_FINGERPRINT,
                           {"gone.py": "0" * 64})
    result = check_manifest(entry, tmp_path)
    assert result["state"] == "missing"
    assert result["dependencies"] == {"gone.py": "missing"}


def test_manifest_fingerprint_states(tmp_path):
    target = tmp_path / "a.py"
    target.write_text("x = 1\n")
    entry = manifest_entry("test-record", None, REVIEWED_FINGERPRINT,
                           {"a.py": hash_file(target)},
                           extended_fingerprint=EXTENDED_REVIEWED_FINGERPRINT)
    backend = _backend_dir(tmp_path)
    result = check_manifest(entry, tmp_path, engine_dir=ENGINE, backend_dir=backend)
    assert result["state"] == "current"
    assert result["engine_fingerprint"] == "current"
    assert result["extended_fingerprint"] == "current"
    stale = manifest_entry("test-record", None, "0" * 64,
                           {"a.py": hash_file(target)}, extended_fingerprint="0" * 64)
    result = check_manifest(stale, tmp_path, engine_dir=ENGINE, backend_dir=backend)
    assert result["state"] == "stale"
    assert result["engine_fingerprint"] == "stale"
    assert result["extended_fingerprint"] == "stale"


def test_manifest_round_trip(tmp_path):
    path = tmp_path / "m.json"
    entry = manifest_entry("test-record", None, REVIEWED_FINGERPRINT, {})
    write_manifest(path, entry)
    assert read_manifest(path) == entry
    assert json.loads(path.read_text())["record"] == "test-record"


def _r2_manifests():
    """The delivered R2 manifest files, if present. Skips the tests
    below where they were not copied (e.g. on the Mac before landing)."""
    names = ["property-crosscheck.manifest.json", "extended-crosscheck.manifest.json"]
    paths = [MANIFESTS_DIR / n for n in names]
    if not all(p.is_file() for p in paths):
        pytest.skip("R2 manifest files not present")
    return paths


def test_r2_manifests_current(tmp_path):
    """Both delivered manifests check current against the VM files:
    the 42-case record's manifest lists its case generator
    (external_recovery_model.py) — the V-2 gap, closed."""
    from refinement_scope import extended_refinement_fingerprint, refinement_fingerprint

    paths = _r2_manifests()
    backend = _backend_dir(tmp_path)
    for path in paths:
        entry = read_manifest(path)
        # Both records depend on the case generator (V-2): the
        # 42-case record on formal/external_recovery_model.py, the
        # 33-case record on p4-extend/extended_recovery_models.py.
        assert any(k.endswith("external_recovery_model.py")
                   or k.endswith("extended_recovery_models.py")
                   for k in entry["dependencies"]), path
        result = check_manifest(entry, MANIFEST_BASE, engine_dir=ENGINE, backend_dir=backend)
        assert result["state"] == "current", (path, result)
        assert result["engine_fingerprint"] == "current"
        assert result["extended_fingerprint"] == "current"


def test_r2_manifest_stale_on_generator_edit(tmp_path):
    """Editing the case generator alone stales the 42-case manifest:
    the record's meaning changed while every other hash still
    matches — exactly the gap V-2 names."""
    paths = _r2_manifests()
    entry = read_manifest(paths[0])
    assert entry["record"] == "formal/property-crosscheck.json"
    generator_key = next(k for k in entry["dependencies"]
                         if k.endswith("external_recovery_model.py"))
    # Mirror the manifest's dependency tree under tmp, with the
    # generator edited.
    for rel in entry["dependencies"]:
        src = MANIFEST_BASE / rel
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    edited = tmp_path / generator_key
    text = edited.read_text()
    assert '("synchronous", (0, 0), (0, 0), (0, 0))' in text
    edited.write_text(text.replace(
        '("synchronous", (0, 0), (0, 0), (0, 0))',
        '("synchronous", (0, 1), (0, 0), (0, 0))', 1))
    result = check_manifest(entry, tmp_path)
    assert result["state"] == "stale"
    assert result["dependencies"][generator_key] == "stale"
