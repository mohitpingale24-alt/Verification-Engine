"""Tests for csx_srb_manifest.py (Beta, VM only).

Run: python3 -m pytest test_csx_srb_manifest.py -q
Covers: build/validate/check, the state machine (current/stale/
unknown), the malformed-manifest rule, the input-class rule, and
the manifest's refusal to pin itself.
"""

import hashlib
import json

import pytest

from csx_srb_manifest import (
    DELETED,
    build_run_manifest,
    canonical_sha256,
    check_run_manifest,
    file_sha256,
    manifest_input_classes,
    validate_run_manifest,
)

ENV = {"python": "3.12.3", "platform": "Linux", "architecture": "x86_64", "z3": "5.4.1"}
TREE = {"commit": "7cce5b0", "migration_head": "0026", "graph_schema": 7,
        "engine_fingerprint": "a" * 64, "extended_fingerprint": "b" * 64,
        "app_fingerprint": "c" * 64}


def _inputs():
    return {
        "file:backend/validation/external_recovery_model.py": {
            "sha256": "11" * 32, "kind": "reference_model",
            "input_class": "reference_verdict"},
        "file:backend/app/exposure.py": {
            "sha256": "22" * 32, "kind": "module",
            "input_class": "generated_model"},
        "dataset:cisa-kev:2026.12.04": {
            "sha256": "33" * 32, "kind": "catalog",
            "input_class": "real_public_dataset",
            "license": "public domain"},
    }


def _refs():
    return {"reference:42": {"sha256": "44" * 32},
            "reference:33": {"sha256": "55" * 32}}


def _manifest():
    return build_run_manifest(
        run_id="test-run-1", runner="scripts/csx_srb_benchmark.py",
        runner_sha256="66" * 32, environment=ENV, frozen_tree=TREE,
        inputs=_inputs(), reference_outputs=_refs(),
        base_runner_sha256="77" * 32, created_at="2026-12-07T12:00:00Z")


def test_build_and_validate():
    manifest = _manifest()
    validate_run_manifest(manifest)
    assert manifest["state"] == "current"
    assert manifest["dataset"] == "CSX-SRB"
    assert manifest["manifest_id"].startswith("csx-srb-run-")
    assert manifest["base_runner_sha256"] == "77" * 32


def test_canonical_sha256_is_deterministic():
    assert canonical_sha256({"b": 1, "a": [1, 2]}) == canonical_sha256({"a": [1, 2], "b": 1})
    assert canonical_sha256({"a": 1}) != canonical_sha256({"a": 2})


def test_file_sha256_matches_hashlib(tmp_path):
    target = tmp_path / "x.txt"
    target.write_bytes(b"hello")
    assert file_sha256(target) == hashlib.sha256(b"hello").hexdigest()


def test_check_current_when_nothing_changed():
    manifest = _manifest()
    hashes = {dep: facts["sha256"] for dep, facts in manifest["inputs"].items()}
    hashes.update({dep: facts["sha256"]
                   for dep, facts in manifest["reference_outputs"].items()})
    assert check_run_manifest(manifest, hashes)["state"] == "current"


def test_check_stale_when_a_hash_changed():
    manifest = _manifest()
    hashes = {dep: facts["sha256"] for dep, facts in manifest["inputs"].items()}
    hashes.update({dep: facts["sha256"]
                   for dep, facts in manifest["reference_outputs"].items()})
    hashes["file:backend/app/exposure.py"] = "99" * 32
    result = check_run_manifest(manifest, hashes)
    assert result["state"] == "stale"
    assert result["changed"] == ["file:backend/app/exposure.py"]


def test_check_stale_when_a_dependency_is_deleted():
    manifest = _manifest()
    hashes = {dep: facts["sha256"] for dep, facts in manifest["inputs"].items()}
    hashes.update({dep: facts["sha256"]
                   for dep, facts in manifest["reference_outputs"].items()})
    hashes["reference:42"] = DELETED
    result = check_run_manifest(manifest, hashes)
    assert result["state"] == "stale"
    assert result["deleted"] == ["reference:42"]


def test_check_unknown_when_a_dependency_is_unreadable():
    manifest = _manifest()
    hashes = {dep: facts["sha256"] for dep, facts in manifest["inputs"].items()}
    hashes.update({dep: facts["sha256"]
                   for dep, facts in manifest["reference_outputs"].items()})
    del hashes["dataset:cisa-kev:2026.12.04"]
    result = check_run_manifest(manifest, hashes)
    assert result["state"] == "unknown"
    assert result["unreadable"] == ["dataset:cisa-kev:2026.12.04"]


def test_malformed_manifest_is_unknown_not_current():
    assert check_run_manifest({"inputs": {}}, {})["state"] == "unknown"
    assert check_run_manifest("not a dict", {})["state"] == "unknown"


def test_input_without_sha256_is_rejected():
    with pytest.raises(ValueError, match="no sha256"):
        build_run_manifest(
            run_id="r", runner="scripts/csx_srb_benchmark.py",
            runner_sha256="66" * 32, environment=ENV, frozen_tree=TREE,
            inputs={"file:x.py": {"kind": "module", "input_class": "generated_model"}},
            reference_outputs={})


def test_input_without_valid_class_is_rejected():
    with pytest.raises(ValueError, match="valid input_class"):
        build_run_manifest(
            run_id="r", runner="scripts/csx_srb_benchmark.py",
            runner_sha256="66" * 32, environment=ENV, frozen_tree=TREE,
            inputs={"file:x.py": {"sha256": "11" * 32, "input_class": "real_world"}},
            reference_outputs={})


def test_manifest_never_pins_itself():
    manifest = _manifest()
    own_hash = canonical_sha256(manifest)
    assert own_hash not in json.dumps(manifest)


def test_implementation_entries_are_pinned():
    manifest = build_run_manifest(
        run_id="r", runner="scripts/csx_srb_benchmark.py",
        runner_sha256="66" * 32, environment=ENV, frozen_tree=TREE,
        inputs={}, reference_outputs={},
        implementation={"backend/app/exposure.py": "88" * 32})
    validate_run_manifest(manifest)
    assert check_run_manifest(
        manifest, {"backend/app/exposure.py": "88" * 32})["state"] == "current"
    result = check_run_manifest(
        manifest, {"backend/app/exposure.py": "99" * 32})
    assert result["state"] == "stale"
    assert result["changed"] == ["backend/app/exposure.py"]
    with pytest.raises(ValueError, match="64-hex"):
        build_run_manifest(
            run_id="r", runner="scripts/csx_srb_benchmark.py",
            runner_sha256="66" * 32, environment=ENV, frozen_tree=TREE,
            inputs={}, reference_outputs={},
            implementation={"backend/app/exposure.py": "short"})


def test_input_class_counts():
    counts = manifest_input_classes(_manifest())
    assert counts["reference_verdict"] == 1
    assert counts["generated_model"] == 1
    assert counts["real_public_dataset"] == 1
    assert counts["local_collection"] == 0
    assert counts["lab_observation"] == 0
