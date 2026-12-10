"""Tests for csx_srb_manifest.py (Beta, VM only).

Run: python3 -m pytest test_csx_srb_manifest.py -q
Covers: build/validate/check, the state machine (current/stale/
unknown), the malformed-manifest rule, the input-class rule, and
the manifest's refusal to pin itself.
"""

import hashlib
import json
from pathlib import Path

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
    # L-9: the builder canonicalizes a bare-path key to dep-id
    # form, so the recorded key is "file:..." and the reported
    # key in a verdict is the manifest's (canonical) key.
    manifest = build_run_manifest(
        run_id="r", runner="scripts/csx_srb_benchmark.py",
        runner_sha256="66" * 32, environment=ENV, frozen_tree=TREE,
        inputs={}, reference_outputs={},
        implementation={"backend/app/exposure.py": "88" * 32})
    validate_run_manifest(manifest)
    assert list(manifest["implementation"]) == ["file:backend/app/exposure.py"]
    # Caller keys by dep id (the canonical form).
    assert check_run_manifest(
        manifest, {"file:backend/app/exposure.py": "88" * 32})["state"] == "current"
    # Caller keys by bare path (the old form) -- the fallback finds it.
    assert check_run_manifest(
        manifest, {"backend/app/exposure.py": "88" * 32})["state"] == "current"
    result = check_run_manifest(
        manifest, {"file:backend/app/exposure.py": "99" * 32})
    assert result["state"] == "stale"
    assert result["changed"] == ["file:backend/app/exposure.py"]
    with pytest.raises(ValueError, match="64-hex"):
        build_run_manifest(
            run_id="r", runner="scripts/csx_srb_benchmark.py",
            runner_sha256="66" * 32, environment=ENV, frozen_tree=TREE,
            inputs={}, reference_outputs={},
            implementation={"backend/app/exposure.py": "short"})


# --- L-9: dep-id keys (both-forms, genuinely-missing, builder-normalizes) ---

def test_l9_both_forms_file_key_checked_with_bare_path():
    # (b) Manifest records the file: key, caller keys by bare path.
    manifest = build_run_manifest(
        run_id="r", runner="scripts/csx_srb_benchmark.py",
        runner_sha256="66" * 32, environment=ENV, frozen_tree=TREE,
        inputs={}, reference_outputs={},
        implementation={"file:backend/app/exposure.py": "88" * 32})
    assert list(manifest["implementation"]) == ["file:backend/app/exposure.py"]
    assert check_run_manifest(
        manifest, {"backend/app/exposure.py": "88" * 32})["state"] == "current"
    result = check_run_manifest(
        manifest, {"backend/app/exposure.py": "99" * 32})
    assert result["state"] == "stale"
    assert result["changed"] == ["file:backend/app/exposure.py"]


def test_l9_old_manifest_with_bare_keys_checks_under_dep_ids():
    # (c) The live verify-tree manifest shape: six bare-path
    # implementation keys, checked with current_hashes keyed by
    # file: dep ids. The checker normalizes, so it still verifies.
    manifest = _manifest()
    # NOTE: _inputs() already pins "file:backend/app/exposure.py"
    # with "22"*32, so the implementation entry for the same file
    # must carry the same hash here, or the input entry mismatches.
    manifest["implementation"] = {
        "backend/app/exposure.py": "22" * 32,
        "backend/app/cut_sets.py": "88" * 32,
        "backend/app/blast_radius.py": "88" * 32,
        "backend/app/policy_synthesis.py": "88" * 32,
        "backend/validation/manifests.py": "88" * 32,
        "backend/validation/recovery_properties.py": "88" * 32,
    }
    validate_run_manifest(manifest)
    hashes = {dep: facts["sha256"] for dep, facts in manifest["inputs"].items()}
    hashes.update({dep: facts["sha256"]
                   for dep, facts in manifest["reference_outputs"].items()})
    hashes.update({f"file:{path}": digest
                   for path, digest in manifest["implementation"].items()})
    assert check_run_manifest(manifest, hashes)["state"] == "current"
    hashes["file:backend/app/cut_sets.py"] = "99" * 32
    result = check_run_manifest(manifest, hashes)
    assert result["state"] == "stale"
    # The reported key is the manifest's key (the bare path here).
    assert result["changed"] == ["backend/app/cut_sets.py"]


def test_l9_recorded_form_wins_when_both_present():
    manifest = build_run_manifest(
        run_id="r", runner="scripts/csx_srb_benchmark.py",
        runner_sha256="66" * 32, environment=ENV, frozen_tree=TREE,
        inputs={}, reference_outputs={},
        implementation={"file:backend/app/exposure.py": "88" * 32})
    # Both forms present with different hashes: the recorded
    # (file:) form wins, so the entry is current.
    hashes = {"file:backend/app/exposure.py": "88" * 32,
              "backend/app/exposure.py": "99" * 32}
    assert check_run_manifest(manifest, hashes)["state"] == "current"


def test_l9_genuinely_missing_is_unknown_not_stale():
    manifest = build_run_manifest(
        run_id="r", runner="scripts/csx_srb_benchmark.py",
        runner_sha256="66" * 32, environment=ENV, frozen_tree=TREE,
        inputs={"file:backend/validation/external_recovery_model.py": {
            "sha256": "11" * 32, "kind": "reference_model",
            "input_class": "reference_verdict"}},
        reference_outputs={},
        implementation={"backend/app/exposure.py": "88" * 32})
    # Neither form of either path is supplied: a real miss is
    # still unknown, with the manifest's keys in unreadable.
    result = check_run_manifest(manifest, {})
    assert result["state"] == "unknown"
    assert result["unreadable"] == [
        "file:backend/app/exposure.py",
        "file:backend/validation/external_recovery_model.py"]


def test_l9_builder_normalizes_bare_path_keys():
    manifest = build_run_manifest(
        run_id="r", runner="scripts/csx_srb_benchmark.py",
        runner_sha256="66" * 32, environment=ENV, frozen_tree=TREE,
        inputs={}, reference_outputs={},
        implementation={"backend/app/exposure.py": "88" * 32})
    assert list(manifest["implementation"]) == ["file:backend/app/exposure.py"]
    assert manifest["implementation"]["file:backend/app/exposure.py"] == "88" * 32


# --- L-6: the run manifest pins its own builder ---

BUILDER_KEY = "file:scripts/csx_srb_manifest.py"


def _scratch_builder(tmp_path):
    """A copy of the real manifest module in a tmp scripts dir."""
    scripts_dir = tmp_path / "scripts"
    scripts_dir.mkdir()
    source = Path(__file__).with_name("csx_srb_manifest.py")
    target = scripts_dir / "csx_srb_manifest.py"
    target.write_bytes(source.read_bytes())
    return target


def _builder_manifest(builder_path):
    return build_run_manifest(
        run_id="r", runner="scripts/csx_srb_benchmark.py",
        runner_sha256="66" * 32, environment=ENV, frozen_tree=TREE,
        inputs={}, reference_outputs={},
        implementation={"scripts/csx_srb_manifest.py": file_sha256(builder_path)})


def test_l6_builder_byte_change_makes_manifest_stale(tmp_path):
    builder = _scratch_builder(tmp_path)
    manifest = _builder_manifest(builder)
    assert list(manifest["implementation"]) == [BUILDER_KEY]
    # Change exactly one byte in a comment: the hash moves even
    # though the behaviour does not -- the pin is on the bytes.
    content = builder.read_bytes()
    assert b"never trusted from storage" in content
    builder.write_bytes(content.replace(
        b"never trusted from storage", b"never trusted from storagf", 1))
    hashes = {BUILDER_KEY: file_sha256(builder)}
    result = check_run_manifest(manifest, hashes)
    assert result == {"state": "stale", "changed": [BUILDER_KEY],
                      "deleted": [], "unreadable": []}


def test_l6_builder_unchanged_manifest_is_current(tmp_path):
    builder = _scratch_builder(tmp_path)
    manifest = _builder_manifest(builder)
    hashes = {BUILDER_KEY: file_sha256(builder)}
    assert check_run_manifest(manifest, hashes) == {
        "state": "current", "changed": [], "deleted": [], "unreadable": []}


def test_l6_deleted_builder_is_stale_named(tmp_path):
    builder = _scratch_builder(tmp_path)
    manifest = _builder_manifest(builder)
    result = check_run_manifest(manifest, {BUILDER_KEY: DELETED})
    assert result["state"] == "stale"
    assert result["deleted"] == [BUILDER_KEY]


def test_l6_old_manifest_without_builder_entry_is_not_retroactively_stale(tmp_path):
    builder = _scratch_builder(tmp_path)
    manifest = build_run_manifest(
        run_id="r", runner="scripts/csx_srb_benchmark.py",
        runner_sha256="66" * 32, environment=ENV, frozen_tree=TREE,
        inputs={}, reference_outputs={},
        implementation={"backend/app/exposure.py": "88" * 32})
    assert BUILDER_KEY not in manifest["implementation"]
    assert "scripts/csx_srb_manifest.py" not in manifest["implementation"]
    hashes = {"file:backend/app/exposure.py": "88" * 32}
    assert check_run_manifest(manifest, hashes)["state"] == "current"


def test_l6_malformed_builder_entry_is_refused():
    with pytest.raises(ValueError, match="64-hex"):
        build_run_manifest(
            run_id="r", runner="scripts/csx_srb_benchmark.py",
            runner_sha256="66" * 32, environment=ENV, frozen_tree=TREE,
            inputs={}, reference_outputs={},
            implementation={"file:scripts/csx_srb_manifest.py": "not-a-hash"})
    with pytest.raises(ValueError, match="needs a 64-hex sha256"):
        build_run_manifest(
            run_id="r", runner="scripts/csx_srb_benchmark.py",
            runner_sha256="66" * 32, environment=ENV, frozen_tree=TREE,
            inputs={}, reference_outputs={},
            implementation={"scripts/csx_srb_manifest.py": "not-a-hash"})


def test_input_class_counts():
    counts = manifest_input_classes(_manifest())
    assert counts["reference_verdict"] == 1
    assert counts["generated_model"] == 1
    assert counts["real_public_dataset"] == 1
    assert counts["local_collection"] == 0
    assert counts["lab_observation"] == 0
