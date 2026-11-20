"""Exact full-output cache regression and bounded archive loading checks."""
from copy import deepcopy
from pathlib import Path
import stat
import sys
from zipfile import ZipFile, ZipInfo

import pytest

from scripts.compare_joint_cache import (
    BASELINE_ARCHIVE, BASELINE_MEMBERS, IGNORED_PATHS, baseline_engine,
    build_report, compare_case, extract_baseline, fingerprint,
    generated_comparison_cases, normalize_output, output_differences)

CASES = list(generated_comparison_cases())


@pytest.fixture(scope="module")
def baseline_analyze():
    with baseline_engine() as (analyze, manifest):
        assert manifest["engine_version"] == "1.3.1"
        yield analyze


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_lru_preserves_every_complete_joined_output_field(case, baseline_analyze):
    original = deepcopy(case)
    row = compare_case(case, baseline_analyze)
    assert row["all_remaining_output_fields_equal"], (case["id"], row["differences"])
    assert row["baseline_normalized_sha256"] == row["current_normalized_sha256"]
    assert row["inputs_unchanged"] and row["same_input_and_bounds_supplied"]
    assert row["provider_flags_remain_unverified"] and row["validation_passed"]
    assert case == original


def test_matrix_contains_prior_oracles_and_only_bounded_size_conservation_cases():
    counts = {suite: sum(case["suite"] == suite for case in CASES)
              for suite in {case["suite"] for case in CASES}}
    assert counts["joint"] == 194
    assert counts["shared"] == 155
    assert counts["acquired_role"] >= 100
    assert counts["generated_size"] == 6
    sizes = [case for case in CASES if case["suite"] == "generated_size"]
    assert {(case["size"], case["topology"]) for case in sizes} == {
        (size, topology) for size in (1, 10, 100) for topology in ("distinct", "shared")}
    assert all(case["inputs"]["bounds"]["timeout_seconds"] == 3 for case in sizes)
    assert all(case["inputs"]["bounds"]["max_states"] == 20000 for case in sizes)


def test_normalization_omits_only_exact_inspected_runtime_paths_and_version():
    original = {"evidence": {"engine_version": "1.3.2", "snapshot_sha256": "retained"},
                "summary": {"duration_seconds": 0.2, "elapsed_seconds": 5, "analysis_complete": True},
                "strategy": {"duration_seconds": 0.1, "timed_model": {
                    "duration_seconds": 0.03, "elapsed_seconds": 3, "deadline_ticks": 4,
                    "operation_delays": {"kms:EnableKey": {"min_ticks": 0, "max_ticks": 2}}}},
                "recovery_plans": [{"rto": {"duration_seconds": 123}}],
                "hardening": {"duration_seconds": 8}}
    preserved = deepcopy(original)
    result, ignored = normalize_output(original)
    assert original == preserved
    assert len(IGNORED_PATHS) == len(ignored) == 4
    assert result["summary"] == {"elapsed_seconds": 5, "analysis_complete": True}
    assert result["strategy"]["timed_model"]["elapsed_seconds"] == 3
    assert result["strategy"]["timed_model"]["deadline_ticks"] == 4
    assert result["strategy"]["timed_model"]["operation_delays"]["kms:EnableKey"]["max_ticks"] == 2
    assert result["recovery_plans"][0]["rto"]["duration_seconds"] == 123
    assert result["hardening"]["duration_seconds"] == 8
    assert result["evidence"]["snapshot_sha256"] == "retained"


@pytest.mark.parametrize("changed", [
    {"timed": {"winning": False, "ticks": 4}, "plans": ["a", "b"], "count": 1},
    {"timed": {"winning": True, "ticks": 5}, "plans": ["a", "b"], "count": 1},
    {"timed": {"winning": True, "ticks": 4}, "plans": ["b", "a"], "count": 1},
    {"timed": {"winning": True, "ticks": 4}, "plans": ["a"], "count": 1},
    {"timed": {"winning": True, "ticks": 4}, "plans": ["a", "b"], "count": True},
    {"timed": {"winning": True, "ticks": 4}, "plans": ["a", "b"], "count": 1.0},
    {"timed": {"winning": True, "ticks": 4}, "plans": ["a", "b"], "count": 1, "unknown": []},
])
def test_full_output_comparison_detects_nonlabel_semantic_changes(changed):
    original = {"timed": {"winning": True, "ticks": 4}, "plans": ["a", "b"], "count": 1}
    assert output_differences(original, changed)
    assert fingerprint(original) != fingerprint(changed)


def test_safe_flat_archive_extraction_hashes_every_original_file(tmp_path):
    manifest = extract_baseline(BASELINE_ARCHIVE, tmp_path / "engine")
    assert set(manifest["source_files"]) == BASELINE_MEMBERS
    assert len(manifest["archive_sha256"]) == len(manifest["combined_source_sha256"]) == 64
    assert {path.name for path in (tmp_path / "engine").iterdir()} == BASELINE_MEMBERS
    with ZipFile(BASELINE_ARCHIVE) as archive:
        for name in BASELINE_MEMBERS:
            assert (tmp_path / "engine" / name).read_bytes() == archive.read(name)


@pytest.mark.parametrize("kind", ["traversal", "absolute", "nested", "duplicate", "symlink", "oversize", "missing"])
def test_unsafe_archive_is_rejected_before_loading_or_extracting(tmp_path, kind):
    path, destination = tmp_path / "unsafe.zip", tmp_path / "extracted"
    with ZipFile(BASELINE_ARCHIVE) as archive:
        original = {name: archive.read(name) for name in BASELINE_MEMBERS}
    with ZipFile(path, "w") as archive:
        for name, content in original.items():
            if name == "analysis.py":
                if kind == "missing":
                    continue
                if kind in {"traversal", "absolute", "nested"}:
                    name = {"traversal": "../analysis.py", "absolute": "/analysis.py", "nested": "inner/analysis.py"}[kind]
                if kind == "oversize":
                    content = b" " * 1_000_001
                if kind == "symlink":
                    info = ZipInfo(name)
                    info.create_system = 3
                    info.external_attr = (stat.S_IFLNK | 0o777) << 16
                    archive.writestr(info, "../../target.py")
                    continue
            archive.writestr(name, content)
        if kind == "duplicate":
            with pytest.warns(UserWarning, match="Duplicate"):
                archive.writestr("analysis.py", original["analysis.py"])
    with pytest.raises(ValueError):
        extract_baseline(path, destination)
    assert not destination.exists()


def test_baseline_package_isolated_and_temporary_modules_cleaned_up():
    prefix = "_csx_cache_baseline_"
    prior = {name for name in sys.modules if name.startswith(prefix)}
    with baseline_engine() as (analyze, _):
        filename = Path(analyze.__globals__["__file__"])
        assert filename.exists()
        assert analyze.__module__.startswith(prefix)
        assert {name for name in sys.modules if name.startswith(prefix)} > prior
    assert not filename.exists()
    assert {name for name in sys.modules if name.startswith(prefix)} == prior


def test_conservation_report_retains_full_outputs_and_source_input_archive_hashes():
    report = build_report(cases=[CASES[0], next(case for case in CASES if case["id"] == "shared::missing-distinct-key-policy")])
    assert report["evidence_kind"] == "generated_production_to_production_semantic_regression"
    assert report["summary"]["complete_output_agreements"] == 2
    assert report["sources_unchanged_during_run"] and report["archive_unchanged_during_run"]
    assert report["aws_calls"] == report["application_database_writes"] == 0
    assert report["ignored_output_paths"] == ["/evidence/engine_version", "/summary/duration_seconds",
                                              "/strategy/duration_seconds", "/strategy/timed_model/duration_seconds"]
    assert report["baseline"]["engine_version"] == "1.3.1"
    for row in report["cases"]:
        assert fingerprint(row["inputs"]) == row["input_sha256"]
        assert fingerprint(row["baseline_output"]) == row["baseline_output_sha256"]
        assert fingerprint(row["current_output"]) == row["current_output_sha256"]
        assert row["baseline_normalized_sha256"] == row["current_normalized_sha256"]
    assert "regression" in report["claim_scope"] and "not oracle independence" in report["claim_scope"]
