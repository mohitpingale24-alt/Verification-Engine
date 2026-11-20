"""Retained finite comparisons must not promote missing or failed evidence."""
from copy import deepcopy
import json

import pytest

from backend.validation.requalification_cases import generated_requalification_cases
from scripts import validate_requalification as evaluation


def select_cases(monkeypatch, *changes):
    by_change = {case["change"]: case for case in generated_requalification_cases()
                 if case["base_id"] == "single_direct"}
    cases = [deepcopy(by_change[change]) for change in changes]
    monkeypatch.setattr(evaluation, "generated_requalification_cases", lambda: deepcopy(cases))
    return cases


def test_actual_frozen_subset_keeps_replay_refusal_and_corruption_separate(monkeypatch):
    cases = select_cases(monkeypatch, "unchanged", "display_labels", "revoke_restore",
                         "conditional_policy", "collection_clock", "missing_branch")
    original = deepcopy(cases)
    checkpoints = []
    report = evaluation.run(repetitions=1, checkpoint=lambda record: checkpoints.append(deepcopy(record)))
    assert cases == original
    assert report["status"] == "passed", report["summary"]
    assert report["sources_unchanged"]
    summary = report["summary"]
    assert summary["cases"] == summary["attempted_rows"] == 6
    assert summary["comparisons"] == 5
    assert summary["conservative_refusals"] == 1
    assert summary["false_approvals"] == 0
    assert summary["corruption_cases"] == summary["corruptions_rejected"] == 1
    assert summary["runner_errors"] == summary["baseline_failed_rows"] == 0
    assert summary["cases_with_predicate_hits"] == 2
    rows = {row["change"]: row for row in report["rows"]}
    assert rows["revoke_restore"]["full_replay"]["status"] == "invalid"
    assert rows["conditional_policy"]["full_replay"]["status"] == "unsupported"
    assert rows["collection_clock"]["reuse_result"]["status"] == "reanalysis_required"
    assert rows["missing_branch"]["baseline_verification"]["status"] == "invalid"
    assert rows["missing_branch"]["reuse_result"]["status"] == "baseline_unverified"
    assert rows["revoke_restore"]["raw_identifier_reuse_negative_control"]["false_approval_against_invalid_replay"]
    preparation = report["bases"]["single_direct"]["preparation_seconds"]
    for name in ("unchanged", "display_labels"):
        row = rows[name]
        assert row["export_uncached_replay"]["status"] == "verified"
        assert "candidate_certificate" not in row["reuse_result"]
        assert len(row["reuse_result"]["candidate_certificate_sha256"]) == 64
        assert row["reuse_result"]["verification"]["visited_nodes"] == len(report["bases"]["single_direct"]["certificate"]["nodes"])
        assert row["timings_seconds"]["reuse_with_baseline_preparation"]["samples"][0] == pytest.approx(
            preparation + row["timings_seconds"]["reuse"]["samples"][0])
    assert checkpoints[0]["status"] == "running" and checkpoints[0]["rows"] == []
    assert len(checkpoints[-1]["rows"]) == len(cases)
    assert report["case_manifest_sha256"] == evaluation.canonical_sha256(cases)
    assert report["source_manifest"]["files"]["backend/validation/requalification_cases.py"]


@pytest.mark.parametrize("kind", ["missing_branch", "remove_first_branch", "invented_branch", "changed_action", "input_hash"])
def test_corruption_names_produce_invalid_baselines_without_changing_source(monkeypatch, kind):
    cases = select_cases(monkeypatch, "unchanged", "missing_branch")
    cases[1]["certificate_mutation"] = kind
    before = deepcopy(cases)
    report = evaluation.run(repetitions=1)
    assert report["status"] == "passed", report["summary"]
    assert report["summary"]["corruptions_rejected"] == 1
    assert report["rows"][1]["baseline_verification"]["status"] == "invalid"
    assert report["rows"][1]["reuse_result"]["model_policy_verified"] is False
    assert cases == before


def test_missing_baseline_certificate_retains_every_row_without_claiming_rejection(monkeypatch):
    select_cases(monkeypatch, "unchanged", "missing_branch")
    monkeypatch.setattr(evaluation, "analyze_inventory", lambda **_: {"strategy": {"timed_model": {
        "model_status": "unknown", "strategy_certificate": {"status": "unavailable"}}}})
    report = evaluation.run(repetitions=1)
    assert report["status"] == "failed"
    assert report["summary"]["attempted_rows"] == report["summary"]["baseline_failed_rows"] == 2
    assert report["summary"]["corruption_cases"] == 1
    assert report["summary"]["corruptions_rejected"] == report["summary"]["false_approvals"] == 0
    assert all(row["status"] == "baseline_failed" for row in report["rows"])
    assert report["summary"]["errors"]


def test_runner_exception_is_retained_and_later_cases_still_run(monkeypatch):
    cases = select_cases(monkeypatch, "unchanged", "missing_branch", "display_labels")
    cases[1]["certificate_mutation"] = "not_a_declared_mutation"
    checkpoints = []
    report = evaluation.run(repetitions=1, checkpoint=lambda record: checkpoints.append(deepcopy(record)))
    assert report["status"] == "failed"
    assert report["summary"]["attempted_rows"] == 3
    assert report["summary"]["runner_errors"] == 1
    assert report["summary"]["comparisons"] == 2
    assert report["summary"]["corruptions_rejected"] == 0
    assert report["rows"][1]["status"] == "runner_error"
    assert report["rows"][1]["error_type"] == "ValueError"
    assert report["rows"][2]["reuse_result"]["status"] == "verified"
    assert len(checkpoints[-1]["rows"]) == 3


def test_source_changes_prevent_a_passing_report(monkeypatch):
    select_cases(monkeypatch, "unchanged")
    original_manifest = evaluation.source_manifest
    calls = 0

    def changed_manifest(paths):
        nonlocal calls
        calls += 1
        result = original_manifest(paths)
        if calls > 1:
            result["combined_sha256"] = "0" * 64
        return result

    monkeypatch.setattr(evaluation, "source_manifest", changed_manifest)
    report = evaluation.run(repetitions=1)
    assert report["status"] == "failed"
    assert report["sources_unchanged"] is False
    assert report["summary"]["comparisons"] == 1


def test_unknown_corruption_is_not_counted_as_confirmed_rejection(monkeypatch):
    select_cases(monkeypatch, "unchanged", "missing_branch")
    session_type = evaluation.ModelRequalificationSession
    calls = 0

    class UnresolvedNegative:
        baseline_result = {"status": "unknown", "verified": False}

        def requalify(self, **_):
            return {"status": "baseline_unverified", "model_policy_verified": False}

    def session_factory(*args, **kwargs):
        nonlocal calls
        calls += 1
        return session_type(*args, **kwargs) if calls == 1 else UnresolvedNegative()

    monkeypatch.setattr(evaluation, "ModelRequalificationSession", session_factory)
    report = evaluation.run(repetitions=1)
    assert report["status"] == "failed"
    assert report["summary"]["corruptions_rejected"] == 0
    assert any("not conclusively rejected" in error for error in report["summary"]["errors"])


def test_cli_keeps_failed_attempts_and_refuses_to_overwrite_existing_evidence(monkeypatch, tmp_path):
    select_cases(monkeypatch, "unchanged", "missing_branch")
    monkeypatch.setattr(evaluation, "analyze_inventory", lambda **_: (_ for _ in ()).throw(RuntimeError("intentional test failure")))
    output = tmp_path / "comparison.json"
    assert evaluation.main(["--output", str(output), "--repetitions", "1"]) == 1
    recorded = json.loads(output.read_text())
    assert recorded["status"] == "failed"
    assert recorded["summary"]["runner_errors"] == 2
    progress = [json.loads(line) for line in output.with_suffix(".json.progress.jsonl").read_text().splitlines()]
    assert len([event for event in progress if event.get("event") == "case"]) == 2
    assert progress[-1]["event"] == "finished" and progress[-1]["status"] == "failed"
    original_bytes = output.read_bytes()
    with pytest.raises(SystemExit):
        evaluation.main(["--output", str(output), "--repetitions", "1"])
    assert output.read_bytes() == original_bytes
