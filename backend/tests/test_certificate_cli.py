"""Exercise the real offline verifier process and its untrusted JSON boundary."""
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from backend.app.engine import analyze_inventory
from backend.validation.certificates import canonical_sha256
from backend.validation.joint_recovery import _joint_fixture


ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "scripts/verify_strategy_certificate.py"


@pytest.fixture(scope="module")
def bundle():
    snapshot, contract, bounds = _joint_fixture(2, False)
    bounds["strategy_certificate"] = True
    bounds["containment_timing"]["recovery_containment"] = "strategy_specific"
    bounds["containment_timing"]["recovery"]["deadline_ticks"] = 12
    source = {"snapshot": snapshot, "contract": contract, "bounds": bounds}
    result = analyze_inventory(**source)
    capture = result["strategy"]["timed_model"]["strategy_certificate"]
    assert capture["status"] == "available", capture
    # The production graph contains tuple observations until it crosses its
    # JSON export boundary. Compare exactly the exported representation.
    return json.loads(json.dumps({"schema_version": 1, "analysis_id": "local-generated-analysis",
                                  "certificate": capture["certificate"], "expected_inputs": source}))


def write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def run_cli(path, *args, cwd=None):
    actual = subprocess.run([sys.executable, str(CLI), "--bundle", str(path), *map(str, args)],
                            cwd=cwd or ROOT, capture_output=True, text=True, timeout=15)
    assert "Traceback" not in actual.stderr, actual.stderr
    return actual, json.loads(actual.stdout)


def assert_no_proof(result):
    for field in ("verified", "model_policy_verified", "model_recovery_strategy_verified",
                  "model_overall_restore_deadline_verified", "live_cloud_verified",
                  "provider_conformance_verified", "certificate_authenticity_verified"):
        assert result[field] is False


def test_cli_verifies_export_in_an_unrelated_working_directory(tmp_path, bundle):
    path = write_json(tmp_path / "bundle.json", bundle)
    output = tmp_path / "result.json"
    actual, result = run_cli(path, "--output", output, cwd=tmp_path)
    assert actual.returncode == 0 and actual.stderr == ""
    assert result["status"] == "verified" and result["verified"]
    assert result["input_anchor"] == "bundled_facts"
    assert not result["expected_inputs_independently_supplied"]
    assert not result["input_authenticity_verified"]
    assert not result["certificate_authenticity_verified"]
    assert not result["live_cloud_verified"] and not result["provider_conformance_verified"]
    assert json.loads(output.read_text()) == result
    assert json.loads(path.read_text()) == bundle


@pytest.mark.parametrize("mutation", ["missing_edge", "input_hash"])
def test_cli_rejects_tampered_graph_and_input_binding(tmp_path, bundle, mutation):
    altered = deepcopy(bundle)
    if mutation == "missing_edge":
        next(node for node in altered["certificate"]["nodes"] if node["branches"])["branches"].pop()
    else:
        altered["certificate"]["inputs_sha256"]["snapshot"] = "0" * 64
    actual, result = run_cli(write_json(tmp_path / "bundle.json", altered))
    assert actual.returncode == 2 and result["status"] == "invalid"
    assert_no_proof(result)


def test_external_inputs_replace_all_bundled_facts(tmp_path, bundle):
    altered = deepcopy(bundle)
    # Harmless metadata still changes the content binding. Verification using
    # bundled facts rejects it; independently supplied original facts pass.
    for value in altered["expected_inputs"].values():
        value["untrusted_bundle_metadata"] = "do not use these facts"
    path = write_json(tmp_path / "bundle.json", altered)
    rejected, rejection = run_cli(path)
    assert rejected.returncode == 2 and rejection["status"] == "invalid"
    expected = write_json(tmp_path / "pinned.json", bundle["expected_inputs"])
    actual, result = run_cli(path, "--expected-inputs", expected)
    assert actual.returncode == 0 and result["status"] == "verified"
    assert result["input_anchor"] == "external_expected_inputs"
    assert result["expected_inputs_independently_supplied"]
    assert not result["input_authenticity_verified"]


def test_external_inputs_cannot_be_bypassed_by_rehashed_bundled_facts(tmp_path, bundle):
    altered = deepcopy(bundle)
    altered["expected_inputs"]["bounds"]["attack_depth"] += 1
    altered["certificate"]["inputs_sha256"]["bounds"] = canonical_sha256(altered["expected_inputs"]["bounds"])
    pinned = write_json(tmp_path / "pinned.json", bundle["expected_inputs"])
    actual, result = run_cli(write_json(tmp_path / "bundle.json", altered), "--expected-inputs", pinned)
    assert actual.returncode == 2 and result["status"] == "invalid"
    assert_no_proof(result)


def test_cli_reports_unsupported_nonempty_validation_context(tmp_path, bundle):
    altered = deepcopy(bundle)
    contract = altered["expected_inputs"]["contract"]
    contract["validation"]["required_actions"][0]["context"] = {"aws:RequestedRegion": contract["destination"]["region"]}
    altered["certificate"]["inputs_sha256"]["contract"] = canonical_sha256(contract)
    actual, result = run_cli(write_json(tmp_path / "bundle.json", altered))
    assert actual.returncode == 3 and result["status"] == "unsupported"
    assert_no_proof(result)


def test_cli_reports_unknown_when_local_replay_budget_expires(tmp_path, bundle):
    actual, result = run_cli(write_json(tmp_path / "bundle.json", bundle), "--max-states", "1")
    assert actual.returncode == 4 and result["status"] == "unknown"
    assert_no_proof(result)


@pytest.mark.parametrize("raw", [
    '{"secret-token":"private-value",',
    '{"schema_version":1,"schema_version":1}',
    '{"value":NaN}', '{"value":Infinity}', '{"value":-Infinity}', '{"value":1e100000}',
    '[' * 2000 + '0' + ']' * 2000,
])
def test_malformed_json_is_rejected_without_echoing_private_source(tmp_path, raw):
    path = tmp_path / "secret-path-private-value.json"
    path.write_text(raw)
    actual, result = run_cli(path)
    assert actual.returncode == 2 and result["status"] == "invalid"
    assert_no_proof(result)
    assert "private-value" not in actual.stdout + actual.stderr
    assert str(path) not in actual.stdout + actual.stderr


@pytest.mark.parametrize("field,value", [
    ("schema_version", True), ("schema_version", 2), ("analysis_id", ""),
    ("analysis_id", "x" * 513), ("certificate", []), ("expected_inputs", []),
    ("expected_inputs", {"snapshot": {}, "contract": {}}),
    ("expected_inputs", {"snapshot": {}, "contract": {}, "bounds": {}, "extra": {}}),
    ("expected_inputs", {"snapshot": [], "contract": {}, "bounds": {}}),
])
def test_invalid_bundle_schema_is_rejected(tmp_path, bundle, field, value):
    changed = deepcopy(bundle)
    changed[field] = value
    actual, result = run_cli(write_json(tmp_path / "bundle.json", changed))
    assert actual.returncode == 2 and result["status"] == "invalid"
    assert_no_proof(result)


def test_duplicate_nested_expected_inputs_are_rejected(tmp_path, bundle):
    path = write_json(tmp_path / "bundle.json", bundle)
    expected = tmp_path / "pinned.json"
    expected.write_text('{"snapshot":{"nested":1,"nested":2},"contract":{},"bounds":{}}')
    actual, result = run_cli(path, "--expected-inputs", expected)
    assert actual.returncode == 2 and "Duplicate" in result["reason"]
    assert_no_proof(result)


@pytest.mark.parametrize("external", [False, True])
def test_file_size_is_rejected_before_json_loading(tmp_path, bundle, external):
    huge = tmp_path / "oversized.json"
    with huge.open("wb") as target:
        target.truncate(25 * 1024 * 1024 + 1)
    path = write_json(tmp_path / "bundle.json", bundle) if external else huge
    actual, result = run_cli(path, *( ["--expected-inputs", huge] if external else []))
    assert actual.returncode == 2 and "byte limit" in result["reason"]
    assert_no_proof(result)


def test_canonical_certificate_has_a_separate_fixed_byte_limit(tmp_path, bundle):
    changed = deepcopy(bundle)
    changed["certificate"]["engine_version"] = "x" * (16 * 1024 * 1024)
    actual, result = run_cli(write_json(tmp_path / "bundle.json", changed))
    assert actual.returncode == 4 and result["status"] == "unknown"
    assert "byte limit" in result["reason"]
    assert_no_proof(result)


@pytest.mark.parametrize("kind", ["directory", "fifo", "missing"])
def test_only_regular_existing_local_files_are_read(tmp_path, kind):
    path = tmp_path / "source"
    if kind == "directory":
        path.mkdir()
    elif kind == "fifo":
        os.mkfifo(path)
    actual, result = run_cli(path)
    assert actual.returncode == 2 and result["status"] == "invalid"
    assert_no_proof(result)


@pytest.mark.parametrize("linked", ["same_path", "symlink", "hardlink"])
def test_output_cannot_overwrite_its_source(tmp_path, bundle, linked):
    path = write_json(tmp_path / "bundle.json", bundle)
    output = path
    if linked != "same_path":
        output = tmp_path / "output.json"
        output.symlink_to(path) if linked == "symlink" else os.link(path, output)
    actual, result = run_cli(path, "--output", output)
    assert actual.returncode == 2 and result["status"] == "invalid"
    assert "different" in result["reason"]
    assert json.loads(path.read_text()) == bundle
    assert_no_proof(result)


def test_output_cannot_overwrite_external_pinned_inputs(tmp_path, bundle):
    path = write_json(tmp_path / "bundle.json", bundle)
    expected = write_json(tmp_path / "pinned.json", bundle["expected_inputs"])
    actual, result = run_cli(path, "--expected-inputs", expected, "--output", expected)
    assert actual.returncode == 2 and result["status"] == "invalid"
    assert json.loads(expected.read_text()) == bundle["expected_inputs"]
    assert_no_proof(result)


@pytest.mark.parametrize("argument,value", [
    ("--timeout-seconds", "nan"), ("--timeout-seconds", "inf"), ("--timeout-seconds", "0"),
    ("--timeout-seconds", "121"), ("--max-states", "0"), ("--max-states", "1000001"),
    ("--max-nodes", "100001"), ("--max-edges", "500001"),
])
def test_verifier_work_limits_are_bounded(tmp_path, bundle, argument, value):
    path = write_json(tmp_path / "bundle.json", bundle)
    actual = subprocess.run([sys.executable, str(CLI), "--bundle", str(path), argument, value],
                            capture_output=True, text=True, timeout=15)
    assert actual.returncode == 2 and "error:" in actual.stderr
    assert actual.stdout == "" and "Traceback" not in actual.stderr


def test_help_explains_offline_scope_pinning_and_exit_codes():
    actual = subprocess.run([sys.executable, str(CLI), "--help"], capture_output=True, text=True, timeout=15)
    assert actual.returncode == 0
    for phrase in ("without cloud access", "--expected-inputs", "0 verified", "3 unsupported", "4 unknown"):
        assert phrase in actual.stdout
