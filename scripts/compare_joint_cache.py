"""Compare complete joint outputs with the archived engine before LRU caches.

This is a production-to-production regression comparison, not an independent
oracle or a performance benchmark. Both engines receive exactly the same
deep-copied generated inputs and bounds. No AWS or application DB I/O occurs.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import importlib.util
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import platform
import stat
import sys
from tempfile import TemporaryDirectory
from types import ModuleType
from uuid import uuid4
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app.engine import analyze_inventory
from backend.app.engine.analysis import VERSION
from backend.app import schemas as shared_schemas
from backend.validation.authority_recovery import generated_authority_recovery_cases
from backend.validation.joint_recovery import generated_joint_recovery_cases
from backend.validation.shared_key_recovery import generated_shared_key_recovery_cases
from backend.validation.reporting import source_manifest
from scripts.benchmark_joint_recovery import make_joint_inputs

BASELINE_ARCHIVE = ROOT / "artifacts/validation/baselines/engine-1.3.1.zip"
BASELINE_MEMBERS = frozenset({"__init__.py", "analysis.py", "common_recovery.py", "containment.py",
                              "hardening.py", "inventory.py", "policy.py", "timed.py"})
EXTRA_SOURCES = ("scripts/compare_joint_cache.py", "scripts/benchmark_joint_recovery.py",
                 "scripts/benchmark_engine.py", "backend/validation/joint_recovery.py",
                 "backend/validation/shared_key_recovery.py", "backend/validation/authority_recovery.py",
                 "backend/validation/reference.py", "backend/validation/reporting.py",
                 "backend/tests/test_joint_cache_validation.py", "backend/app/schemas.py")
# These exact fields are created from process monotonic clocks by the analysis,
# atomic strategy and timed strategy wrappers. Modeled tick counts, declared
# operation delays, measurements supplied in inputs, RTO evidence and all
# other fields retain their meaning and are compared without modification.
IGNORED_PATHS = (("evidence", "engine_version"),
                 ("summary", "duration_seconds"),
                 ("strategy", "duration_seconds"),
                 ("strategy", "timed_model", "duration_seconds"))


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def fingerprint(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def pointer(path):
    return "/" + "/".join(str(part).replace("~", "~0").replace("/", "~1") for part in path)


def normalize_output(result):
    """Copy and omit only the four explicitly inspected volatile fields."""
    normalized, ignored = deepcopy(result), []
    for path in IGNORED_PATHS:
        cursor = normalized
        for part in path[:-1]:
            if not isinstance(cursor, dict) or part not in cursor:
                cursor = None
                break
            cursor = cursor[part]
        if isinstance(cursor, dict) and path[-1] in cursor:
            del cursor[path[-1]]
            ignored.append(pointer(path))
    return normalized, ignored


def output_differences(baseline, current, path=()):
    """Return exact paths of changed JSON values, preserving list order/type."""
    if type(baseline) is not type(current):
        return [{"path": pointer(path), "kind": "type", "baseline": baseline, "current": current}]
    if isinstance(baseline, dict):
        differences = []
        for key in sorted(set(baseline) | set(current)):
            if key not in baseline or key not in current:
                differences.append({"path": pointer((*path, key)), "kind": "missing",
                                    "baseline_present": key in baseline, "current_present": key in current,
                                    "baseline": baseline.get(key), "current": current.get(key)})
            else:
                differences.extend(output_differences(baseline[key], current[key], (*path, key)))
        return differences
    if isinstance(baseline, list):
        differences = []
        if len(baseline) != len(current):
            differences.append({"path": pointer(path), "kind": "length", "baseline": len(baseline), "current": len(current)})
        for index, (left, right) in enumerate(zip(baseline, current)):
            differences.extend(output_differences(left, right, (*path, index)))
        return differences
    return [] if baseline == current else [{"path": pointer(path), "kind": "value", "baseline": baseline, "current": current}]


def extract_baseline(archive_path, directory):
    """Validate exact flat archive members before any temporary extraction."""
    archive_path, directory = Path(archive_path), Path(directory)
    archive_bytes = archive_path.read_bytes()
    archive_hash = hashlib.sha256(archive_bytes).hexdigest()
    with ZipFile(BytesIO(archive_bytes)) as archive:
        members = archive.infolist()
        if len(members) != len(BASELINE_MEMBERS) or {member.filename for member in members} != BASELINE_MEMBERS:
            raise ValueError("Baseline archive must contain exactly the eight expected flat engine files")
        if len({member.filename for member in members}) != len(members):
            raise ValueError("Duplicate baseline archive names are forbidden")
        content = {}
        for member in members:
            name = PurePosixPath(member.filename)
            mode = member.external_attr >> 16
            if (name.is_absolute() or len(name.parts) != 1 or name.name != member.filename
                    or member.is_dir() or stat.S_ISLNK(mode) or member.flag_bits & 1
                    or not 0 < member.file_size <= 1_000_000):
                raise ValueError("Unsafe baseline archive entry")
            content[member.filename] = archive.read(member)
        if sum(len(value) for value in content.values()) > 4_000_000:
            raise ValueError("Baseline archive exceeds bounded source size")
    if hashlib.sha256(archive_path.read_bytes()).hexdigest() != archive_hash:
        raise ValueError("Baseline archive changed while it was read")
    directory.mkdir(parents=True, exist_ok=True)
    for name, value in content.items():
        (directory / name).write_bytes(value)
    file_hashes = {name: hashlib.sha256(value).hexdigest() for name, value in sorted(content.items())}
    return {"path": str(archive_path.resolve()), "archive_sha256": archive_hash,
            "source_files": file_hashes, "combined_source_sha256": fingerprint(file_hashes),
            "extraction_policy": "Exact eight flat .py files, bounded sizes, no paths/directories/symlinks/encryption/duplicates; temporary isolated package"}


@contextmanager
def baseline_engine(archive_path=BASELINE_ARCHIVE):
    """Load archived relative imports under a private temporary package name."""
    namespace = "_csx_cache_baseline_" + uuid4().hex
    with TemporaryDirectory(prefix="csx-joint-cache-baseline-") as temporary:
        directory = Path(temporary) / "engine"
        manifest = extract_baseline(archive_path, directory)
        # The archive intentionally contains engine sources only. Its timed
        # wrapper imports the parent's schema, so both production engines use
        # the same current schema dependency (hashed and disclosed), while all
        # archived engine modules retain a separate private namespace.
        parent = ModuleType(namespace)
        parent.__path__ = [str(Path(temporary))]
        sys.modules[namespace] = parent
        sys.modules[namespace + ".schemas"] = shared_schemas
        package = namespace + ".engine"
        spec = importlib.util.spec_from_file_location(package, directory / "__init__.py",
                                                     submodule_search_locations=[str(directory)])
        module = importlib.util.module_from_spec(spec)
        sys.modules[package] = module
        try:
            spec.loader.exec_module(module)
            version = sys.modules[package + ".analysis"].VERSION
            if version != "1.3.1":
                raise ValueError("Baseline archive does not declare engine 1.3.1")
            manifest["engine_version"] = version
            manifest["shared_schema_dependency"] = {
                "path": "backend/app/schemas.py",
                "sha256": hashlib.sha256((ROOT / "backend/app/schemas.py").read_bytes()).hexdigest(),
                "scope": "Both engines use the identical current schema; the archive contains engine code only, not a historical schema snapshot"}
            yield module.analyze_inventory, manifest
        finally:
            for name in tuple(sys.modules):
                if name == namespace or name.startswith(namespace + "."):
                    del sys.modules[name]


def generated_comparison_cases():
    for suite, generator in (("joint", generated_joint_recovery_cases),
                             ("shared", generated_shared_key_recovery_cases),
                             ("acquired_role", generated_authority_recovery_cases)):
        for case in generator():
            yield {"id": suite + "::" + case["id"], "suite": suite, "family": case["family"],
                   "input_kind": case["input_kind"],
                   "inputs": {key: case[key] for key in ("snapshot", "contract", "bounds")}}
    # Conservation cases stay inside the unchanged three-second budget. The
    # 1000-alternative timing-bound runs are excluded from this semantic check.
    for size in (1, 10, 100):
        for topology in ("distinct", "shared"):
            case = {"id": f"conservation-{topology}-{size}", "size": size, "topology": topology,
                    "bounds": {"attack_depth": 1, "recovery_depth": 8, "max_states": 20000, "timeout_seconds": 3}}
            snapshot, contract, bounds = make_joint_inputs(case, "000000000001", "us-east-1")
            yield {"id": case["id"], "suite": "generated_size", "family": f"{topology}_physical_keys",
                   "input_kind": "generated_model_test", "size": size, "topology": topology,
                   "inputs": {"snapshot": snapshot, "contract": contract, "bounds": bounds}}


def compare_case(case, baseline_analyze, current_analyze=analyze_inventory):
    original_inputs = deepcopy(case["inputs"])
    original_hash = fingerprint(original_inputs)
    baseline_inputs, current_inputs = deepcopy(original_inputs), deepcopy(original_inputs)
    baseline_result = baseline_analyze(**baseline_inputs)
    current_result = current_analyze(**current_inputs)
    baseline_semantics, baseline_ignored = normalize_output(baseline_result)
    current_semantics, current_ignored = normalize_output(current_result)
    differences = output_differences(baseline_semantics, current_semantics)
    equivalent = not differences and canonical(baseline_semantics) == canonical(current_semantics)
    inputs_unchanged = (fingerprint(case["inputs"]) == original_hash
                        and fingerprint(baseline_inputs) == original_hash
                        and fingerprint(current_inputs) == original_hash)
    flags = ("actual_aws_mode_b_verified", "recovery_strategy_verified", "overall_restore_deadline_verified")
    provider_flags_false = all(result["summary"]["live_cloud_verified"] is False
                               and all(result["strategy"]["timed_model"][flag] is False for flag in flags)
                               for result in (baseline_result, current_result))
    return {**{key: value for key, value in case.items() if key != "inputs"},
            "inputs": original_inputs, "input_sha256": original_hash, "inputs_unchanged": inputs_unchanged,
            "same_input_and_bounds_supplied": fingerprint(baseline_inputs) == fingerprint(current_inputs) == original_hash,
            "baseline_output_sha256": fingerprint(baseline_result), "current_output_sha256": fingerprint(current_result),
            "baseline_normalized_sha256": fingerprint(baseline_semantics), "current_normalized_sha256": fingerprint(current_semantics),
            "baseline_ignored_paths": baseline_ignored, "current_ignored_paths": current_ignored,
            "all_remaining_output_fields_equal": equivalent, "differences": differences,
            "provider_flags_remain_unverified": provider_flags_false,
            "baseline_output": baseline_result, "current_output": current_result,
            "validation_passed": equivalent and inputs_unchanged and provider_flags_false}


def build_report(archive_path=BASELINE_ARCHIVE, cases=None):
    before = source_manifest(EXTRA_SOURCES)
    with baseline_engine(archive_path) as (baseline_analyze, manifest):
        rows = [compare_case(case, baseline_analyze) for case in (generated_comparison_cases() if cases is None else cases)]
    after = source_manifest(EXTRA_SOURCES)
    archive_unchanged = hashlib.sha256(Path(archive_path).read_bytes()).hexdigest() == manifest["archive_sha256"]
    counts = {}
    for row in rows:
        counts[row["suite"]] = counts.get(row["suite"], 0) + 1
    summary = {"cases": len(rows), "suite_counts": counts,
               "complete_output_agreements": sum(row["all_remaining_output_fields_equal"] for row in rows),
               "complete_output_disagreements": sum(not row["all_remaining_output_fields_equal"] for row in rows),
               "inputs_unchanged_cases": sum(row["inputs_unchanged"] for row in rows),
               "provider_flags_unverified_cases": sum(row["provider_flags_remain_unverified"] for row in rows),
               "baseline_timed_unknown_cases": sum(row["baseline_output"]["strategy"]["timed_model"]["model_status"] == "unknown" for row in rows),
               "current_timed_unknown_cases": sum(row["current_output"]["strategy"]["timed_model"]["model_status"] == "unknown" for row in rows),
               "validation_passed_cases": sum(row["validation_passed"] for row in rows)}
    return {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
            "evidence_kind": "generated_production_to_production_semantic_regression",
            "baseline_engine_version": manifest["engine_version"], "current_engine_version": VERSION,
            "baseline": manifest, "sources": before, "sources_unchanged_during_run": after == before,
            "archive_unchanged_during_run": archive_unchanged,
            "environment": {"python": platform.python_version(), "platform": platform.platform()},
            "ignored_output_paths": [pointer(path) for path in IGNORED_PATHS],
            "ignored_path_rationale": "Engine version labels differ intentionally; the three duration_seconds fields measure actual analysis-wrapper runtime. No modeled elapsed ticks/seconds, declared operation durations, deadline, RTO evidence, counters, uncertainty, plan, policy, graph, hashes or provider flags are omitted.",
            "comparison_scope": "Entire returned JSON objects including all keys, list order and primitive types after only the four exact ignored paths. Raw complete baseline/current outputs and input/output hashes are retained for each case.",
            "claim_scope": "Cache conservation for these exact finite generated inputs and unchanged limits only. Both sides are production engine implementations, so agreement is regression evidence, not oracle independence, a proof for arbitrary inputs, provider validation or a performance speedup. Unsupported-oracle and unknown cases remain production-to-production comparisons here. No 1000-alternative performance claim is inferred.",
            "aws_calls": 0, "application_database_writes": 0, "summary": summary, "cases": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=BASELINE_ARCHIVE)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/validation/joint-cache-conservation-20261011.json")
    args = parser.parse_args()
    report = build_report(args.archive)
    report["report_payload_sha256"] = fingerprint(report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"report": str(args.output.resolve()), **report["summary"],
                      "sources_unchanged_during_run": report["sources_unchanged_during_run"],
                      "archive_unchanged_during_run": report["archive_unchanged_during_run"],
                      "disagreement_ids": [row["id"] for row in report["cases"] if not row["all_remaining_output_fields_equal"]]}))
    return 0 if report["sources_unchanged_during_run"] and report["archive_unchanged_during_run"] and all(row["validation_passed"] for row in report["cases"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
