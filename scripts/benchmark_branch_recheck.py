"""Compare branch rechecking with complete replay on a frozen generated matrix."""
from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
import json
from math import floor
from pathlib import Path
import platform
from statistics import median
import sys
from time import perf_counter_ns

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app.engine import analyze_inventory
from backend.validation.branch_recheck_cases import branch_recheck_case_manifest, generated_branch_recheck_cases
from backend.validation.certificates import canonical_sha256, verify_strategy_certificate
from backend.validation.reporting import source_manifest
from backend.validation.requalification import ModelRequalificationSession


_LIMITS = {"timeout_seconds": 10.0, "max_states": 200000, "max_nodes": 20000,
           "max_edges": 100000, "max_certificate_bytes": 16_777_216}
_METHODS = ("full_replay", "branch_recheck")
_REPLAY_FIELDS = ("status", "reason", "verified", "complete", "supported", "visited_nodes", "verified_edges",
                  "validated_terminals", "examined_states", "model_policy_verified", "certificate_sha256")
_BRANCH_FIELDS = ("reused_nodes", "recomputed_nodes", "reused_edges", "recomputed_edges")


def _timed(operation):
    started = perf_counter_ns()
    try:
        value = operation()
    except Exception as error:
        return None, {"elapsed_ns": perf_counter_ns() - started, "error_type": type(error).__name__, "error": str(error)}
    return value, {"elapsed_ns": perf_counter_ns() - started}


def _replay_details(result):
    return {key: result[key] for key in _REPLAY_FIELDS if key in result}


def _new_session(certificate, original):
    return ModelRequalificationSession(certificate, **original, **_LIMITS, dependency_mode="branch_dependencies")


def _complete_update(certificate, updated):
    # Both methods start from the same selected graph. Rebind input digests
    # inside the measured update because both methods consume raw updated facts.
    candidate = {**certificate, "inputs_sha256": {key: canonical_sha256(value) for key, value in updated.items()}}
    return verify_strategy_certificate(candidate, **updated, **_LIMITS)


def _prepare_base(case, repetitions):
    original = case["original_inputs"]
    analysis, synthesis = _timed(lambda: analyze_inventory(**deepcopy(original)))
    policy = None
    if analysis is not None:
        timed_model = analysis.get("strategy", {}).get("timed_model", {})
        capture = timed_model.get("strategy_certificate", {})
        synthesis.update(model_status=timed_model.get("model_status"), certificate_status=capture.get("status"))
        if capture.get("certificate") is not None:
            # Match the verifier's normal JSON import, including tuple/list representation.
            policy = json.loads(json.dumps(capture["certificate"], allow_nan=False))
    report = {"id": case["base_id"], "topology": case["topology"], "delay_width": case["delay_width"],
              "original_inputs": original, "synthesis": synthesis, "preparations": []}
    sessions = []
    if policy is not None:
        report.update(certificate=policy, nodes=len(policy["nodes"]),
                      edges=sum(len(node["branches"]) for node in policy["nodes"]))
        for _ in range(repetitions):
            session, preparation = _timed(lambda: _new_session(policy, original))
            if session is not None:
                preparation["baseline"] = _replay_details(session.baseline_result)
            sessions.append(session)
            report["preparations"].append(preparation)
    return report, policy, sessions


def _measure_update(case, policy, sessions, repetitions, index):
    original, updated = case["original_inputs"], case["updated_inputs"]
    row = {key: value for key, value in case.items() if key != "original_inputs"}
    row.update(attempts=[], errors=[])
    if policy is None:
        row["errors"].append("The synthesis run did not produce a baseline certificate")
        row["status"] = "baseline_unavailable"
        return row

    corrupt = case["certificate_mutation"]
    if corrupt:
        policy = deepcopy(policy)
        next(node for node in policy["nodes"] if node["branches"])["branches"].pop()

    def selective_update(sample, session):
        if corrupt:
            session, preparation = _timed(lambda: _new_session(policy, original))
            sample["damaged_baseline_preparation"] = preparation
            if session is not None:
                preparation["baseline"] = _replay_details(session.baseline_result)
        if session is None:
            return {"error": "No reusable baseline was constructed"}
        value, measured = _timed(lambda: session.requalify(**updated))
        if value is not None:
            measured.update(status=value["status"], model_policy_verified=value.get("model_policy_verified"),
                            verification=_replay_details(value.get("verification") or {}),
                            branch_replay=value.get("branch_replay"))
            certificate = value.get("candidate_certificate")
            if certificate is not None:
                measured["candidate_sha256"] = canonical_sha256(certificate)
        return measured

    for repetition in range(repetitions):
        order = _METHODS if (index + repetition) % 2 == 0 else _METHODS[::-1]
        sample = {"repeat": repetition + 1, "order": order}
        for method in order:
            if method == "branch_recheck":
                sample[method] = selective_update(sample, sessions[repetition])
            else:
                result, measured = _timed(lambda: _complete_update(policy, updated))
                if result is not None:
                    measured.update(_replay_details(result))
                sample[method] = measured
        full, selective = (sample[method] for method in _METHODS)
        false_approval = bool(selective.get("model_policy_verified") and full.get("status") != "verified")
        sample["false_approval"] = false_approval
        if corrupt:
            damaged_status = sample.get("damaged_baseline_preparation", {}).get("baseline", {}).get("status")
            sample["agreement"] = (full.get("status") == damaged_status == "invalid"
                                   and selective.get("status") == "baseline_unverified")
        else:
            sample["agreement"] = (full.get("status") is not None and full["status"] == selective.get("status")
                                   and full["model_policy_verified"] == selective.get("model_policy_verified"))
        if not sample["agreement"] or false_approval:
            row["errors"].append(f"Repetition {repetition + 1}: verdicts disagree")
        if selective.get("status") == "verified":
            # The uncached checker has verified exactly the emitted graph and
            # updated inputs when the canonical bytes match its reported hash.
            if selective.get("candidate_sha256") != full.get("certificate_sha256"):
                row["errors"].append(f"Repetition {repetition + 1}: exported policy differs from the oracle candidate")
            work = selective["branch_replay"]
            if not isinstance(work, dict) or not all(type(work.get(name)) is int and work[name] >= 0 for name in _BRANCH_FIELDS):
                row["errors"].append(f"Repetition {repetition + 1}: missing or malformed branch work counters")
            elif (work["reused_nodes"] + work["recomputed_nodes"] != full["visited_nodes"]
                  or work["reused_edges"] + work["recomputed_edges"] != full["verified_edges"]):
                row["errors"].append(f"Repetition {repetition + 1}: branch counters do not account for the selected graph")
        elif "candidate_sha256" in selective:
            row["errors"].append(f"Repetition {repetition + 1}: non-verified update exported a policy")
        row["attempts"].append(sample)
    for method in _METHODS:
        outcomes = {attempt[method].get("status") for attempt in row["attempts"]}
        if len(outcomes) != 1:
            row["errors"].append(f"{method} verdicts changed across repetitions")
    row["status"] = "failed" if row["errors"] else "checked"
    return row


def _summarize(rows, bases):
    attempts = [attempt for row in rows for attempt in row["attempts"]]
    summary = {"attempted_cases": len(rows), "attempted_pairs": len(attempts),
               "agreed_pairs": sum(attempt["agreement"] for attempt in attempts),
               "false_approvals": sum(attempt["false_approval"] for attempt in attempts),
               "corruption_pairs_rejected": sum(attempt["agreement"] for row in rows if row["certificate_mutation"]
                                                for attempt in row["attempts"]),
               "runner_error_rows": sum(row["status"] == "runner_error" for row in rows),
               "baseline_unavailable_rows": sum(row["status"] == "baseline_unavailable" for row in rows),
               "base_node_range": [min((base.get("nodes", 0) for base in bases.values()), default=0),
                                   max((base.get("nodes", 0) for base in bases.values()), default=0)],
               "base_edge_range": [min((base.get("edges", 0) for base in bases.values()), default=0),
                                   max((base.get("edges", 0) for base in bases.values()), default=0)],
               "by_change": {}, "by_delay_width_and_change": {}, "by_base_verified_update": {}}

    def measurements(eligible):
        pairs = [(row, attempt) for row in eligible if not row["certificate_mutation"]
                 for attempt in row["attempts"] if attempt["agreement"]]
        if not pairs:
            return None
        full = [attempt["full_replay"]["elapsed_ns"] for _, attempt in pairs]
        selective = [attempt["branch_recheck"]["elapsed_ns"] for _, attempt in pairs]
        preparation = [bases[row["base_id"]]["preparations"][attempt["repeat"] - 1]["elapsed_ns"] for row, attempt in pairs]
        savings = median(a - b for a, b in zip(full, selective))
        return {"pairs": len(pairs), "median_full_replay_ns": median(full), "median_branch_recheck_ns": median(selective),
                "median_branch_over_full_paired_ratio": median(b / a for a, b in zip(full, selective)),
                "median_baseline_preparation_ns": median(preparation),
                "median_one_update_with_preparation_ns": median(a + b for a, b in zip(selective, preparation)),
                "estimated_updates_to_amortize_preparation": floor(median(preparation) / savings) + 1 if savings > 0 else None,
                "branch_work_totals": {key: sum((attempt["branch_recheck"].get("branch_replay") or {}).get(key, 0)
                                                for _, attempt in pairs) for key in _BRANCH_FIELDS}}

    for change in dict.fromkeys(row["change"] for row in rows):
        group = [row for row in rows if row["change"] == change]
        summary["by_change"][change] = {"cases": len(group),
            "full_replay_verdicts": dict(Counter(attempt["full_replay"].get("status", "error")
                                                for row in group for attempt in row["attempts"])),
            "branch_recheck_verdicts": dict(Counter(attempt["branch_recheck"].get("status", "error")
                                                   for row in group for attempt in row["attempts"])),
            "timings": measurements(group)}
    for base_id in bases:
        group = [row for row in rows if row["base_id"] == base_id and row["attempts"]
                 and all(attempt["full_replay"].get("status") == "verified" for attempt in row["attempts"])]
        summary["by_base_verified_update"][base_id] = measurements(group)
    for width in sorted({row["delay_width"] for row in rows}):
        summary["by_delay_width_and_change"][str(width)] = {
            change: measurements([row for row in rows if row["delay_width"] == width and row["change"] == change])
            for change in summary["by_change"] if change != "deleted_certificate_branch"}
    summary["pairs_with_reused_edges"] = sum((attempt["branch_recheck"].get("branch_replay") or {}).get("reused_edges", 0) > 0
                                            for attempt in attempts)
    return summary


def run(frozen_manifest, repetitions, *, checkpoint=lambda _kind, _value: None):
    cases = list(generated_branch_recheck_cases())
    if branch_recheck_case_manifest(cases) != frozen_manifest:
        raise ValueError("Generated workload differs from the frozen manifest")
    tracked_paths = [str(path.relative_to(ROOT)) for directory in ("backend/validation", "backend/app/engine")
                     for path in (ROOT / directory).rglob("*.py")] + ["scripts/benchmark_branch_recheck.py"]
    sources = source_manifest(tracked_paths)
    report = {"schema_version": 1, "created_at": datetime.now(timezone.utc).isoformat(),
              "measurement": {"repetitions": repetitions, "python": platform.python_version(),
                              "platform": platform.platform(), "timer": "perf_counter_ns",
                              "order": "Alternating method order by case and repetition in one process",
                              "complete_update": "Includes updated input binding and a fresh complete replay",
                              "selective_update": "Uses one independently prepared original-policy session per base and repetition",
                              "preparation": "Measured separately; positive savings can amortize baseline preparation across updates",
                              "limits": _LIMITS},
              "frozen_case_manifest_sha256": frozen_manifest["case_manifest_sha256"],
              "source_manifest": sources, "bases": {}, "rows": [], "errors": []}
    checkpoint("metadata", {key: value for key, value in report.items() if key not in {"bases", "rows", "errors"}})
    policies = {}
    for index, case in enumerate(cases):
        base_id = case["base_id"]
        if base_id not in policies:
            base, policy, sessions = _prepare_base(case, repetitions)
            policies[base_id] = (policy, sessions)
            report["bases"][base_id] = base
            if policy is None or any(sample.get("baseline", {}).get("status") != "verified"
                                     for sample in base["preparations"]):
                report["errors"].append(f"{base_id}: baseline did not verify in every preparation")
            checkpoint("base", base)
        try:
            row = _measure_update(case, *policies[base_id], repetitions, index)
        except Exception as error:
            row = {key: value for key, value in case.items() if key != "original_inputs"}
            row.update(status="runner_error", attempts=[], errors=[f"{type(error).__name__}: {error}"])
        report["rows"].append(row)
        report["errors"].extend(f"{row['id']}: {error}" for error in row["errors"])
        checkpoint("row", row)
    report["summary"] = _summarize(report["rows"], report["bases"])
    if report["summary"]["pairs_with_reused_edges"] == 0:
        report["errors"].append("No predeclared case exercised branch reuse")
    if source_manifest(tracked_paths) != sources:
        report["errors"].append("Sources changed during measurement")
    report["status"] = "failed" if report["errors"] else "passed"
    checkpoint("summary", report["summary"] | {"status": report["status"], "errors": report["errors"]})
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path, help="Predeclared workload manifest")
    parser.add_argument("--output", required=True, type=Path, help="New JSON report path")
    parser.add_argument("--repetitions", type=int, default=5)
    args = parser.parse_args(argv)
    if not 1 <= args.repetitions <= 10:
        parser.error("Repetitions must be between 1 and 10")
    progress = args.output.with_name(args.output.name + ".progress.jsonl")
    if any(path.exists() or path.is_symlink() for path in (args.output, progress)):
        parser.error("Choose a new report path to preserve retained evidence")
    frozen_manifest = json.loads(args.manifest.read_text())
    with progress.open("x", encoding="utf-8") as journal:
        def checkpoint(kind, value):
            print(json.dumps({"kind": kind, "value": value}, allow_nan=False), file=journal, flush=True)
            if kind == "row":
                print(f"{value['id']}: {value['status']}", flush=True)

        report = run(frozen_manifest, args.repetitions, checkpoint=checkpoint)
    with args.output.open("x", encoding="utf-8") as out:
        print(json.dumps(report, indent=2, allow_nan=False), file=out)
    print(json.dumps({"status": report["status"], "errors": report["errors"], "summary": report["summary"]}), flush=True)
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
