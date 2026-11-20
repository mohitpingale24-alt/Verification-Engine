"""Fixed finite comparisons for conservative in-process predicate reuse.

Uses generated cases with structural development/held-out labels. The uncached
oracle replays the same selected policy; resynthesis answers a different question.
Paired timings are exploratory, in-process measurements, not a speedup claim.
"""
from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import statistics
import sys
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app.engine import analyze_inventory
from backend.validation.certificates import canonical_sha256, verify_strategy_certificate
from backend.validation.requalification import ModelRequalificationSession
from backend.validation.requalification_cases import generated_requalification_cases, requalification_case_manifest
from backend.validation.reporting import source_manifest


def _without_certificate(result):
    result = deepcopy(result)
    certificate = result.pop("candidate_certificate", None)
    if certificate is not None:
        result["candidate_certificate_sha256"] = canonical_sha256(certificate)
    return result


def _mutate_certificate(certificate, kind):
    certificate = deepcopy(certificate)
    if kind in ("missing_branch", "remove_first_branch"):
        next(node for node in certificate["nodes"] if node["branches"])["branches"].pop()
    elif kind == "invented_branch":
        node = next(node for node in certificate["nodes"] if node["branches"])
        node["branches"].append(deepcopy(node["branches"][0]))
    elif kind == "changed_action":
        certificate["nodes"][0]["action"] = {"action": "validated_terminal"}
    elif kind == "input_hash":
        certificate["inputs_sha256"]["snapshot"] = "0" * 64
    else:
        raise ValueError("Unknown predeclared certificate mutation")
    return certificate


def run(*, repetitions=3, checkpoint=None, dependency_mode="complete", case_set="established"):
    if dependency_mode not in ("complete", "physical_predicates"):
        raise ValueError("Unknown dependency mode")
    from backend.validation.requalification_extended import generated_extended_cases, extended_manifest
    if case_set not in ("established", "extended"):
        raise ValueError("Unknown case set")
    cases = list(generated_extended_cases() if case_set == "extended" else generated_requalification_cases())
    sources = source_manifest([str(p.relative_to(ROOT)) for p in (ROOT / "backend/validation").glob("*.py")]
                              + ["scripts/validate_requalification.py"])
    report = {"schema_version": 1, "created_at": datetime.now(timezone.utc).isoformat(),
        "status": "running", "evidence_kind": "generated_local_model_comparison",
        "scope": "In-process physical-predicate reuse; every selected branch is replayed. Not general incremental verification, independent new solver, live cloud evidence or novelty certification.",
        "case_manifest_sha256": canonical_sha256(cases), "frozen_case_manifest": extended_manifest() if case_set == "extended" else requalification_case_manifest(),
        "case_set": case_set,
        "source_manifest": sources, "dependency_mode": dependency_mode,
        "measurement": {"repetitions": repetitions, "order": "alternating full-replay/reuse order by case and repetition",
            "isolation": "same process; no isolated peak-memory comparison",
            "baseline_preparation_separate": True, "speedup_claimed": False,
            "python": platform.python_version(), "platform": platform.platform()},
        "bases": {}, "rows": [], "summary": {}}
    sessions = {}
    errors = []
    def evaluate(case_index, case):
        base_id, original, updated = case["base_id"], case["original_inputs"], case["updated_inputs"]
        if base_id not in report["bases"]:
            started = perf_counter()
            synthesis = analyze_inventory(**deepcopy(original))
            synthesis_seconds = perf_counter() - started
            timed = synthesis.get("strategy", {}).get("timed_model", {})
            capture = timed.get("strategy_certificate", {})
            certificate = json.loads(json.dumps(capture.get("certificate")))
            started = perf_counter()
            session = ModelRequalificationSession(certificate, **original, dependency_mode=dependency_mode)
            preparation_seconds = perf_counter() - started
            sessions[base_id] = session
            report["bases"][base_id] = {"split": case["split"], "original_inputs": original,
                "certificate": certificate, "synthesis_seconds": synthesis_seconds,
                "model_status": timed.get("model_status"), "preparation_seconds": preparation_seconds,
                "baseline_verification": session.baseline_result}
            if session.baseline_result.get("status") != "verified":
                errors.append(f"{base_id}: original policy did not verify")
        base = report["bases"][base_id]
        row = {key: value for key, value in case.items() if key != "original_inputs"}
        if base["baseline_verification"].get("status") != "verified":
            row.update(status="baseline_failed", baseline_verification=base["baseline_verification"])
            report["rows"].append(row)
            return
        certificate = base["certificate"]
        if case.get("certificate_mutation"):
            damaged = _mutate_certificate(certificate, case["certificate_mutation"])
            negative = ModelRequalificationSession(damaged, **original, dependency_mode=dependency_mode)
            result = negative.requalify(**updated)
            row.update(status="checked", baseline_verification=negative.baseline_result,
                       reuse_result=_without_certificate(result))
            if negative.baseline_result.get("status") != "invalid" or result.get("model_policy_verified"):
                errors.append(f"{case['id']}: corrupted original policy was not conclusively rejected")
            report["rows"].append(row)
            return
        # New input hashes identify the candidate to be checked. Only the full
        # replay below can establish it; no old verified status is transferred.
        candidate = deepcopy(certificate)
        candidate["inputs_sha256"] = {name: canonical_sha256(value) for name, value in updated.items()}
        samples = {"full_replay": [], "reuse": []}
        outputs = {}
        observed = {"full_replay": [], "reuse": []}
        for repeat in range(repetitions):
            order = ("full_replay", "reuse") if (repeat + case_index) % 2 == 0 else ("reuse", "full_replay")
            for method in order:
                started = perf_counter()
                result = (verify_strategy_certificate(candidate, **updated) if method == "full_replay"
                          else sessions[base_id].requalify(**updated))
                samples[method].append(perf_counter() - started)
                observed[method].append(result["status"])
                outputs[method] = result
        oracle, reused = outputs["full_replay"], outputs["reuse"]
        refusal = reused["status"] == "reanalysis_required"
        same = oracle["status"] == reused["status"]
        false_approval = reused.get("model_policy_verified", False) and oracle["status"] != "verified"
        if false_approval or (not same and not refusal):
            errors.append(f"{case['id']}: reuse and full replay disagree")
        if refusal and case["category"] != "clock":
            errors.append(f"{case['id']}: undeclared refusal")
        if case["category"] == "clock" and not refusal:
            errors.append(f"{case['id']}: original clock changed without refusal")
        if any(len(set(statuses)) != 1 for statuses in observed.values()):
            errors.append(f"{case['id']}: unstable completed verdicts")
        emitted = reused.get("candidate_certificate")
        if reused.get("model_policy_verified"):
            # A separately initialized public verifier consumes the newly
            # emitted certificate without any private cache state.
            independent_export_check = verify_strategy_certificate(emitted, **updated)
            if independent_export_check["status"] != "verified":
                errors.append(f"{case['id']}: exported candidate failed uncached replay")
        else:
            independent_export_check = None
            if emitted is not None:
                errors.append(f"{case['id']}: failed recheck emitted a certificate")
        # This comparator asks whether a replacement policy exists. It must
        # not be counted as the oracle for whether the old policy still works.
        started = perf_counter()
        replacement = analyze_inventory(**deepcopy(updated))
        resynthesis_seconds = perf_counter() - started
        replacement_timed = replacement.get("strategy", {}).get("timed_model", {})
        replacement_certificate = replacement_timed.get("strategy_certificate", {}).get("certificate")
        replacement_check = (verify_strategy_certificate(replacement_certificate, **updated)
                             if replacement_certificate is not None else None)
        if replacement_check is not None and replacement_check["status"] == "invalid":
            errors.append(f"{case['id']}: replacement certificate failed independent replay")
        identifiers = {r["id"] for r in updated["snapshot"]["resources"]}
        identifiers.update(p["arn"] for p in updated["snapshot"]["principals"])
        selected_ids = {action[key] for node in certificate["nodes"] for action in [node["action"]]
                        for key in ("actor", "resource_id") if key in action}
        ids_present = selected_ids <= identifiers
        samples["reuse_with_baseline_preparation"] = [value + base["preparation_seconds"] for value in samples["reuse"]]
        row.update(status="checked", full_replay=oracle, reuse_result=_without_certificate(reused),
            exact_verdict_agreement=same, conservative_refusal=refusal, false_approval=false_approval,
            export_uncached_replay=independent_export_check,
            raw_identifier_reuse_negative_control={"would_approve": ids_present,
                "definition": "Retain old selected actions and approve if their actor/resource identifiers remain present; ignores authority, coverage, physical state and new branches",
                "false_approval_against_invalid_replay": ids_present and oracle["status"] == "invalid",
                "unjustified_approval_against_any_nonverified_replay": ids_present and oracle["status"] != "verified"},
            timings_seconds={method: {"samples": values, "median": statistics.median(values)}
                             for method, values in samples.items()},
            resynthesis={"question": "Does any replacement strategy exist within these bounds?",
                "model_status": replacement_timed.get("model_status"), "seconds": resynthesis_seconds,
                "certificate_replay": replacement_check})
        report["rows"].append(row)
        print(json.dumps({"case": case["id"], "full": oracle["status"], "reuse": reused["status"]}), flush=True)
    if checkpoint:
        checkpoint(report)
    for case_index, case in enumerate(cases):
        try:
            evaluate(case_index, case)
        except Exception as error:
            # Retain failed attempts and continue the frozen case list; never
            # silently drop hard cases or lose all evidence on a runner error.
            errors.append(f"{case['id']}: {type(error).__name__}: {error}")
            report["rows"].append({key: value for key, value in case.items() if key != "original_inputs"}
                                  | {"status": "runner_error", "error_type": type(error).__name__, "error": str(error)})
        if checkpoint:
            checkpoint(report)
    comparisons = [row for row in report["rows"] if "full_replay" in row]
    negatives = [row for row in report["rows"] if row.get("certificate_mutation")]
    reuse_rows = [row for row in comparisons if row["reuse_result"].get("reuse", {}).get("hit_count", 0) > 0]
    if not reuse_rows:
        errors.append("No predeclared case exercised actual predicate reuse")
    report["summary"] = {"cases": len(cases), "bases": len(report["bases"]),
        "splits": dict(Counter(case["split"] for case in cases)), "comparisons": len(comparisons),
        "exact_verdict_agreements": sum(row["exact_verdict_agreement"] for row in comparisons),
        "conservative_refusals": sum(row["conservative_refusal"] for row in comparisons),
        "false_approvals": sum(row["false_approval"] for row in comparisons),
        "cases_with_predicate_hits": len(reuse_rows), "corruption_cases": len(negatives),
        "corruptions_rejected": sum(row.get("status") == "checked" and row.get("baseline_verification", {}).get("status") == "invalid"
                                    and not row.get("reuse_result", {}).get("model_policy_verified") for row in negatives),
        "attempted_rows": len(report["rows"]),
        "runner_errors": sum(row["status"] == "runner_error" for row in report["rows"]),
        "baseline_failed_rows": sum(row["status"] == "baseline_failed" for row in report["rows"]),
        "resynthesized_certificate_statuses": dict(Counter(
            row["resynthesis"]["certificate_replay"]["status"] if row["resynthesis"]["certificate_replay"] else "not_emitted"
            for row in comparisons)),
        "unsafe_negative_control_false_approvals": sum(row["raw_identifier_reuse_negative_control"]["false_approval_against_invalid_replay"] for row in comparisons),
        "full_replay_statuses": dict(Counter(row["full_replay"]["status"] for row in comparisons)),
        "reuse_statuses": dict(Counter(row["reuse_result"]["status"] for row in comparisons)),
        "errors": errors}
    report["summary"]["by_category"] = {}
    for category in sorted({row["category"] for row in comparisons}):
        selected = [row for row in comparisons if row["category"] == category]
        report["summary"]["by_category"][category] = {
            "cases": len(selected), "full_replay_statuses": dict(Counter(row["full_replay"]["status"] for row in selected)),
            "reuse_statuses": dict(Counter(row["reuse_result"]["status"] for row in selected)),
            "median_case_time_seconds": {method: statistics.median(row["timings_seconds"][method]["median"] for row in selected)
                for method in ("full_replay", "reuse", "reuse_with_baseline_preparation")},
            "median_paired_reuse_over_full_ratio": statistics.median(
                row["timings_seconds"]["reuse"]["median"] / row["timings_seconds"]["full_replay"]["median"] for row in selected),
            "reused_lookups": sum(row["reuse_result"]["reuse"]["hit_count"] for row in selected),
            "fresh_predicate_entries": sum(row["reuse_result"]["reuse"]["computed_entries"] for row in selected)}
    report["sources_unchanged"] = sources == source_manifest(list(sources["files"]))
    report["status"] = "passed" if not errors and report["sources_unchanged"] else "failed"
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--case-set", choices=("established", "extended"), default="established")
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--dependency-mode", choices=("complete", "physical_predicates"), default="complete")
    args = parser.parse_args(argv)
    if not 1 <= args.repetitions <= 10:
        parser.error("Repetitions must be between 1 and 10")
    if args.output.exists() or args.output.is_symlink():
        parser.error("Choose a new report path; existing evidence is preserved")
    # Reserve an append-only progress log before starting. An interrupted run
    # retains each completed checkpoint and cannot be mistaken for a pass.
    with args.output.open("x") as out, args.output.with_suffix(args.output.suffix + ".progress.jsonl").open("x") as progress:
        recorded_bases = set()
        recorded_rows = 0
        def checkpoint(report):
            nonlocal recorded_rows
            if not recorded_bases and not recorded_rows:
                progress.write(json.dumps({key: value for key, value in report.items()
                                           if key not in ("bases", "rows", "summary")}, allow_nan=False) + "\n")
            for base_id in report["bases"].keys() - recorded_bases:
                progress.write(json.dumps({"event": "baseline", "base_id": base_id,
                                           "result": report["bases"][base_id]}, allow_nan=False) + "\n")
                recorded_bases.add(base_id)
            for row in report["rows"][recorded_rows:]:
                progress.write(json.dumps({"event": "case", "result": row}, allow_nan=False) + "\n")
            recorded_rows = len(report["rows"])
            progress.flush()
        report = run(repetitions=args.repetitions, checkpoint=checkpoint, dependency_mode=args.dependency_mode, case_set=args.case_set)
        progress.write(json.dumps({"event": "finished", "status": report["status"], "summary": report["summary"]}) + "\n")
        json.dump(report, out, indent=2, allow_nan=False)
        out.write("\n")
    print(json.dumps({"status": report["status"], "summary": report["summary"]}))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
