"""Reproduce the independent finite recovery-containment objective experiment."""
from __future__ import annotations

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import sys
from time import monotonic

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app.engine import analyze_inventory
from backend.app.engine.analysis import VERSION
from backend.validation.recovery_closure import (
    generated_recovery_closure_cases, recovery_closure_reference_analyze,
    RECOVERY_CLOSURE_VERSION, RECOVERY_CLOSURE_FRAGMENT, OBJECTIVES)
from backend.validation.reporting import source_manifest

EXTRA_SOURCES = ("backend/app/schemas.py", "backend/validation/recovery_closure.py",
                 "backend/validation/joint_recovery.py", "backend/validation/reference.py",
                 "backend/validation/reporting.py", "scripts/validate_recovery_closure.py",
                 "backend/tests/test_recovery_closure_validation.py")


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def build_report():
    sources = source_manifest(EXTRA_SOURCES)
    rows = []
    for case in generated_recovery_closure_cases():
        inputs = {key: case[key] for key in ("snapshot", "contract", "bounds")}
        original = fingerprint(inputs)
        references = {objective: recovery_closure_reference_analyze(**inputs, objective=objective) for objective in OBJECTIVES}
        comparisons = {}
        for objective in OBJECTIVES[:2]:
            selected_inputs = deepcopy(inputs)
            selected_inputs["bounds"]["containment_timing"]["recovery_containment"] = objective
            before = fingerprint(selected_inputs)
            started = monotonic()
            actual = analyze_inventory(**selected_inputs)
            duration = monotonic() - started
            timed = actual["strategy"]["timed_model"]
            expected = references[objective]
            comparable = case["comparable"] and expected["supported"] and expected["complete"]
            comparisons[objective] = {
                "supplied_objective": objective, "objective_input_sha256": before,
                "inputs_unchanged": fingerprint(selected_inputs) == before,
                "application_timed_model": timed, "analysis_duration_seconds": round(duration, 6),
                "supported_comparison": comparable,
                "agreement": timed["model_status"] == expected["model_status"] if comparable else None,
                "conditional_flags_agree": (
                    timed.get("model_recovery_strategy_verified") == expected["model_recovery_strategy_verified"]
                    and timed.get("model_overall_restore_deadline_verified") == expected["model_overall_restore_deadline_verified"]
                ) if comparable else None,
                "provider_flags_remain_unverified": (
                    timed.get("actual_aws_mode_b_verified") is False and timed.get("recovery_strategy_verified") is False
                    and timed.get("overall_restore_deadline_verified") is False and actual["summary"]["live_cloud_verified"] is False)}
        rows.append({"id": case["id"], "family": case["family"], "input_kind": case["input_kind"],
                     "inputs": inputs, "input_sha256": original, "inputs_unchanged": fingerprint(inputs) == original,
                     "hand_checked_statuses": case["hand_checked_statuses"], "hand_checked_reason": case["hand_checked_reason"],
                     "reference_hand_checked_agreements": {objective: references[objective]["model_status"] == case["hand_checked_statuses"][objective]
                                                           for objective in OBJECTIVES},
                     "references": references, "application_comparisons": comparisons,
                     "new_safe_win_rejected_by_conservative": case["comparable"] and references["strategy_specific"]["model_status"] == "winning_within_model"
                         and references["conservative"]["model_status"] == "no_winning_strategy",
                     "unsafe_current_only_positive_rejected": case["comparable"] and references["current_attack_only"]["model_status"] == "winning_within_model"
                         and references["strategy_specific"]["model_status"] == "no_winning_strategy"})
    supported = [comparison for row in rows for comparison in row["application_comparisons"].values() if comparison["supported_comparison"]]
    comparisons = [comparison for row in rows for comparison in row["application_comparisons"].values()]
    summary = {"cases": len(rows), "families": len({row["family"] for row in rows}),
               "supported_input_cases": sum(all(result["supported"] for result in row["references"].values()) for row in rows),
               "reference_refusal_input_cases": sum(not all(result["supported"] for result in row["references"].values()) for row in rows),
               "supported_objective_comparisons": len(supported),
               "supported_agreements": sum(comparison["agreement"] is True for comparison in supported),
               "supported_disagreements": sum(comparison["agreement"] is False for comparison in supported),
               "reference_hand_checked_comparisons": len(rows) * len(OBJECTIVES),
               "reference_hand_checked_agreements": sum(sum(row["reference_hand_checked_agreements"].values()) for row in rows),
               "conditional_flag_agreements": sum(comparison["conditional_flags_agree"] is True for comparison in supported),
               "provider_flags_unverified_comparisons": sum(comparison["provider_flags_remain_unverified"] for comparison in comparisons),
               "safe_wins_rejected_by_conservative": sum(row["new_safe_win_rejected_by_conservative"] for row in rows),
               "unsafe_current_only_positives_rejected": sum(row["unsafe_current_only_positive_rejected"] for row in rows),
               "all_safe_admission_cases_have_winning_tick_zero_handoff": all(
                   not row["new_safe_win_rejected_by_conservative"]
                   or 0 in row["references"]["strategy_specific"].get("winning_phase_entry_ticks", []) for row in rows),
               "supported_false_wins": sum(comparison["agreement"] is False and comparison["application_timed_model"]["model_status"] == "winning_within_model" for comparison in supported),
               "all_conservative_wins_preserved_by_strategy_specific_reference": all(
                   row["references"]["conservative"]["model_status"] != "winning_within_model"
                   or row["references"]["strategy_specific"]["model_status"] == "winning_within_model" for row in rows)}
    return {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
            "engine_version": VERSION, "reference_version": RECOVERY_CLOSURE_VERSION,
            "fragment": RECOVERY_CLOSURE_FRAGMENT, "evidence_kind": "generated_local_model_objective_experiment",
            "aws_calls": 0, "application_database_writes": 0,
            "environment": {"python": platform.python_version(), "platform": platform.platform()},
            "sources": sources, "sources_unchanged_during_run": source_manifest(EXTRA_SOURCES) == sources,
            "summary": summary, "cases": rows,
            "comparison_design": "Every retained physical/policy input is analyzed with identical bounds and supplied assumptions; only containment_timing.recovery_containment selects a different objective. Conservative uses the existing all-repairable-keys-Enabled predicate and commits to the first eligible handoff. Strategy-specific permits additional containment choices after a failed recovery attempt. Every newly admitted safe case also has a winning tick-zero recovery handoff, isolating the key-projection distinction from the additional backtracking capability. current_attack_only is an unsafe reference-only ablation and is never a supplied production option. Wall times are diagnostic observations from this single local run, not a capacity benchmark.",
            "independence": "Extends the prior independent numeric joint belief graph, unconditional policy matcher and structural input validator. Independently checks numeric attacker executability at each recovery prefix and permits continued containment when a safe recovery attempt fails. This is not an independent reimplementation of the inherited graph. Oracle and transitive imports contain no production engine/schema/authorizer code.",
            "claim_scope": "One/two same-account distinct-key EBS alternatives, one attacker, optional legitimate helper, unconditional complete policies, bounded delays/outcomes/observations. Every chosen recovery effect and wait state preserves lack of executable modeled attacker requests, independent of remaining attack budget. No attacker move is executed after handoff because the invariant excludes every supported executable move. Excludes shared keys, role acquisition by attacker, changed trust/policy/boundary authority, arbitrary dependencies, physical deletion timers, retries, renewal, AWS conformance, live restoration, general proof or measured provider deadlines."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/validation/recovery-closure-20261017.json")
    args = parser.parse_args()
    report = build_report()
    report["report_payload_sha256"] = fingerprint(report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    bad = [row["id"] for row in report["cases"] if not all(row["reference_hand_checked_agreements"].values())
           or any(comparison["supported_comparison"] and (comparison["agreement"] is not True or comparison["conditional_flags_agree"] is not True)
                  or not comparison["inputs_unchanged"] or not comparison["provider_flags_remain_unverified"]
                  for comparison in row["application_comparisons"].values()) or not row["inputs_unchanged"]]
    print(json.dumps({"report": str(args.output.resolve()), **report["summary"],
                      "sources_unchanged_during_run": report["sources_unchanged_during_run"], "disagreement_ids": bad}))
    return 0 if not bad and report["sources_unchanged_during_run"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
