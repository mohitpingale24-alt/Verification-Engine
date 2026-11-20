"""Reproduce physical shared-key joint recovery comparison without AWS/DB I/O."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# Application imports belong only to the comparison driver, never the oracle.
from backend.app.engine import analyze_inventory
from backend.app.engine.analysis import VERSION
from backend.validation.shared_key_recovery import (
    generated_shared_key_recovery_cases, shared_key_recovery_reference_analyze,
    SHARED_KEY_REFERENCE_VERSION, SHARED_KEY_FRAGMENT, STRUCTURAL_PROJECTION)
from backend.validation.reporting import source_manifest

EXTRA_SOURCES = ("backend/app/schemas.py", "backend/validation/shared_key_recovery.py",
                 "backend/validation/joint_recovery.py", "backend/validation/reference.py",
                 "backend/validation/reporting.py", "scripts/validate_shared_key_recovery.py",
                 "backend/tests/test_shared_key_recovery_validation.py")


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def build_report():
    sources = source_manifest(EXTRA_SOURCES)
    rows = []
    for case in generated_shared_key_recovery_cases():
        inputs = {key: case[key] for key in ("snapshot", "contract", "bounds")}
        original = fingerprint(inputs)
        expected = shared_key_recovery_reference_analyze(**inputs)
        actual = analyze_inventory(**inputs)
        timed = actual["strategy"]["timed_model"]
        # A refusal is not a proof of application loss. The production model
        # may validly choose a known alternative outside this closed fragment.
        comparable = expected["supported"] and expected["complete"]
        hand_agreement = (expected["model_status"] == case["hand_checked_model_status"]
                          and expected["supported"] is case["hand_checked_supported"]
                          and expected["complete"] is case["hand_checked_complete"])
        label_equal = timed["model_status"] == expected["model_status"]
        flags_equal = (timed.get("model_recovery_strategy_verified") == expected["model_recovery_strategy_verified"]
                       and timed.get("model_overall_restore_deadline_verified") == expected["model_overall_restore_deadline_verified"])
        provider_unverified = (timed.get("actual_aws_mode_b_verified") is False
                               and timed.get("recovery_strategy_verified") is False
                               and timed.get("overall_restore_deadline_verified") is False
                               and actual["summary"]["live_cloud_verified"] is False)
        unchanged = fingerprint(inputs) == original
        rows.append({"id": case["id"], "family": case["family"], "design": case["design"],
                     "comparison_group": case["comparison_group"], "input_kind": case["input_kind"],
                     "inputs": inputs, "input_sha256": original, "inputs_unchanged": unchanged,
                     "hand_checked_model_status": case["hand_checked_model_status"],
                     "hand_checked_supported": case["hand_checked_supported"], "hand_checked_complete": case["hand_checked_complete"],
                     "hand_checked_reason": case["hand_checked_reason"], "hand_checked_agreement": hand_agreement,
                     "reference": expected, "application_timed_model": timed, "comparable": comparable,
                     "raw_label_equal": label_equal, "supported_agreement": label_equal if comparable else None,
                     "conditional_flags_agree": flags_equal if comparable else None,
                     "provider_flags_remain_unverified": provider_unverified,
                     "validation_passed": hand_agreement and unchanged and provider_unverified and (not comparable or label_equal and flags_equal)})
    grouped = {}
    for row in rows:
        group = row["comparison_group"]
        if group:
            grouped.setdefault(group, []).append(row)
    distinctions = [{"group": group,
                     "designs": {row["design"]: {"case_id": row["id"], "model_status": row["reference"]["model_status"],
                                                   "supported": row["reference"]["supported"]} for row in members}}
                    for group, members in sorted(grouped.items())
                    if len({row["reference"]["model_status"] for row in members}) > 1]
    comparable_rows = [row for row in rows if row["comparable"]]
    refusals = [row for row in rows if not row["reference"]["supported"]]
    summary = {"cases": len(rows), "families": len({row["family"] for row in rows}),
               "supported_comparisons": len(comparable_rows),
               "supported_agreements": sum(row["supported_agreement"] for row in comparable_rows),
               "supported_disagreements": sum(not row["supported_agreement"] for row in comparable_rows),
               "unsupported_refusals": len(refusals),
               "refusal_application_label_differences": sum(not row["raw_label_equal"] for row in refusals),
               "hand_checked_agreements": sum(row["hand_checked_agreement"] for row in rows),
               "conditional_flag_agreements": sum(row["conditional_flags_agree"] for row in comparable_rows),
               "provider_flags_unverified_cases": sum(row["provider_flags_remain_unverified"] for row in rows),
               "completed_reference_cases": sum(row["reference"]["complete"] for row in rows),
               "expected_unknown_cases": sum(row["hand_checked_model_status"] == "unknown" for row in rows),
               "supported_false_wins": sum(not row["supported_agreement"] and row["application_timed_model"]["model_status"] == "winning_within_model"
                                           for row in comparable_rows),
               "shared_key_cases": sum(row["design"] == "shared" for row in rows),
               "distinct_key_cases": sum(row["design"] == "distinct" for row in rows),
               "single_backup_cases": sum(row["design"] == "one" for row in rows),
               "distinguishing_comparison_groups": len(distinctions),
               "uncertain_belief_cases": sum(row["reference"].get("maximum_belief_width", 1) > 1 for row in rows),
               "validation_passed_cases": sum(row["validation_passed"] for row in rows)}
    return {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
            "engine_version": VERSION, "reference_version": SHARED_KEY_REFERENCE_VERSION,
            "fragment": SHARED_KEY_FRAGMENT, "evidence_kind": "generated_local_model_tests",
            "aws_calls": 0, "application_database_writes": 0,
            "environment": {"python": platform.python_version(), "platform": platform.platform()},
            "sources": sources, "sources_unchanged_during_run": source_manifest(EXTRA_SOURCES) == sources,
            "summary": summary, "topology_distinctions": distinctions, "cases": rows,
            "independence": "Extends the prior independent numeric joint graph with a unique physical-key topology, adapted runtime/attack transitions and independently hand-counted paired cases. Shares the prior independent policy/structural validators and graph, but imports no production engine/schema inside the oracle or its transitive dependencies. This is not a second independent graph implementation.",
            "structural_projection": STRUCTURAL_PROJECTION,
            "refusal_scope": "Only supported, completed reference rows are application comparisons. Unsupported-fragment unknowns are refusals, not proven losses; application labels are informational there. A valid fully known alternative may win even if the closed reference refuses another incomplete alternative.",
            "claim_scope": "One/two same-account EBS Backup alternatives with one shared or two distinct single-region root-delegating keys, one attacker, optional recovery helper, bounded delayed containment/repair and one serialized asynchronous job with universal outcomes. Common physical key state/pending effects cannot split across backups. Excludes aliases, arbitrary AND dependencies, backup redundancy counts greater than one, physical deletion timers, attacker role acquisition, policy/trust/boundary replacement, retries, renewal, provider conformance and live restoration."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/validation/shared-key-recovery-20261011.json")
    args = parser.parse_args()
    report = build_report()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    report["report_payload_sha256"] = fingerprint(report)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"report": str(args.output.resolve()), **report["summary"],
                      "sources_unchanged_during_run": report["sources_unchanged_during_run"],
                      "supported_disagreement_ids": [row["id"] for row in report["cases"] if row["comparable"] and not row["supported_agreement"]],
                      "hand_disagreement_ids": [row["id"] for row in report["cases"] if not row["hand_checked_agreement"]],
                      "refusal_label_difference_ids": [row["id"] for row in report["cases"] if not row["reference"]["supported"] and not row["raw_label_equal"]]}))
    return 0 if report["sources_unchanged_during_run"] and all(row["validation_passed"] for row in report["cases"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
