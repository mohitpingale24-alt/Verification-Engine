"""Reproduce independent joint containment/recovery differential validation."""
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

from backend.app.engine import analyze_inventory
from backend.app.engine.analysis import VERSION
from backend.validation.joint_recovery import (
    generated_joint_recovery_cases, joint_recovery_reference_analyze,
    JOINT_REFERENCE_VERSION, JOINT_FRAGMENT)
from backend.validation.reporting import source_manifest

EXTRA_SOURCES = ("backend/app/schemas.py", "backend/validation/joint_recovery.py",
                 "backend/validation/reference.py", "backend/validation/reporting.py",
                 "scripts/validate_joint_recovery.py", "backend/tests/test_joint_recovery_validation.py")


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def build_report():
    sources = source_manifest(EXTRA_SOURCES)
    rows = []
    for case in generated_joint_recovery_cases():
        inputs = {key: case[key] for key in ("snapshot", "contract", "bounds")}
        original = fingerprint(inputs)
        expected = joint_recovery_reference_analyze(**inputs)
        actual = analyze_inventory(**inputs)
        timed = actual["strategy"]["timed_model"]
        expected_label, actual_label = expected["model_status"], timed["model_status"]
        rows.append({"id": case["id"], "family": case["family"], "input_kind": case["input_kind"],
                     "inputs": inputs, "input_sha256": original, "inputs_unchanged": fingerprint(inputs) == original,
                     "hand_checked_model_status": case["hand_checked_model_status"],
                     "hand_checked_reason": case["hand_checked_reason"],
                     "hand_checked_agreement": expected_label == case["hand_checked_model_status"],
                     "reference": expected, "application_timed_model": timed,
                     "agreement": actual_label == expected_label,
                     "conditional_flags_agree": (timed.get("model_recovery_strategy_verified") == expected["model_recovery_strategy_verified"]
                                                  and timed.get("model_overall_restore_deadline_verified") == expected["model_overall_restore_deadline_verified"]),
                     "provider_flags_remain_unverified": (timed.get("actual_aws_mode_b_verified") is False
                                                          and timed.get("recovery_strategy_verified") is False
                                                          and timed.get("overall_restore_deadline_verified") is False)})
    summary = {"cases": len(rows), "families": len({row["family"] for row in rows}),
               "agreements": sum(row["agreement"] for row in rows),
               "disagreements": sum(not row["agreement"] for row in rows),
               "hand_checked_agreements": sum(row["hand_checked_agreement"] for row in rows),
               "conditional_flag_agreements": sum(row["conditional_flags_agree"] for row in rows),
               "provider_flags_unverified_cases": sum(row["provider_flags_remain_unverified"] for row in rows),
               "completed_reference_cases": sum(row["reference"]["complete"] for row in rows),
               "expected_unknown_cases": sum(row["hand_checked_model_status"] == "unknown" for row in rows),
               "false_wins": sum(not row["agreement"] and row["application_timed_model"]["model_status"] == "winning_within_model" for row in rows),
               "multi_alternative_cases": sum(len(row["inputs"]["contract"]["backup_ids"]) == 2 for row in rows),
               "helper_role_cases": sum(len(row["inputs"]["snapshot"]["principals"]) == 4 for row in rows),
               "nontrivial_containment_cases": sum(any(tick > 0 for tick in row["reference"].get("phase_entry_ticks", [])) for row in rows),
               "uncertain_belief_cases": sum(row["reference"].get("maximum_belief_width", 1) > 1 for row in rows)}
    current = source_manifest(EXTRA_SOURCES)
    return {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
            "engine_version": VERSION, "reference_version": JOINT_REFERENCE_VERSION,
            "fragment": JOINT_FRAGMENT, "evidence_kind": "generated_local_model_tests",
            "aws_calls": 0, "application_database_writes": 0,
            "environment": {"python": platform.python_version(), "platform": platform.platform()},
            "sources": sources, "sources_unchanged_during_run": current == sources,
            "summary": summary, "cases": rows,
            "independence": "Separate numeric physical/event worlds, explicit reachable belief graph and backward tabulation. Shares only independent unconditional policy evaluation and atomic per-alternative structural input validation; no production engine imports inside oracle.",
            "claim_scope": "Finite joint containment plus asynchronous observed recovery with distinct per-alternative keys and optional delayed recovery helper. Conditional supplied durations/outcomes/session lifetime, conservative durable handoff after all potentially repaired keys are Enabled. No physical deletion timers, attacker role acquisition, policy/trust/boundary replacement, removable vault locks, shared-key redundancy, retries, provider conformance, live restoration or measured deadline guarantee."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/validation/joint-recovery-20261011.json")
    args = parser.parse_args()
    report = build_report()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    report["report_payload_sha256"] = fingerprint(report)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    rows = report["cases"]
    print(json.dumps({"report": str(args.output.resolve()), **report["summary"],
                      "sources_unchanged_during_run": report["sources_unchanged_during_run"],
                      "disagreement_ids": [row["id"] for row in rows if not row["agreement"]],
                      "hand_disagreement_ids": [row["id"] for row in rows if not row["hand_checked_agreement"]]}))
    return 0 if report["sources_unchanged_during_run"] and all(
        row["agreement"] and row["hand_checked_agreement"] and row["conditional_flags_agree"]
        and row["provider_flags_remain_unverified"] and row["inputs_unchanged"] and row["reference"]["complete"] for row in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
