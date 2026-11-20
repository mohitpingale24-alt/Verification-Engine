"""Compare asynchronous observed recovery with an independent finite oracle."""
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
from backend.validation.recovery import (generated_recovery_cases, recovery_reference_analyze,
                                          RECOVERY_REFERENCE_VERSION, RECOVERY_FRAGMENT)
from backend.validation.reporting import source_manifest

EXTRA_SOURCES = ("backend/app/schemas.py", "backend/validation/recovery.py", "backend/validation/reference.py",
                 "backend/validation/reporting.py", "scripts/validate_recovery.py")


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/validation/recovery-20261011.json")
    args = parser.parse_args()
    sources = source_manifest(EXTRA_SOURCES)
    rows = []
    for case in generated_recovery_cases():
        inputs = {key: case[key] for key in ("snapshot", "contract", "bounds")}
        original = fingerprint(inputs)
        expected = recovery_reference_analyze(**inputs)
        actual = analyze_inventory(**inputs)
        timed = actual["strategy"]["timed_model"]
        expected_label, actual_label = expected["model_status"], timed["model_status"]
        rows.append({"id": case["id"], "family": case["family"], "input_kind": case["input_kind"],
                     "inputs": inputs, "input_sha256": original, "inputs_unchanged": fingerprint(inputs) == original,
                     "hand_checked_model_status": case["hand_checked_model_status"],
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
               "false_wins": sum(not row["agreement"] and row["application_timed_model"]["model_status"] == "winning_within_model" for row in rows)}
    current = source_manifest(EXTRA_SOURCES)
    report = {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
              "engine_version": VERSION, "reference_version": RECOVERY_REFERENCE_VERSION,
              "fragment": RECOVERY_FRAGMENT, "evidence_kind": "generated_local_model_tests",
              "aws_calls": 0, "application_database_writes": 0,
              "environment": {"python": platform.python_version(), "platform": platform.platform()},
              "sources": sources, "sources_unchanged_during_run": current == sources,
              "summary": summary, "cases": rows,
              "claim_scope": "Agreement in the closed already-contained one-job asynchronous recovery fragment; conditional supplied durations/outcomes/session lifetime only, no provider conformance, retries, live restoration or measured deadline guarantee"}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"report": str(args.output.resolve()), **summary, "sources_unchanged_during_run": current == sources}))
    return 0 if current == sources and all(row["agreement"] and row["hand_checked_agreement"]
                                           and row["conditional_flags_agree"] and row["provider_flags_remain_unverified"]
                                           and row["inputs_unchanged"] for row in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
