"""Compare delayed/uncertain containment with an independent finite oracle."""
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
from backend.validation.reporting import source_manifest
from backend.validation.timing import (generated_timing_cases, timing_reference_analyze,
                                       TIMING_REFERENCE_VERSION, TIMING_FRAGMENT)


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/validation/timing-20261011.json")
    args = parser.parse_args()
    sources = source_manifest(["backend/app/schemas.py", "backend/validation/timing.py", "backend/validation/reference.py",
                               "backend/validation/reporting.py", "scripts/validate_timing.py"])
    rows = []
    for case in generated_timing_cases():
        inputs = {key: case[key] for key in ("snapshot", "contract", "bounds")}
        original = fingerprint(inputs)
        expected = timing_reference_analyze(**inputs)
        actual = analyze_inventory(**inputs)
        timed = actual["strategy"]["timed_model"]
        expected_label = expected["model_status"]
        actual_label = timed["model_status"]
        hand_agreement = expected_label == case["hand_checked_model_status"]
        rows.append({"id": case["id"], "family": case["family"], "input_kind": case["input_kind"],
                     "inputs": inputs, "input_sha256": original, "inputs_unchanged": fingerprint(inputs) == original,
                     "hand_checked_model_status": case["hand_checked_model_status"],
                     "hand_checked_agreement": hand_agreement, "reference": expected,
                     "application_atomic_model_status": actual["strategy"]["atomic_model_status"],
                     "application_timed_model": timed, "agreement": actual_label == expected_label,
                     "atomic_win_reversed_by_timing": actual["strategy"]["atomic_model_status"] == "winning_within_model"
                     and expected_label == "no_winning_strategy"})
    summary = {"cases": len(rows), "families": len({row["family"] for row in rows}),
               "agreements": sum(row["agreement"] for row in rows),
               "disagreements": sum(not row["agreement"] for row in rows),
               "hand_checked_agreements": sum(row["hand_checked_agreement"] for row in rows),
               "completed_reference_cases": sum(row["reference"]["complete"] for row in rows),
               "expected_unknown_cases": sum(row["hand_checked_model_status"] == "unknown" for row in rows),
               "atomic_wins_reversed_by_timing": sum(row["atomic_win_reversed_by_timing"] for row in rows),
               "false_wins": sum(not row["agreement"] and row["application_timed_model"]["model_status"] == "winning_within_model" for row in rows)}
    current = source_manifest(["backend/app/schemas.py", "backend/validation/timing.py", "backend/validation/reference.py",
                               "backend/validation/reporting.py", "scripts/validate_timing.py"])
    report = {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
              "engine_version": VERSION, "reference_version": TIMING_REFERENCE_VERSION,
              "fragment": TIMING_FRAGMENT, "evidence_kind": "generated_local_model_tests",
              "aws_calls": 0, "application_database_writes": 0,
              "environment": {"python": platform.python_version(), "platform": platform.platform()},
              "sources": sources, "sources_unchanged_during_run": current == sources,
              "summary": summary, "cases": rows,
              "claim_scope": "Agreement only in the explicit finite timing/observation fragment; no AWS conformance, common recovery strategy, live restoration or complete restore deadline proof"}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"report": str(args.output.resolve()), **summary, "sources_unchanged_during_run": current == sources}))
    return 0 if current == sources and all(row["agreement"] and row["hand_checked_agreement"]
                                           and row["inputs_unchanged"] for row in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
