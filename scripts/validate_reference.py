"""Compare the application with an independent closed-fragment local oracle."""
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
from backend.validation.reference import generated_reference_cases, reference_analyze, REFERENCE_VERSION, FRAGMENT
from backend.validation.reporting import source_manifest


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/validation/reference.json")
    args = parser.parse_args()
    sources = source_manifest(["backend/validation/reference.py", "scripts/validate_reference.py",
                               "backend/validation/reporting.py"])
    rows = []
    for case in generated_reference_cases():
        inputs = {key: case[key] for key in ("snapshot", "contract", "bounds")}
        original = fingerprint(inputs)
        expected = reference_analyze(**inputs)
        actual = analyze_inventory(**inputs)
        comparable = expected["supported"] and expected["complete"] and actual["status"] != "unknown"
        mode_a_agreement = actual["status"] == expected["status"] if comparable else None
        mode_b_comparable = expected["supported"] and expected["complete"] and actual["strategy"]["atomic_model_status"] != "unknown"
        mode_b_agreement = actual["strategy"]["atomic_model_status"] == expected["atomic_model_status"] if mode_b_comparable else None
        rows.append({"id": case["id"], "family": case["family"], "input_kind": case["input_kind"],
                     "inputs": inputs, "input_sha256": original, "inputs_unchanged": fingerprint(inputs) == original,
                     "reference": expected, "application": actual,
                     "mode_a_agreement": mode_a_agreement, "mode_b_agreement": mode_b_agreement})
    summary = {"cases": len(rows), "families": len({row["family"] for row in rows}),
               "mode_a_agreements": sum(row["mode_a_agreement"] is True for row in rows),
               "mode_b_agreements": sum(row["mode_b_agreement"] is True for row in rows),
               "mode_a_disagreements": sum(row["mode_a_agreement"] is False for row in rows),
               "mode_b_disagreements": sum(row["mode_b_agreement"] is False for row in rows),
               "mode_a_unknown_or_unsupported": sum(row["mode_a_agreement"] is None for row in rows),
               "mode_b_unknown_or_unsupported": sum(row["mode_b_agreement"] is None for row in rows),
               "mode_a_false_holds": sum(row["mode_a_agreement"] is False and row["application"]["status"] == "holds_within_bounds" for row in rows),
               "mode_b_false_wins": sum(row["mode_b_agreement"] is False and row["application"]["strategy"]["atomic_model_status"] == "winning_within_model" for row in rows)}
    report = {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
              "engine_version": VERSION, "reference_version": REFERENCE_VERSION,
              "fragment": FRAGMENT, "evidence_kind": "generated_local_model_tests",
              "aws_calls": 0, "application_database_writes": 0,
              "environment": {"python": platform.python_version(), "platform": platform.platform()},
              "sources": sources, "summary": summary, "cases": rows,
              "claim_scope": "Agreement in the closed atomic reference fragment; no provider conformance or live restoration claim"}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"report": str(args.output.resolve()), **summary}))
    return 0 if all(row["mode_a_agreement"] is True and row["mode_b_agreement"] is True
                    and row["inputs_unchanged"] for row in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
