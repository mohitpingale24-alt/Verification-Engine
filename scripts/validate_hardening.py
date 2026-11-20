"""Save reproducible local optimizer evidence; never use an AWS account."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app.engine.analysis import VERSION
from backend.tests.test_hardening_validation import validation_cases
from backend.validation.hardening import compare_hardening
from backend.validation.reporting import source_manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/validation/hardening.json")
    args = parser.parse_args()
    rows = []
    for case in validation_cases():
        inputs = {key: value for key, value in case.items() if key != "name"}
        digest = hashlib.sha256(json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        comparison = compare_hardening(**inputs)
        rows.append({"name": case["name"], "input_sha256": digest, "inputs": inputs, **comparison})
    report = {"generated_at": datetime.now(timezone.utc).isoformat(), "engine_version": VERSION,
              "sources": source_manifest(["backend/validation/hardening.py", "backend/validation/reporting.py",
                                           "backend/tests/test_hardening_validation.py", "backend/tests/test_engine.py",
                                           "scripts/validate_hardening.py"]),
              "evidence_kind": "generated_local_model_tests", "aws_calls": 0,
              "application_database_writes": 0, "cases": rows,
              "summary": {"case_count": len(rows), "agreement_count": sum(row["agreement"] is True for row in rows),
                          "disagreement_count": sum(row["agreement"] is False for row in rows),
                          "unknown_count": sum(row["agreement"] is None for row in rows),
                          "enumerated_subsets": sum(len(row["subsets"]) for row in rows)}}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"report": str(args.output.resolve()), **report["summary"]}))
    return 0 if all(row["agreement"] is True for row in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
