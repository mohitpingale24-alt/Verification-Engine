"""Cross-check the extended finite recovery models against the checker.

Mirrors ``validate_recovery_properties.py`` for the 42 generated cases,
but for the hand-built models in ``extended_recovery_models.py``. For
each case it runs the explicit checker, every declared symbolic check,
replays every returned lasso and failure path, and records whether the
hand-computed expectation matched.

Run from ``p4-extend/``:

    python3 validate_extended_recovery_models.py --timeout 60 > extended-crosscheck.json

Exit code 0 iff every case matched. The JSON record's ``scope`` states
what this evidence is: agreement on 33 hand-built finite cases, not a
general correctness proof. The record pins the checker and model files
it was run against by SHA-256, so a later change to either file makes
this record stale rather than silently still-valid.
"""

import hashlib
import json
import os
from argparse import ArgumentParser
from time import monotonic

from backend.validation import recovery_properties
from backend.validation.extended_recovery_models import ALL_CASES
from backend.validation.recovery_properties import (
    bounded_failure_check, check_recovery_properties,
    replay_failure, replay_liveness_counterexample,
)


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        digest.update(handle.read())
    return digest.hexdigest()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=float, default=60)
    args = parser.parse_args()
    if not 0 < args.timeout <= 120:
        parser.error("timeout must be above zero and at most 120 seconds")
    started = monotonic()
    deadline = started + args.timeout
    rows = []
    for case in ALL_CASES:
        explicit_deadline = monotonic() - 1 if case.explicit_deadline == "past" else deadline
        try:
            explicit = check_recovery_properties(case.transitions, deadline=explicit_deadline)
            explicit_error = None
        except ValueError as error:
            explicit = None
            explicit_error = f"{type(error).__name__}: {error}"
        if case.expected_error is not None:
            matched = (explicit_error is not None
                       and case.expected_error in explicit_error)
            symbolic_results = []
        else:
            matched = explicit == case.expected
            if matched and explicit.get("status") == "complete":
                lasso = explicit["inevitable_recovery"]["counterexample"]
                if lasso is not None and not replay_liveness_counterexample(case.transitions, lasso):
                    matched = False
                failure_path = explicit["avoids_failure"]["counterexample"]
                if failure_path is not None and not replay_failure(case.transitions, failure_path):
                    matched = False
            symbolic_results = []
            for check in case.symbolic_checks:
                symbolic_deadline = monotonic() - 1 if check["deadline"] == "past" else deadline
                try:
                    result = bounded_failure_check(
                        case.transitions, steps=check["steps"], deadline=symbolic_deadline)
                except Exception as error:
                    # A solver failure is not a verdict: report it as the
                    # honest verdict (unknown) instead of crashing the
                    # validator. The case then mismatches unless it
                    # expected unknown with this reason, so the run still
                    # exits non-zero.
                    result = {"status": "unknown",
                              "reason": f"{type(error).__name__}: {error}"}
                ok = result["status"] == check["expected_status"]
                if check["expected_status"] == "unknown":
                    ok = ok and result.get("reason") == check["expected_reason"]
                if check["expected_status"] == "counterexample":
                    ok = (ok and result.get("max_steps") == check["steps"]
                          and len(result["states"]) - 1 <= check["steps"]
                          and replay_failure(case.transitions, result["states"]))
                symbolic_results.append({"steps": check["steps"], "result": result,
                                         "expected_status": check["expected_status"],
                                         "matched": ok})
                matched = matched and ok
        rows.append({
            "case": case.id,
            "category": case.category,
            "expected": case.expected,
            "expected_error": case.expected_error,
            "explicit": explicit,
            "explicit_error": explicit_error,
            "bounded_smt": symbolic_results,
            "matched": matched,
        })
    print(json.dumps({
        "scope": "extended_finite_recovery_models",
        "note": "Agreement on 33 hand-built finite cases. Finite evidence only: "
                "it does not establish general correctness of the checker, of "
                "the 2.0 engine, or of any correspondence with AWS.",
        "cases": rows,
        "checker_sha256": _sha256(recovery_properties.__file__),
        "models_sha256": _sha256(os.path.join(os.path.dirname(__file__),
                                              "extended_recovery_models.py")),
        "duration_seconds": round(monotonic() - started, 6),
    }, sort_keys=True))
    return 0 if all(row["matched"] for row in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
