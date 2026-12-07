"""Cross-check finite-model recovery properties against generated analytical cases."""

from argparse import ArgumentParser
import json
from time import monotonic

from backend.validation.external_recovery_model import build_transition_system, generated_scenarios
from backend.validation.recovery_properties import (
    bounded_failure_check, check_recovery_properties, replay_liveness_counterexample,
)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=float, default=30)
    args = parser.parse_args()
    if not 0 < args.timeout <= 60:
        parser.error("timeout must be above zero and at most 60 seconds")
    started = monotonic()
    deadline = started + args.timeout
    rows = []
    for scenario in generated_scenarios():
        model = build_transition_system(scenario)
        explicit = check_recovery_properties(model, deadline=deadline)
        symbolic = bounded_failure_check(model, steps=scenario.deadline, deadline=deadline)
        complete = explicit["status"] == "complete" and symbolic["status"] != "unknown"
        if complete:
            lasso = explicit["inevitable_recovery"]["counterexample"]
            failure = explicit["avoids_failure"]["counterexample"]
            within_bound = failure is not None and len(failure) - 1 <= scenario.deadline
            matches = (explicit["inevitable_recovery"]["holds"] == scenario.expected
                       and (symbolic["status"] == "counterexample") == within_bound
                       and (lasso is None or replay_liveness_counterexample(model, lasso)))
        else:
            matches = False
        rows.append({"scenario": scenario.id, "analytical": scenario.expected, "explicit": explicit,
                     "bounded_smt": symbolic, "matched": matches})
    print(json.dumps({"scope": "independent_finite_recovery_model", "cases": rows,
                      "duration_seconds": round(monotonic() - started, 6)}, sort_keys=True))
    return 0 if all(row["matched"] for row in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
