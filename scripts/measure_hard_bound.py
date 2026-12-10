"""Forced-timeout measurement for the hard bound (Mechanisms 5 + 6).

This script MEASURES wall-clock return time; it does not assert it.
Run from the repo root with the backend on PYTHONPATH, AFTER the
plan in hard-bound-implementation-plan.md is implemented:

    PYTHONPATH=. python3 measure_hard_bound.py

It adapts o2p2_measure_timeout.py (same seeded hard family) and adds
the M5/M6 proof runs. Each part prints its measured numbers and a
PASS/FAIL verdict; the script exits non-zero if any part fails.

Parts:
  1. M5 control -- generous deadline, no flag: expect z3_optimal, cost 97.
  2. M5 hard bound -- 5 runs, hard_bound=True, deadline +50 ms:
     expect bounded_enumeration, a valid hitting set, wall times in ms.
  3. M5 verdict identity -- holds + violation fixtures, hard_bound
     True vs False: identical verdicts.
  4. M6 P5 -- a 30 s compute through _run_policy_synthesis_bounded
     (timeout 1 s): expect the unknown shape within ~6 s, no child
     left behind.
  5. M6 P8 -- a 30 s runner through _run_p8_rerun_bounded (timeout
     1 s): expect outcome unknown within ~6 s, no child left behind.

The slow helpers come from the M6 test module (module-level, so the
spawn child can import them by dotted path).
"""

import multiprocessing
import statistics
import sys
import time
from types import SimpleNamespace

sys.path.insert(0, ".")
sys.path.insert(0, "backend/tests")

from backend.app.engine.recoverability import (
    _minimal_hitting_sets, _minimum_cost_killing_set, verify_recoverability)
from backend.app.worker import Worker
import backend.app.worker as worker_module
# noqa: F401 -- importability check: the spawn children import these
# helpers by dotted path, so they must resolve before any run starts.
from backend.tests.test_hard_bound_m6 import slow_compute, slow_runner
# The holds fixture is test_engine.configuration(): test_o3_findings
# cannot be imported on the fresh tree (it imports the deleted
# worker._analysis_entry; adapting it is out of scope), and the two
# configuration() fixtures are identical except for the validation
# description string, which the engine only checks for truthiness.
from test_engine import BOUNDS, configuration


def hard_family(seed=20261207, n_atoms=100, n_clauses=200):
    import random
    rng = random.Random(seed)
    atoms = [f"a{i:03d}" for i in range(n_atoms)]
    costs = {a: rng.randint(1, 10) for a in atoms}
    family = []
    for _ in range(n_clauses):
        k = rng.randint(4, 6)
        family.append(set(rng.sample(atoms, k)))
    return family, costs


def hits_every_clause(hitting_set, family):
    return all(hitting_set & clause for clause in family)


def violation_configuration():
    from test_engine import configuration as engine_configuration
    snapshot, contract = engine_configuration(
        ["backup:DeleteRecoveryPoint",
         "backup:DeleteBackupVaultLockConfiguration"],
        lock_date="2026-10-20T00:00:00Z")
    return snapshot, contract


def main():
    results = {}

    # --- Part 1: M5 control (soft path, generous deadline). ---
    family, costs = hard_family()
    print(f"family: {len(family)} clauses over {len(costs)} atoms")
    t0 = time.monotonic()
    candidates = _minimal_hitting_sets(family, deadline=time.monotonic() + 30)
    print(f"candidates enumerated: {len(candidates)} in {time.monotonic() - t0:.2f}s")
    t0 = time.monotonic()
    best, method = _minimum_cost_killing_set(
        family, costs, candidates, deadline=time.monotonic() + 120)
    dt = time.monotonic() - t0
    optimal_cost = sum(costs[a] for a in best)
    print(f"[1] control (deadline +120s): method={method} cost={optimal_cost} in {dt:.3f}s")
    results["1 control"] = method == "z3_optimal" and optimal_cost == 97

    # --- Part 2: M5 hard bound, 5 forced runs. ---
    trips = []
    ok = True
    for run in range(5):
        t0 = time.monotonic()
        result, method = _minimum_cost_killing_set(
            family, costs, candidates,
            deadline=time.monotonic() + 0.05, hard_bound=True)
        dt = time.monotonic() - t0
        trips.append(dt)
        cost = sum(costs[a] for a in result)
        print(f"[2] hard-bound run {run + 1}: method={method} cost={cost} "
              f"(optimal {optimal_cost}) in {dt * 1000:.1f} ms, "
              f"hits every clause: {hits_every_clause(result, family)}")
        ok = ok and method == "bounded_enumeration" \
            and hits_every_clause(result, family) \
            and cost >= optimal_cost and dt < 0.5
    print(f"[2] trip times: min={min(trips) * 1000:.1f} ms "
          f"median={statistics.median(trips) * 1000:.1f} ms "
          f"max={max(trips) * 1000:.1f} ms (deadline 50 ms)")
    results["2 hard-bound"] = ok

    # --- Part 3: M5 verdict identity. ---
    snapshot, contract = configuration()
    ok = True
    for label, snap, cont in [
            ("holds fixture", snapshot, contract),
            ("violation fixture", *violation_configuration())]:
        forced = verify_recoverability(
            snap, cont, {**BOUNDS, "timeout_seconds": 10}, hard_bound=True)
        control = verify_recoverability(
            snap, cont, {**BOUNDS, "timeout_seconds": 10}, hard_bound=False)
        same = forced["verdict"] == control["verdict"]
        print(f"[3] {label}: hard_bound verdict={forced['verdict']}, "
              f"control verdict={control['verdict']}, identical={same}")
        ok = ok and same
    results["3 verdict identity"] = ok

    # --- Parts 4-5: M6, through the real wrappers. ---
    Worker._progress = lambda self, job_id, progress, message: None
    factory = lambda: (_ for _ in ()).throw(  # noqa: E731
        RuntimeError("session_factory must not be called here"))
    worker = Worker(factory, None)

    contracts = [SimpleNamespace(id="contract-1",
                                 body={"workload_id": "workload-1"})]
    worker_module._policy_synthesis_inputs = lambda session_factory, params: (
        {"resources": []}, contracts, {"nodes": [], "edges": []},
        {"findings": []}, {"timeout_seconds": 1})
    t0 = time.monotonic()
    result = worker._run_policy_synthesis_bounded(
        "job-1", {"bounds": {"timeout_seconds": 1}},
        _compute="backend.tests.test_hard_bound_m6.slow_compute")
    dt = time.monotonic() - t0
    print(f"[4] P5 slow compute: status={result.get('status')} "
          f"reason={result.get('reason')!r} in {dt:.2f}s "
          f"(bound 1 + 5 + kill)")
    results["4 M6 P5"] = result.get("status") == "unknown" and dt < 9
    print(f"[4] children left behind: {multiprocessing.active_children()}")
    results["4 M6 P5"] = results["4 M6 P5"] \
        and not multiprocessing.active_children()

    t0 = time.monotonic()
    outcome = worker._run_p8_rerun_bounded(
        "job-1", "reverify_recoverability",
        {"snapshot": {}, "contract": {}, "bounds": {"timeout_seconds": 1}},
        _runner="backend.tests.test_hard_bound_m6.slow_runner")
    dt = time.monotonic() - t0
    print(f"[5] P8 slow re-run: verdict={outcome.get('verdict')} "
          f"reason={outcome.get('output', {}).get('reason')!r} in {dt:.2f}s "
          f"(bound 1 + 5 + kill)")
    results["5 M6 P8"] = outcome.get("verdict") == "unknown" and dt < 9
    print(f"[5] children left behind: {multiprocessing.active_children()}")
    results["5 M6 P8"] = results["5 M6 P8"] \
        and not multiprocessing.active_children()

    print()
    for part, passed in results.items():
        print(f"  {part}: {'PASS' if passed else 'FAIL'}")
    failed = [p for p, ok in results.items() if not ok]
    print("HARD-BOUND MEASUREMENT DONE: "
          + ("ALL PARTS PASS" if not failed else f"FAILED: {', '.join(failed)}"))
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
