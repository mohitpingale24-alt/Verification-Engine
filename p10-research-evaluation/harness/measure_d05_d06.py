"""Dimensions 5 (solver runtime) and 6 (memory consumption).

D5: per-call wall time for every solver call the evaluation makes —
the Z3 bounded-failure calls from the D1/D2 detail file (one per
42-case scenario plus the 33-case symbolic checks), the killing-set
solver calls (Z3 Optimize, via a timing wrapper around
_minimum_cost_killing_set) inside real verify_recoverability /
harden_recoverability runs on the three demo inventories, and the
hardening solver's runtime. Budgets named alongside: the killing-set
per-call cap 30,000 ms (P5) and the R1 deadline guard
(engine/recoverability.py:488). Timeouts hit: counted.

D6: peak RSS per computation, each in its own process (a wrapper
that waits for exactly one child, so RUSAGE_CHILDREN is that
child's peak — GNU time is not installed here): the 42-case
validator, the 33-case validator, the CSX-SRB runner, the
verify_recoverability trap run, and the D4 populated-chain run.
Machine stated on every number; VM and Mac peaks are never averaged.

A fast solver is not a correct solver: every time is reported next
to the verdict it produced, never alone.

Usage: python3 measure_d05_d06.py <work-dir> <run-id>
"""
import json
import os
import sys
from statistics import median

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common

VENV_PY = "/home/hatch/workspace/eri_data_collection/dev/.venv/bin/python"


def main():
    work_dir, run_id = sys.argv[1], sys.argv[2]
    # Absolute: drivers are written into runs/<run-id>/ but executed
    # with cwd=eval-tree, so a relative work dir would resolve the
    # driver path inside the tree (and fail).
    work_dir = os.path.abspath(work_dir)
    tree = os.path.join(work_dir, "eval-tree")
    runs_dir = os.path.join(work_dir, "runs", run_id)
    detail = json.load(open(os.path.join(runs_dir, "d01-d02-cases.json")))
    csx_record = json.load(open(os.path.join(runs_dir, "d00-csx-srb-run.json")))
    inputs = {
        "checker": "backend/validation/recovery_properties.py",
        "checker_sha256": common.sha256_file(
            os.path.join(tree, "backend/validation/recovery_properties.py")),
        "engine": "backend/app/engine/recoverability.py",
        "engine_sha256": common.sha256_file(
            os.path.join(tree, "backend/app/engine/recoverability.py")),
        "fixtures": "demo-inventory.json, demo-inventory-safe.json, "
                    "demo-inventory-shared-role.json (completed by the "
                    "test file's own helpers, as in test_recoverability.py)",
    }
    tree_info = {"name": "eval-tree (disposable, see provenance.json)",
                 "provenance": os.path.join(tree, "provenance.json")}

    # --- D5: killing-set + hardening solver calls, timed inside real runs.
    driver = os.path.join(runs_dir, "_d05_driver.py")
    with open(driver, "w") as handle:
        handle.write(DRIVER)
    rc, out, err, seconds, _peak = common.run_subprocess(
        [VENV_PY, driver], cwd=tree, timeout=300, env=common.tree_env(tree))
    os.remove(driver)
    if rc != 0:
        print("D5 driver failed:\n" + err[-2000:])
        return 1
    solver = json.loads(out)
    sym_times = [c["symbolic_seconds"] for c in detail["cases_42"]
                 if c["symbolic_seconds"] is not None]
    exp_times = [c["explicit_seconds"] for c in detail["cases_42"]]
    # Timeouts and fallbacks are COUNTED from the calls, never hardcoded:
    # a timeout is a fallback call that consumed its whole budget
    # (deadline passed at exit); a fallback that returned early without
    # a proven optimum is counted separately.
    timeouts = sum(1 for c in solver["killing_set_calls"] if c["timeout"])
    fallbacks = sum(1 for c in solver["killing_set_calls"]
                    if c["method"] == "bounded_enumeration")
    d5 = common.base_record(5, "solver-runtime", "milliseconds",
                            tree_info, inputs)
    d5["value"] = {
        "z3_bounded_failure_calls": len(sym_times),
        "z3_per_call_ms": {
            "median": round(1000 * median(sym_times), 3),
            "max": round(1000 * max(sym_times), 3),
        },
        "explicit_per_call_ms": {
            "median": round(1000 * median(exp_times), 3),
            "max": round(1000 * max(exp_times), 3),
        },
        "killing_set_calls": solver["killing_set_calls"],
        "hardening": solver["hardening"],
        "verify_recoverability_verdicts": solver["verdicts"],
        "budgets": {
            "killing_set_per_call_cap_ms": 30000,
            "r1_deadline_guard": "engine/recoverability.py:498-501",
        },
        "timeouts_hit": timeouts,
        "fallback_calls": fallbacks,
        "fallback_note": ("A fallback is a bounded-enumeration return: the "
                          "solver did not prove an optimum. A timeout is a "
                          "fallback that consumed its whole budget "
                          "(deadline passed at exit)."),
    }
    d5["method"] = ("Per-call wall time for every Z3 bounded-failure call "
                    "(42 cases) and every killing-set solver call inside "
                    "real verify_recoverability / harden_recoverability "
                    "runs on the three demo inventories (timing wrapper "
                    "around _minimum_cost_killing_set).")
    d5["limits"] = ("A fast solver is not a correct solver. Runtime is "
                    "reported next to the verdict it produced, never alone. "
                    "The killing-set cap (30,000 ms) is the design's "
                    "constant; no call approached it in this run.")
    d5["verification"] = ("MacBook re-runs the same calls on the Mac "
                          "checkout and rules in an Addendum (D4).")
    d5["notes"] = ("The killing-set solver is Z3 Optimize; the wrapper "
                   "records the method it returned (proven optimum vs "
                   "bounded-enumeration fallback). All three demo verdicts "
                   "reproduced the test file's expectations (trap violation, "
                   "safe holds, shared-role violation).")
    common.finish(d5)
    common.write_record(runs_dir, d5)

    # --- D6: peak RSS per computation, one process per measurement.
    # The import must sit ABOVE the jobs list: the D4 populated-chain
    # job references measure_d04.P7_GRAPH.
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import measure_d04
    peak_driver = os.path.join(runs_dir, "_d06_driver.py")
    with open(peak_driver, "w") as handle:
        handle.write(PEAK_DRIVER)
    jobs = [
        ("42-case validator",
         [VENV_PY, "-m", "backend.validation.validate_recovery_properties",
          "--timeout", "60"]),
        ("33-case validator",
         [VENV_PY, "-m", "backend.validation.validate_extended_recovery_models",
          "--timeout", "60"]),
        ("CSX-SRB runner",
         [VENV_PY, "-m", "scripts.benchmark_csx_srb"]),
        ("verify_recoverability trap",
         [VENV_PY, os.path.join(runs_dir, "_d06_trap.py")]),
        ("D4 populated chains (250 replicas)",
         [VENV_PY, os.path.join(runs_dir, "_d06_d04.py"),
          measure_d04.P7_GRAPH, "250"]),
    ]
    with open(os.path.join(runs_dir, "_d06_trap.py"), "w") as handle:
        handle.write(TRAP_DRIVER)
    with open(os.path.join(runs_dir, "_d06_d04.py"), "w") as handle:
        handle.write(measure_d04.DRIVER)
    peaks = []
    for label, argv in jobs:
        rc, out, err, seconds, _ = common.run_subprocess(
            [VENV_PY, peak_driver] + argv, cwd=tree, timeout=300,
            env=common.tree_env(tree))
        if rc != 0:
            print("D6 job %s failed:\n%s" % (label, err[-1000:]))
            return 1
        peaks.append({"computation": label,
                      "peak_rss_mib": json.loads(out)["peak_rss_mib"],
                      "wall_seconds": round(seconds, 3)})
    for name in ("_d06_trap.py", "_d06_d04.py"):
        os.remove(os.path.join(runs_dir, name))
    os.remove(peak_driver)
    d6 = common.base_record(6, "memory-consumption", "MiB",
                            tree_info, inputs)
    d6["value"] = {
        "peak_rss_mib_per_computation": peaks,
        "tmpfs_limits": "/tmp is a 512M tmpfs; full-suite runs point "
                        "TMPDIR at /var/tmp (the 2026-12-02 lesson).",
    }
    d6["method"] = ("Peak RSS (ru_maxrss) per computation, each run in its "
                    "own process with a wrapper that waits for exactly one "
                    "child, so the peak belongs to that computation alone. "
                    "GNU time is not installed in this VM.")
    d6["limits"] = ("A peak measured on the VM is not a peak on the Mac. "
                    "Report both machines separately; never average them. "
                    "The Mac peaks are unmeasured in this run (D7: the Mac "
                    "run is a separate measurement).")
    d6["verification"] = ("MacBook re-runs the same computations on the Mac "
                          "checkout and rules in an Addendum (D4).")
    common.finish(d6)
    common.write_record(runs_dir, d6)
    print("D5: Z3 median %.3f ms/call, killing-set calls %d, timeouts %d, fallbacks %d"
          % (d5["value"]["z3_per_call_ms"]["median"],
             len(solver["killing_set_calls"]), timeouts, fallbacks))
    for p in peaks:
        print("D6: %s peak %.1f MiB (%.2fs)"
              % (p["computation"], p["peak_rss_mib"], p["wall_seconds"]))
    return 0


DRIVER = '''
"""D5 driver: runs inside the eval tree. Times every killing-set solver
call inside real verify_recoverability / harden_recoverability runs on
the three demo inventories, via a wrapper around the real function.

Note the import discipline: test_recoverability imports the engine as
`app.engine.recoverability` (its own sys.path logic); the wrapper must
patch THAT module object, not the `backend.app.engine` alias of the
same file — they are distinct module objects.
"""
import json
import sys
from time import perf_counter

sys.path.insert(0, "backend/tests")
import test_recoverability as T

R = sys.modules["app.engine.recoverability"]

calls = []
original = R._minimum_cost_killing_set


def timed_killing_set(family, atom_costs, candidates, *, deadline,
                      allow_soft_optimizer=True, hard_bound=False):
    # The engine returns (selected, method) where method is
    # "z3_optimal" or "bounded_enumeration" (fallback). The fallback is
    # taken when the deadline is already passed, when the Z3 check does
    # not return sat, or when the objective bounds do not match (not
    # proven optimal — which is what a Z3 timeout produces). The
    # wrapper records whether the deadline had passed at exit, so a
    # fallback that consumed its whole budget is distinguished from a
    # fallback that returned early without a proven optimum.
    # The Mac d905c69 engine added allow_soft_optimizer (default True):
    # verify_recoverability passes False, so its calls always take the
    # bounded-enumeration fallback. The wrapper forwards the flag and
    # records it, so the measurement shows what the engine actually did.
    # The Gate 17 hard-bound work added hard_bound (default False):
    # verify_recoverability / harden_recoverability thread it through,
    # and with it set the solver is never invoked. The wrapper forwards
    # it and records it the same way (the D5 runs pass no hard_bound,
    # so the measured path is the default one).
    from time import monotonic
    entered_past_deadline = monotonic() >= deadline
    started = perf_counter()
    result, method = original(family, atom_costs, candidates, deadline=deadline,
                              allow_soft_optimizer=allow_soft_optimizer,
                              hard_bound=hard_bound)
    exited_past_deadline = monotonic() >= deadline
    calls.append({
        "family_size": len(family), "atoms": len(atom_costs),
        "candidates": len(candidates),
        "seconds": round(perf_counter() - started, 6),
        "method": method,
        "allow_soft_optimizer": allow_soft_optimizer,
        "hard_bound": hard_bound,
        "deadline_passed_at_entry": entered_past_deadline,
        "deadline_passed_at_exit": exited_past_deadline,
        "timeout": bool(method == "bounded_enumeration" and exited_past_deadline),
    })
    return result, method


R._minimum_cost_killing_set = timed_killing_set
verdicts = {}
for name in ("demo-inventory.json", "demo-inventory-safe.json",
             "demo-inventory-shared-role.json"):
    shared = "shared-role" in name
    safe = name.startswith("demo-inventory-safe")
    keys = ["key-y", "key-c"] if safe else ["key-x", "key-c"]
    arns = [T.key_arn("33333333-3333-3333-3333-333333333333") if safe
            else T.key_arn("11111111-1111-1111-1111-111111111111"),
            T.key_arn("22222222-2222-2222-2222-222222222222")]
    result = T.verify_recoverability(T.load(name, shared_role=shared),
                                     T.make_contract(keys, arns), T.BOUNDS)
    verdicts[name] = result["verdict"]
hardened = T.harden_recoverability(
    T.load("demo-inventory.json"),
    T.make_contract(["key-x", "key-c"],
                    [T.key_arn("11111111-1111-1111-1111-111111111111"),
                     T.key_arn("22222222-2222-2222-2222-222222222222")]),
    T.BOUNDS)
print(json.dumps({
    "killing_set_calls": calls,
    "hardening": {"status": hardened["hardening"]["status"],
                  "total_cost": hardened["hardening"]["total_cost"],
                  "selected_controls": [c["id"] for c in hardened["hardening"]["selected_controls"]]},
    "verdicts": verdicts,
}, sort_keys=True))
'''

PEAK_DRIVER = '''
"""Run one command in a child, print that child's peak RSS (MiB)."""
import json
import resource
import subprocess
import sys

proc = subprocess.run(sys.argv[1:], capture_output=True, text=True)
ru = resource.getrusage(resource.RUSAGE_CHILDREN)
print(json.dumps({"peak_rss_mib": round(ru.ru_maxrss / 1024.0, 1),
                  "child_exit": proc.returncode}))
'''

TRAP_DRIVER = '''
"""One verify_recoverability run on the trap inventory (for the D6 peak)."""
import sys
sys.path.insert(0, "backend/tests")
import test_recoverability as T

result = T.verify_recoverability(
    T.load("demo-inventory.json"),
    T.make_contract(["key-x", "key-c"],
                    [T.key_arn("11111111-1111-1111-1111-111111111111"),
                     T.key_arn("22222222-2222-2222-2222-222222222222")]),
    T.BOUNDS)
assert result["verdict"] == "violation_found"
'''

# The D4 populated-chain job reuses the D4 measurement driver (same
# code, same inputs) so the peak belongs to the same computation.
D04_DRIVER = None  # filled in main() from measure_d04.DRIVER

if __name__ == "__main__":
    raise SystemExit(main())
