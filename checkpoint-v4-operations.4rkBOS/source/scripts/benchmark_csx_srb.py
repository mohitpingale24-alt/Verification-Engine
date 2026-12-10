"""Measure bounded graph and finite-state controls separately from observations.

Run from the checkout with python -m scripts.benchmark_csx_srb.
"""

import json
from pathlib import Path
import platform
from statistics import median
import subprocess
import sys
from time import monotonic, perf_counter
from types import SimpleNamespace
import tracemalloc

from backend.app.exposure import SUPPORTED_SCHEMA_VERSION, correlate_exposure
from backend.validation.recovery_properties import bounded_failure_check, check_recovery_properties


def measure(operation, repetitions=3):
    durations = []
    result = None
    for _ in range(repetitions):
        started = perf_counter()
        result = operation()
        durations.append(perf_counter() - started)
    tracemalloc.start()
    try:
        operation()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return result, {"median_seconds": median(durations), "runs": repetitions,
                    "python_traced_peak_bytes": peak}


def reference_agreement(module):
    completed = subprocess.run([sys.executable, "-m", module, "--timeout", "60"],
                               check=True, capture_output=True, text=True, timeout=70)
    report = json.loads(completed.stdout)
    return {"scope": report["scope"], "cases": len(report["cases"]),
            "matched": sum(row["matched"] for row in report["cases"]),
            "runner_seconds": report["duration_seconds"]}


def state_controls():
    rows = []
    for size in (16, 64, 256, 1024, 4096, 4097):
        transitions = SimpleNamespace(
            initial=0, goal=frozenset({size - 1}), failure=frozenset(),
            successors=tuple((index + 1,) for index in range(size - 1)) + ((),),
        )
        explicit, elapsed = measure(lambda: check_recovery_properties(
            transitions, deadline=monotonic() + 5))
        assert explicit["status"] == ("complete" if size <= 4096 else "unknown")
        if size <= 4096:
            assert explicit["inevitable_recovery"]["holds"] is True
        rows.append({"states": size, "explicit_status": explicit["status"],
                     "explicit": elapsed})
    for size in (4, 16, 32):
        model = SimpleNamespace(
            initial=0, goal=frozenset(), failure=frozenset({size - 1}),
            successors=tuple((index + 1,) for index in range(size - 1)) + ((),),
        )
        smt, elapsed = measure(lambda: bounded_failure_check(
            model, steps=size - 1, deadline=monotonic() + 5))
        assert smt["status"] == "counterexample"
        rows.append({"states": size, "transition_bound": size - 1,
                     "bounded_status": smt["status"], "bounded_smt": elapsed})
    return rows


def graph_controls():
    rows = []
    for size in (10, 100, 500, 1000, 2000):
        nodes = [{"type": "RESOURCE", "id": f"local://container/control-{index}",
                  "kind": "container", "label": f"control-{index}"} for index in range(size)]
        edges = [{"id": f"edge-{index}", "type": "CONTAINS",
                  "source": {"type": "RESOURCE", "id": nodes[index]["id"]},
                  "target": {"type": "RESOURCE", "id": nodes[index + 1]["id"]},
                  "status": "active", "freshness": "fresh",
                  "provenance": {"classification": "observed"}}
                 for index in range(size - 1)]
        graph = {"schema_version": SUPPORTED_SCHEMA_VERSION, "scope": "saved_inventory_evidence",
                 "inventory": {"id": "generated-scale-control"}, "nodes": nodes, "edges": edges}
        result, elapsed = measure(lambda: correlate_exposure(graph))
        assert not result["findings"]
        rows.append({"nodes": size, "edges": len(edges), "exposures": len(result["findings"]),
                     **elapsed})
    return rows


def main():
    import z3

    assert Path("backend/validation/recovery_properties.py").is_file(), "Run from the checkout root"
    output = {
        "dataset": "CSX-SRB",
        "input_classification": "generated_finite_models_and_graph_controls",
        "environment": {"python": platform.python_version(), "platform": platform.system(),
                        "architecture": platform.machine(), "z3": z3.get_version_string()},
        "reference_agreement": [reference_agreement(module) for module in (
            "backend.validation.validate_recovery_properties",
            "backend.validation.validate_extended_recovery_models",
        )],
        "state_controls": state_controls(),
        "graph_controls": graph_controls(),
    }
    print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
