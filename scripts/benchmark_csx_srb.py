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
import uuid

from backend.app.exposure import SUPPORTED_SCHEMA_VERSION, correlate_exposure
from backend.validation.recovery_properties import bounded_failure_check, check_recovery_properties
from scripts.csx_srb_manifest import (
    build_run_manifest,
    canonical_sha256,
    file_sha256,
    _frozen_tree,
)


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


def reference_detail(module):
    """The full parsed report of a reference driver run (the whole
    stdout, kept for hashing -- the summary alone cannot be
    re-checked). Same subprocess call as the extended runner."""
    completed = subprocess.run([sys.executable, "-m", module, "--timeout", "60"],
                               check=True, capture_output=True, text=True, timeout=70)
    return json.loads(completed.stdout)


def reference_agreement(report):
    """The summary of a reference driver's full parsed report."""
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
        if explicit["status"] != ("complete" if size <= 4096 else "unknown"):
            raise RuntimeError(
                f"state_controls: size {size}: expected explicit status "
                f"{'complete' if size <= 4096 else 'unknown'}, "
                f"got {explicit['status']!r}")
        if size <= 4096:
            if explicit["inevitable_recovery"]["holds"] is not True:
                raise RuntimeError(
                    f"state_controls: size {size}: expected "
                    f"inevitable_recovery.holds True, got "
                    f"{explicit['inevitable_recovery']['holds']!r}")
        rows.append({"states": size, "explicit_status": explicit["status"],
                     "explicit": elapsed})
    for size in (4, 16, 32):
        model = SimpleNamespace(
            initial=0, goal=frozenset(), failure=frozenset({size - 1}),
            successors=tuple((index + 1,) for index in range(size - 1)) + ((),),
        )
        smt, elapsed = measure(lambda: bounded_failure_check(
            model, steps=size - 1, deadline=monotonic() + 5))
        if smt["status"] != "counterexample":
            raise RuntimeError(
                f"state_controls: size {size}: expected bounded status "
                f"'counterexample', got {smt['status']!r}")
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
        if result["findings"]:
            raise RuntimeError(
                f"graph_controls: size {size}: expected 0 findings, "
                f"got {len(result['findings'])}")
        rows.append({"nodes": size, "edges": len(edges), "exposures": len(result["findings"]),
                     **elapsed})
    return rows


def main():
    import z3

    if not Path("backend/validation/recovery_properties.py").is_file():
        raise RuntimeError("Run from the checkout root")
    details = [reference_detail(module) for module in (
        "backend.validation.validate_recovery_properties",
        "backend.validation.validate_extended_recovery_models",
    )]
    output = {
        "dataset": "CSX-SRB",
        "input_classification": "generated_finite_models_and_graph_controls",
        "environment": {"python": platform.python_version(), "platform": platform.system(),
                        "architecture": platform.machine(), "z3": z3.get_version_string()},
        "reference_agreement": [reference_agreement(detail) for detail in details],
        "state_controls": state_controls(),
        "graph_controls": graph_controls(),
    }
    # The run manifest (M-1): the pins for this run -- the runner,
    # the two modules the base run executes, the four reference
    # files, the two driver outputs, and the manifest builder
    # itself (L-6). The results JSON gains only a manifest_id
    # pointer to it; the measurements are untouched. Every check
    # above runs before anything is written, so a failed control
    # still writes nothing.
    import backend.app.exposure as exposure_mod
    import backend.validation.recovery_properties as recovery_mod
    import scripts.csx_srb_manifest as manifest_mod
    manifest = build_run_manifest(
        run_id=str(uuid.uuid4()), runner="scripts/benchmark_csx_srb.py",
        runner_sha256=file_sha256(Path("scripts/benchmark_csx_srb.py")),
        environment=output["environment"],
        frozen_tree=_frozen_tree(graph_schema=SUPPORTED_SCHEMA_VERSION),
        inputs={
            "file:backend/validation/validate_recovery_properties.py": {
                "sha256": file_sha256(
                    Path("backend/validation/validate_recovery_properties.py")),
                "kind": "reference_driver", "input_class": "reference_verdict"},
            "file:backend/validation/external_recovery_model.py": {
                "sha256": file_sha256(
                    Path("backend/validation/external_recovery_model.py")),
                "kind": "reference_model", "input_class": "reference_verdict"},
            "file:backend/validation/validate_extended_recovery_models.py": {
                "sha256": file_sha256(
                    Path("backend/validation/validate_extended_recovery_models.py")),
                "kind": "reference_driver", "input_class": "reference_verdict"},
            "file:backend/validation/extended_recovery_models.py": {
                "sha256": file_sha256(
                    Path("backend/validation/extended_recovery_models.py")),
                "kind": "reference_model", "input_class": "reference_verdict"},
        },
        reference_outputs={
            "reference:42": {"sha256": canonical_sha256(details[0])},
            "reference:33": {"sha256": canonical_sha256(details[1])}},
        base_runner_sha256=None,
        implementation={
            "file:backend/app/exposure.py": file_sha256(exposure_mod.__file__),
            "file:backend/validation/recovery_properties.py": file_sha256(
                recovery_mod.__file__),
            "file:scripts/csx_srb_manifest.py": file_sha256(manifest_mod.__file__),
        })
    Path("csx-srb-base-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True))
    output["manifest_id"] = manifest["manifest_id"]
    print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
