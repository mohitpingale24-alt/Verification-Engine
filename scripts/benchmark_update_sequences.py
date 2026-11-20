"""Paired cumulative updates, preparation amortization and separate memory samples."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import platform
import resource
from statistics import median
import sys
from time import perf_counter_ns
import tracemalloc

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend.app.engine import analyze_inventory
from backend.validation.branch_recheck_cases import _base, _revoke_restore
from backend.validation.certificates import canonical_sha256, verify_strategy_certificate
from backend.validation.requalification import ModelRequalificationSession
from backend.validation.reporting import source_manifest

LIMITS = {"timeout_seconds": 30, "max_states": 200000, "max_nodes": 20000, "max_edges": 100000}


def sequence(base):
    current = deepcopy(base)
    for index in range(3):
        current["contract"]["name"] = f"Cumulative metadata update {index}"
        yield f"metadata_{index}", deepcopy(current)
    recovery = current["bounds"]["containment_timing"]["recovery"]
    recovery["operation_delays"]["application:Validate"]["min_ticks"] = 1
    yield "timing_changed", deepcopy(current)
    _revoke_restore(current)
    yield "restore_revoked", deepcopy(current)
    current["snapshot"]["principals"] = deepcopy(base["snapshot"]["principals"])
    yield "restore_authority_restored", deepcopy(current)
    recovery["restore_outcomes"] = ["COMPLETED", "FAILED"]
    yield "failure_added", deepcopy(current)
    recovery["restore_outcomes"] = ["COMPLETED"]
    recovery["operation_delays"] = deepcopy(base["bounds"]["containment_timing"]["recovery"]["operation_delays"])
    yield "timing_and_outcomes_restored", deepcopy(current)


def timed(call):
    start = perf_counter_ns()
    result = call()
    return result, perf_counter_ns() - start


def memory(call):
    tracemalloc.start()
    try:
        call()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def full(certificate, source):
    rebound = {**certificate, "inputs_sha256": {k: canonical_sha256(v) for k, v in source.items()}}
    return verify_strategy_certificate(rebound, **source, **LIMITS)


def manifest():
    cases = [{"topology": topology, "width": width,
              "original_sha256": canonical_sha256(_base(topology, width)),
              "updates": [{"id": name, "source_sha256": canonical_sha256(source)} for name, source in sequence(_base(topology, width))]}
             for topology in ("distinct", "shared", "shared_held_roles") for width in (1, 2, 4)]
    return {"schema_version": 1, "cases": cases, "case_sha256": canonical_sha256(cases)}


def run(frozen, repetitions):
    if frozen != manifest():
        raise ValueError("Frozen sequence changed")
    rows, passed = [], True
    for case in frozen["cases"]:
        base = _base(case["topology"], case["width"])
        model, synthesis_ns = timed(lambda: analyze_inventory(**base))
        certificate = model["strategy"]["timed_model"]["strategy_certificate"]["certificate"]
        row = {**case, "nodes": len(certificate["nodes"]), "initial_synthesis_ns": synthesis_ns,
               "preparations_ns": [], "attempts": [], "memory_samples": []}
        for repeat in range(repetitions):
            session, cost = timed(lambda: ModelRequalificationSession(certificate, **base, dependency_mode="branch_dependencies", **LIMITS))
            if session.baseline_result["status"] != "verified":
                raise ValueError("Unverified baseline")
            row["preparations_ns"].append(cost)
            for step, (name, source) in enumerate(sequence(base)):
                methods = ("full", "selective") if (step + repeat) % 2 == 0 else ("selective", "full")
                sample = {"repeat": repeat, "update": name, "order": methods}
                for method in methods:
                    result, duration = timed(lambda: full(certificate, source) if method == "full" else session.requalify(**source))
                    status = result["status"] if method == "full" else (result.get("verification") or {}).get("status")
                    sample[method] = {"ns": duration, "status": status,
                                      "branch_replay": result.get("branch_replay") if method == "selective" else None}
                sample["agreed"] = sample["full"]["status"] == sample["selective"]["status"]
                sample["false_approval"] = sample["selective"]["status"] == "verified" and sample["full"]["status"] != "verified"
                passed &= sample["agreed"] and not sample["false_approval"]
                row["attempts"].append(sample)
        # Allocation tracing is deliberately separate from paired runtime.
        row["preparation_peak_python_bytes"] = memory(lambda: ModelRequalificationSession(certificate, **base, dependency_mode="branch_dependencies", **LIMITS))
        session = ModelRequalificationSession(certificate, **base, dependency_mode="branch_dependencies", **LIMITS)
        for name, source in sequence(base):
            full_peak = memory(lambda: full(certificate, source))
            selective_peak = memory(lambda: session.requalify(**source))
            replacement, duration = timed(lambda: analyze_inventory(**source))
            recovery = replacement["strategy"]["timed_model"]
            candidate = recovery.get("strategy_certificate", {}).get("certificate")
            replacement_check = full(candidate, source)["status"] if candidate else None
            passed &= candidate is None or replacement_check == "verified"
            row["memory_samples"].append({"update": name, "full_peak_python_bytes": full_peak,
                "selective_peak_python_bytes": selective_peak, "resynthesis_ns": duration,
                "resynthesis_model_status": recovery["model_status"], "replacement_replay_status": replacement_check})
        row["total_sequence_ratio_including_preparation"] = median([
            (row["preparations_ns"][repeat] + sum(a["selective"]["ns"] for a in row["attempts"] if a["repeat"] == repeat)) /
            sum(a["full"]["ns"] for a in row["attempts"] if a["repeat"] == repeat) for repeat in range(repetitions)])
        rows.append(row)
        print(f"{case['topology']} width {case['width']}: {len(row['attempts'])} pairs", flush=True)
    samples = [a for row in rows for a in row["attempts"]]
    return {"schema_version": 1, "status": "passed" if passed else "failed", "case_sha256": frozen["case_sha256"],
        "repetitions": repetitions, "pairs": len(samples), "agreed": sum(a["agreed"] for a in samples),
        "false_approvals": sum(a["false_approval"] for a in samples),
        "slower_selective_pairs": sum(a["selective"]["ns"] > a["full"]["ns"] for a in samples),
        "process_peak_rss_platform_units": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "platform": platform.platform(), "python": platform.python_version(),
        "memory_scope": "Separate tracemalloc Python allocation peaks; process high-water RSS includes all methods and is not a per-method native-memory comparison",
        "scope": "Generated cumulative changes, original baseline cache retained; full replay validates the old policy while resynthesis asks for a replacement; no AWS or production capacity claim",
        "rows": rows, "source_manifest": source_manifest(["scripts/benchmark_update_sequences.py", "backend/validation/branch_recheck_cases.py",
            "backend/validation/requalification.py", "backend/validation/certificates.py"])}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--freeze-manifest", type=Path)
    p.add_argument("--manifest", type=Path)
    p.add_argument("--output", type=Path)
    p.add_argument("--repetitions", type=int, default=3)
    args = p.parse_args()
    if args.freeze_manifest:
        if args.manifest or args.output: p.error("Freeze separately")
        with args.freeze_manifest.open("x") as f: json.dump(manifest(), f, indent=2)
        return 0
    if not args.manifest or not args.output or not 1 <= args.repetitions <= 10: p.error("Manifest, new output and 1–10 repetitions required")
    if args.output.exists(): p.error("Preserve old evidence; choose new output")
    result = run(json.loads(args.manifest.read_text()), args.repetitions)
    with args.output.open("x") as f: json.dump(result, f, indent=2, allow_nan=False)
    return int(result["status"] != "passed")


if __name__ == "__main__":
    raise SystemExit(main())
