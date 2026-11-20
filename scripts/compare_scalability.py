"""Measure old and current engines on identical generated local inputs."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import statistics
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.validation.performance import baseline_directory
from scripts.benchmark_engine import engine_source, run_case


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/validation/scalability-comparison.json")
    parser.add_argument("--sizes", type=int, nargs="+", default=[100, 1000])
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--timeout-seconds", type=float, default=3)
    parser.add_argument("--max-states", type=int, default=20000)
    args = parser.parse_args()
    if args.repetitions < 1 or any(size < 1 for size in args.sizes):
        parser.error("Sizes and repetitions must be positive")
    if not .01 <= args.timeout_seconds <= 300 or not 1 <= args.max_states <= 200000:
        parser.error("Bounds are outside the supported engine limits")
    current_source = engine_source()
    rows = []
    with baseline_directory(args.baseline) as (preserved, baseline_source):
        for family in ("recovery_candidates", "unrelated_inventory"):
            for size in args.sizes:
                for repetition in range(1, args.repetitions + 1):
                    case = {"id": f"paired-{family}-{size}-r{repetition}", "family": family,
                            "size": size, "repetition": repetition,
                            "bounds": {"attack_depth": 1, "recovery_depth": 8,
                                       "max_states": args.max_states, "timeout_seconds": args.timeout_seconds}}
                    # Alternate ordering across repetitions to reduce order bias.
                    order = ("baseline", "current") if repetition % 2 else ("current", "baseline")
                    pair = {"case": case, "execution_order": list(order)}
                    for kind in order:
                        pair[kind] = run_case(case, "123456789012", "us-east-1", 15,
                                              preserved if kind == "baseline" else None)
                    before, after = pair["baseline"], pair["current"]
                    pair["same_input_hashes"] = (before.get("input", {}).get("snapshot_sha256") ==
                                                 after.get("input", {}).get("snapshot_sha256") and
                                                 before.get("input", {}).get("contract_sha256") ==
                                                 after.get("input", {}).get("contract_sha256"))
                    rows.append(pair)
                    print(json.dumps({"case": case["id"], "baseline": before.get("engine", {}).get("status", before["outcome"]),
                                      "current": after.get("engine", {}).get("status", after["outcome"])}), flush=True)
        stable_baseline = engine_source(preserved)["files_sha256"] == {
            f"backend/app/engine/{name}": digest for name, digest in baseline_source["files_sha256"].items()}
    summary = []
    for family in ("recovery_candidates", "unrelated_inventory"):
        for size in args.sizes:
            group = [row for row in rows if row["case"]["family"] == family and row["case"]["size"] == size]
            item = {"family": family, "size": size, "repetitions": len(group)}
            for kind in ("baseline", "current"):
                completed = [row[kind] for row in group if row[kind]["outcome"] == "completed"]
                item[kind] = {"returned_measurements": len(completed),
                              "statuses": [row["engine"]["status"] for row in completed],
                              "median_engine_seconds": statistics.median(row["measurement"]["engine_wall_seconds"] for row in completed) if completed else None,
                              "median_peak_rss_bytes": statistics.median(row["measurement"]["process_peak_rss_bytes"] for row in completed) if completed else None}
            statuses = item["baseline"]["statuses"] + item["current"]["statuses"]
            comparable = len(statuses) == 2 * args.repetitions and len(set(statuses)) == 1 and "unknown" not in statuses
            item["completed_same_conclusion"] = comparable
            item["median_speedup"] = (item["baseline"]["median_engine_seconds"] / item["current"]["median_engine_seconds"]) if comparable else None
            summary.append(item)
    valid = (stable_baseline and engine_source() == current_source and
             all(row["same_input_hashes"] and
                 all(row[kind]["outcome"] == "completed" and all(row[kind]["integrity"].values())
                     for kind in ("baseline", "current")) for row in rows))
    report = {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
              "scope": "Paired finite-model timing measurements, not cloud or production qualification",
              "method": "Fresh process per engine/case; identical input hashes; alternating old/current order; incomplete results retained",
              "source": {"baseline": baseline_source, "current": current_source,
                         "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                         "benchmark_script_sha256": hashlib.sha256((ROOT / "scripts/benchmark_engine.py").read_bytes()).hexdigest()},
              "integrity_passed": valid, "aws_calls": 0, "application_database_writes": 0,
              "summary": summary, "pairs": rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"report": str(args.output.resolve()), "integrity_passed": valid, "summary": summary}))
    return 0 if valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
