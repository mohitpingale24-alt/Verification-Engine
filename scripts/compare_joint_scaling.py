"""Compare retained before/after joint measurements with identical inputs.

Runs were collected sequentially, not interleaved or randomized. Completion
differences are reported without a speedup ratio or production capacity claim.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from statistics import median

ROOT = Path(__file__).resolve().parents[1]


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def read_report(path):
    report = json.loads(path.read_text())
    payload = {key: value for key, value in report.items() if key != "report_payload_sha256"}
    if digest(payload) != report.get("report_payload_sha256"):
        raise ValueError(f"Report payload hash failed: {path}")
    if not report.get("sources_unchanged_during_run"):
        raise ValueError(f"Sources changed during measurement: {path}")
    rows = {row["id"]: row for row in report["runs"]}
    if len(rows) != len(report["runs"]):
        raise ValueError(f"Duplicate measurement identifier: {path}")
    for row in rows.values():
        if not (row["outcome"] == "completed" and row["inputs_unchanged"]
                and row["sources_unchanged_during_case"] and row["model"]["actual_aws_verified"] is False):
            raise ValueError(f"Invalid or cloud-verified measurement: {row['id']}")
    return report, rows


def compare(before_path, after_path):
    before, old = read_report(before_path)
    after, new = read_report(after_path)
    if old.keys() != new.keys():
        raise ValueError("Before/after measurement identifiers differ")
    groups = {}
    for identity, row in old.items():
        current = new[identity]
        if any(row[key] != current[key] for key in ("size", "topology", "repetition", "bounds", "input_sha256", "input")):
            raise ValueError(f"Before/after inputs or bounds differ: {identity}")
        groups.setdefault((row["topology"], row["size"]), []).append((row, current))
    summaries = []
    for (topology, size), pairs in sorted(groups.items(), key=lambda item: (item[0][1], item[0][0])):
        versions = [{row["engine_version"] for row in column} for column in zip(*pairs)]
        summaries.append({"topology": topology, "backup_count": size, "repetitions": len(pairs),
            "engine_versions": {"before": sorted(versions[0]), "after": sorted(versions[1])},
            "before": summarize([pair[0] for pair in pairs]),
            "after": summarize([pair[1] for pair in pairs])})
    return {"generated_at": datetime.now(timezone.utc).isoformat(),
        "evidence_kind": "matched_retained_sequential_measurements", "aws_calls": 0, "application_database_writes": 0,
        "source_reports": {label: {"path": str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path),
            "file_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "report_payload_sha256": report["report_payload_sha256"], "sources": report["sources"]}
            for label, path, report in (("before", before_path, before), ("after", after_path, after))},
        "pairs": len(old), "all_inputs_and_bounds_identical": True, "groups": summaries,
        "claim_scope": "Fresh-process local generated finite-model inputs with unchanged three-second/search bounds in this retained run. Before/after batches were sequential, not randomized or interleaved; no causal speedup ratio, AWS timing, worst-case complexity or production capacity claim. An unknown baseline and completed current result represent different completed work."}


def summarize(rows):
    return {"median_engine_seconds": median(row["measurement"]["engine_wall_seconds"] for row in rows),
        "median_process_peak_rss_bytes": median(row["measurement"]["process_peak_rss_bytes"] for row in rows),
        "joint_wins": sum(row["model"]["timed_status"] == "winning_within_model" for row in rows),
        "unknown": sum(row["model"]["timed_status"] == "unknown" for row in rows),
        "all_initial_plans_retained": all(row["model"]["initial_plans_exported"] == row["size"] for row in rows)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=Path, default=ROOT / "artifacts/validation/archive/engine-1.3.1/joint-scaling-20261011.json")
    parser.add_argument("--after", type=Path, default=ROOT / "artifacts/validation/joint-scaling-20261011.json")
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/validation/joint-scaling-comparison-20261011.json")
    args = parser.parse_args()
    try:
        report = compare(args.before.resolve(), args.after.resolve())
    except (ValueError, KeyError, OSError) as error:
        parser.error(str(error))
    report["comparison_script_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    report["report_payload_sha256"] = digest(report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"report": str(args.output.resolve()), "pairs": report["pairs"], "groups": report["groups"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
