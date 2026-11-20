"""Measure declared joint-model scaling in fresh local processes, without AWS.

Generated inputs are benchmark facts only. Shared/distinct-key cases use the
same backup counts, attack/action/state/time bounds and observation profile.
This is local finite-model measurement, not provider or production capacity.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from math import isfinite
from pathlib import Path
import platform
import resource
import subprocess
import sys
from time import monotonic

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.benchmark_engine import make_fixture
from backend.validation.reporting import source_manifest

EXTRA_SOURCES = ("scripts/benchmark_joint_recovery.py", "scripts/benchmark_engine.py",
                 "backend/validation/reporting.py", "backend/app/schemas.py")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def make_joint_inputs(case, account_id, region):
    snapshot, contract = make_fixture(
        {"id": case["id"], "family": "recovery_candidates", "size": case["size"]}, account_id, region)
    if case["topology"] == "shared":
        keys = [item["id"] for item in snapshot["resources"] if item["type"] == "kms_key"]
        retained = keys[0]
        snapshot["resources"] = [item for item in snapshot["resources"]
                                 if item["type"] != "kms_key" or item["id"] == retained]
        for edge in snapshot["relationships"]:
            if edge["kind"] == "encrypted_by":
                edge["target"] = retained
        snapshot["principals"][0]["identity_policies"][0]["Statement"][0]["Resource"] = [retained]
        contract["required_operations"] = contract["required_operations"][:1]
    snapshot["principals"][1]["identity_policies"].append(
        {"Statement": [{"Effect": "Allow", "Action": "backup:DescribeRestoreJob", "Resource": "*"}]})
    zero = {"min_ticks": 0, "max_ticks": 0}
    bounds = {**case["bounds"], "containment_timing": {
        "tick_seconds": 1.0, "horizon_ticks": 2,
        "operation_delays": {operation: dict(zero) for operation in
                             ("iam:PutRolePolicy", "kms:EnableKey", "kms:CancelKeyDeletion")},
        "observation_lag_ticks": 0, "observation_fields": ["keys", "deleted", "denied_roles", "attacker_roles"],
        "initial_attacker_role_arns": [contract["compromised_principal_arn"]],
        "sessions_complete": True, "max_belief_states": 10000,
        "assumptions_reference": "Generated scaling assumptions; no actual AWS timing evidence",
        "recovery": {"deadline_ticks": 4, "sessions_valid_through_tick": 4,
            "operation_delays": {operation: dict(zero) for operation in
                                 ("sts:AssumeRole", "kms:CancelKeyDeletion", "kms:EnableKey",
                                  "backup:StartRestoreJob", "backup:WaitForRestoreCompletion", "application:Validate")},
            "observation_fields": ["keys", "deleted", "denied_roles", "restore_jobs", "application_validation"],
            "restore_outcomes": ["COMPLETED"], "validation_outcomes": ["passed"],
            "assumptions_reference": "Generated successful-outcome model assumption, not a restore experiment"}}}
    return snapshot, contract, bounds


def worker(case, account_id, region):
    from backend.app.engine import analyze_inventory
    before = source_manifest(EXTRA_SOURCES)
    snapshot, contract, bounds = make_joint_inputs(case, account_id, region)
    inputs = {"snapshot": snapshot, "contract": contract, "bounds": bounds}
    original = digest(inputs)
    started = monotonic()
    result = analyze_inventory(snapshot, contract, bounds)
    elapsed = monotonic() - started
    timed = result["strategy"]["timed_model"]
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    record = {**case, "outcome": "completed", "engine_version": result["evidence"]["engine_version"],
              "input_sha256": original, "inputs_unchanged": digest(inputs) == original,
              "input": {"backup_count": len(contract["backup_ids"]), "resource_count": len(snapshot["resources"]),
                        "key_count": sum(item["type"] == "kms_key" for item in snapshot["resources"]),
                        "principal_count": len(snapshot["principals"]), "payload_bytes": len(canonical(inputs))},
              "measurement": {"engine_wall_seconds": elapsed,
                              "process_peak_rss_bytes": int(peak if sys.platform == "darwin" else peak * 1024),
                              "full_result_json_bytes": len(canonical(result))},
              "model": {"mode_a_status": result["status"], "mode_a_complete": result["summary"]["analysis_complete"],
                        "initial_plans_exported": len(result["recovery_plans"]),
                        "initial_feasible_plans": sum(item["feasible"] is True for item in result["recovery_plans"]),
                        "timed_status": timed["model_status"], "timed_complete": timed["synthesis_complete"],
                        "containment_beliefs": timed["evaluated_belief_states"],
                        "maximum_belief_size": timed["maximum_belief_size"],
                        "recovery_beliefs": timed["recovery_workflow"].get("evaluated_belief_states", 0),
                        "model_recovery_verified": timed["model_recovery_strategy_verified"],
                        "model_deadline_verified": timed["model_overall_restore_deadline_verified"],
                        "actual_aws_verified": timed["actual_aws_mode_b_verified"],
                        "limit_reached": timed["limit_reached"]},
              "sources_unchanged_during_case": source_manifest(EXTRA_SOURCES) == before,
              "result_sha256": digest(result)}
    print(json.dumps(record), flush=True)


def run_case(case, account_id, region):
    command = [sys.executable, str(Path(__file__).resolve()), "--worker-case", json.dumps(case),
               "--account-id", account_id, "--region", region]
    started = monotonic()
    try:
        completed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
                                   timeout=case["bounds"]["timeout_seconds"] + 5)
    except subprocess.TimeoutExpired:
        return {**case, "outcome": "parent_watchdog_terminated", "parent_wall_seconds": monotonic() - started}
    if completed.returncode:
        return {**case, "outcome": "worker_failed", "exit_code": completed.returncode,
                "error": completed.stderr[-2000:]}
    record = json.loads(completed.stdout)
    record["measurement"]["parent_wall_seconds"] = monotonic() - started
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", nargs="+", type=int, default=[1, 10, 100, 1000])
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--timeout-seconds", type=float, default=3)
    parser.add_argument("--max-states", type=int, default=20000)
    parser.add_argument("--attack-depth", type=int, default=1)
    parser.add_argument("--account-id", default="000000000001", help="Generated model account identifier, never contacted")
    parser.add_argument("--region", default="us-east-1", help="Generated model region, never contacted")
    parser.add_argument("--worker-case", help=argparse.SUPPRESS)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/validation/joint-scaling-20261011.json")
    args = parser.parse_args()
    if args.worker_case:
        worker(json.loads(args.worker_case), args.account_id, args.region)
        return 0
    if (any(size < 1 or size > 1000 for size in args.sizes) or not 1 <= args.repetitions <= 10
        or not isfinite(args.timeout_seconds) or not .01 <= args.timeout_seconds <= 300
        or not 1 <= args.max_states <= 200000 or not 0 <= args.attack_depth <= 6):
        parser.error("Choose bounded positive sizes/repetitions and supported unchanged engine limits")
    before = source_manifest(EXTRA_SOURCES)
    rows = []
    for size in args.sizes:
        for topology in ("distinct", "shared"):
            for repetition in range(1, args.repetitions + 1):
                case = {"id": f"{topology}-{size}-run{repetition}", "size": size, "topology": topology,
                        "repetition": repetition, "bounds": {"attack_depth": args.attack_depth, "recovery_depth": 8,
                        "max_states": args.max_states, "timeout_seconds": args.timeout_seconds}}
                row = run_case(case, args.account_id, args.region)
                rows.append(row)
                print(json.dumps({"case": case["id"], "outcome": row["outcome"],
                                  "timed_status": row.get("model", {}).get("timed_status"),
                                  "seconds": row.get("measurement", {}).get("engine_wall_seconds")}), flush=True)
    summary = {"runs": len(rows), "completed_runs": sum(row["outcome"] == "completed" for row in rows),
               "joint_model_wins": sum(row.get("model", {}).get("timed_status") == "winning_within_model" for row in rows),
               "unknown_runs": sum(row.get("model", {}).get("timed_status") == "unknown" for row in rows),
               "all_initial_plans_retained": all(row.get("model", {}).get("initial_plans_exported") == row["size"] for row in rows)}
    after = source_manifest(EXTRA_SOURCES)
    report = {"generated_at": datetime.now(timezone.utc).isoformat(), "evidence_kind": "generated_local_fresh_process_measurements",
              "aws_calls": 0, "application_database_writes": 0, "sources": before,
              "sources_unchanged_during_run": after == before,
              "environment": {"python": platform.python_version(), "platform": platform.platform()},
              "generator_parameters": {"account_id": args.account_id, "region": args.region},
              "summary": summary, "runs": rows,
              "claim_scope": "Declared zero-delay containment then observed single-job successful recovery in generated local inputs; no provider timing or production concurrency/capacity qualification. Only benchmark summaries/hashes are retained, not complete model policy traces."}
    report["report_payload_sha256"] = digest(report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"report": str(args.output.resolve()), **summary, "sources_unchanged_during_run": after == before}))
    return 0 if (after == before and summary["all_initial_plans_retained"]
                 and all(row["outcome"] == "completed" and row["inputs_unchanged"]
                         and row["sources_unchanged_during_case"] and row["model"]["actual_aws_verified"] is False for row in rows)) else 1


if __name__ == "__main__":
    raise SystemExit(main())
