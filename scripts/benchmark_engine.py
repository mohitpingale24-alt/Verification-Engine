#!/usr/bin/env python3
"""Measure finite-model engine scaling without AWS or application database access.

All inventory facts below are generated test inputs, not collected cloud facts.
Every case runs in a fresh process and calls the real production analysis engine.
The parent watchdog covers work outside the engine's internal search deadline.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import resource
import subprocess
import sys
from time import monotonic
from uuid import UUID, uuid5


ROOT = Path(__file__).resolve().parents[1]
FIXTURE_NAMESPACE = UUID("5cd41eb4-7b11-4bed-9350-b03c8943e1b4")
FIXTURE_AT = "2026-10-11T00:00:00Z"
FIXTURE_BACKUP_AT = "2026-10-10T23:30:00Z"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def sha256(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def engine_source(directory=None):
    folder = Path(directory) if directory else ROOT / "backend/app/engine"
    manifest = {f"backend/app/engine/{path.name}": hashlib.sha256(path.read_bytes()).hexdigest()
                for path in sorted(folder.glob("*.py"))}
    return {"files_sha256": manifest, "combined_sha256": sha256(manifest)}


def policy(actions, resources="*", **extra):
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": actions, "Resource": resources, **extra}]}


def principal(identity, account_id, actions, resources="*"):
    return {"arn": identity, "account_id": account_id,
            "identity_policies": [policy(actions, resources)],
            "trust_policy": {"Version": "2012-10-17", "Statement": []},
            "session_policies": [],
            "coverage": {"identity_policies_complete": True, "boundary_complete": True,
                         "trust_complete": True, "session_policies": "absent",
                         "scp": "absent", "rcp": "absent"}}


def make_fixture(case, account_id, region):
    """A closed, fully declared model fragment; no account or AWS SDK is used."""
    size, family = case["size"], case["family"]
    selected = size if family == "recovery_candidates" else 1
    unrelated = size if family == "unrelated_inventory" else 0
    attacker = f"arn:aws:iam::{account_id}:role/BenchmarkCompromised"
    recovery = f"arn:aws:iam::{account_id}:role/BenchmarkRecovery"
    execution = f"arn:aws:iam::{account_id}:role/BenchmarkBackupExecution"
    workload = f"arn:aws:ec2:{region}:{account_id}:volume/vol-{1:017x}"
    vault = f"arn:aws:backup:{region}:{account_id}:backup-vault:BenchmarkImmutableVault"
    resources = [
        {"id": workload, "type": "ebs_volume", "account_id": account_id, "region": region,
         "properties": {"state": "available", "size_gib": 64}},
        {"id": vault, "type": "backup_vault", "account_id": account_id, "region": region,
         "properties": {"locked": True, "lock_mode": "compliance",
                        "lock_date": "2026-10-01T00:00:00Z", "access_policy_complete": True}}]
    relationships, backups, keys = [], [], []
    for number in range(1, selected + 1):
        key_uuid = str(uuid5(FIXTURE_NAMESPACE, f"{account_id}/{region}/key/{number}"))
        key = f"arn:aws:kms:{region}:{account_id}:key/{key_uuid}"
        snapshot_arn = f"arn:aws:ec2:{region}:{account_id}:snapshot/snap-{number:017x}"
        backup = f"recovery-point::{snapshot_arn}"
        keys.append(key)
        backups.append(backup)
        resources.extend([
            {"id": key, "type": "kms_key", "account_id": account_id, "region": region,
             "properties": {"state": "Enabled", "key_id": key_uuid,
                            "key_spec": "SYMMETRIC_DEFAULT", "multi_region": False,
                            "Origin": "AWS_KMS", "key_policy_complete": True,
                            "grants_complete": True, "grants": [],
                            "key_policy": policy("kms:*", Principal={
                                "AWS": f"arn:aws:iam::{account_id}:root"})}},
            {"id": backup, "type": "recovery_point", "account_id": account_id, "region": region,
             "properties": {"arn": snapshot_arn, "resource_arn": workload, "resource_type": "EBS",
                            "status": "COMPLETED", "created_at": FIXTURE_BACKUP_AT,
                            "encrypted": True, "encryption_association_complete": True,
                            "restore_metadata": {"availabilityZone": f"{region}a",
                                                 "volumeType": "gp3", "volumeSize": "64"}}}])
        relationships.extend([
            {"source": backup, "target": key, "kind": "encrypted_by"},
            {"source": backup, "target": vault, "kind": "stored_in"},
            {"source": workload, "target": backup, "kind": "backed_up_by"}])
    destructive = family == "destructive_authority"
    compromised = principal(attacker, account_id,
                            ["kms:PutKeyPolicy"] if destructive else ["kms:DisableKey"], keys)
    responder = principal(recovery, account_id,
                          ["backup:StartRestoreJob", "iam:PassRole", "kms:EnableKey",
                           "kms:CancelKeyDeletion", "iam:PutRolePolicy"])
    restore = principal(execution, account_id, ["ec2:CreateVolume", "kms:Decrypt"])
    restore["trust_policy"] = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole",
         "Principal": {"Service": "backup.amazonaws.com"}}]}
    principals = [compromised, responder, restore]
    for number in range(1, unrelated + 1):
        resources.append({
            "id": f"arn:aws:ec2:{region}:{account_id}:volume/vol-{number + selected + 1:017x}",
            "type": "ebs_volume", "account_id": account_id, "region": region,
            "properties": {"state": "available", "encrypted": False}})
        principals.append(principal(
            f"arn:aws:iam::{account_id}:role/BenchmarkUnrelated-{number:06d}", account_id,
            ["ec2:DescribeVolumes"]))
    inventory = {"account_id": account_id, "regions": [region], "collected_at": FIXTURE_AT,
                 "source": "import", "resources": resources, "principals": principals,
                 "relationships": relationships, "gaps": []}
    contract = {
        "name": f"Generated model benchmark {case['id']}", "workload_id": workload,
        "compromised_principal_arn": attacker, "recovery_principal_arn": recovery,
        "backup_ids": backups, "required_key_ids": [], "rpo_minutes": 60,
        "incident_at": FIXTURE_AT,
        "destination": {"account_id": account_id, "region": region,
                        "network_available": True, "provisioning_available": True,
                        "compatible": True, "restore_role_arn": execution},
        "validation": {"description": "Generated model assumes successful checksum validation; no restore was executed",
                       "evidence_status": "declared", "required_actions": [
                           {"principal_arn": execution, "action": "ec2:CreateVolume", "resource_arn": "*"}]},
        "required_operations": [{"principal_arn": recovery, "action": "kms:EnableKey",
                                 "resource_arn": key} for key in keys]}
    return inventory, contract


def worker(case, account_id, region, engine_directory=None):
    started = monotonic()
    sys.path.insert(0, str(ROOT))
    source_before = engine_source(engine_directory)
    if engine_directory:
        spec = importlib.util.spec_from_file_location(
            "_csx_benchmark_engine", Path(engine_directory) / "__init__.py",
            submodule_search_locations=[str(engine_directory)])
        package = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = package
        spec.loader.exec_module(package)
        analyze_inventory = package.analyze_inventory
    else:
        from backend.app.engine import analyze_inventory
    inventory, contract = make_fixture(case, account_id, region)
    snapshot_bytes, contract_bytes = canonical(inventory), canonical(contract)
    snapshot_hash, contract_hash = hashlib.sha256(snapshot_bytes).hexdigest(), hashlib.sha256(contract_bytes).hexdigest()
    generated_at = monotonic()
    result = analyze_inventory(inventory, contract, case["bounds"])
    analyzed_at = monotonic()
    encoded_result = canonical(result)
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # getrusage uses bytes on Darwin and KiB on Linux.
    peak_bytes = int(peak if sys.platform == "darwin" else peak * 1024)
    exploration = next(entry["details"] for entry in result["coverage"]
                       if entry["component"] == "bounded exploration")
    strategy = result["strategy"]
    record = {
        **case, "outcome": "completed", "fixture_scope": "generated_closed_fragment_model_test",
        "input": {"resources": len(inventory["resources"]), "principals": len(inventory["principals"]),
                  "relationships": len(inventory["relationships"]), "selected_backups": len(contract["backup_ids"]),
                  "selected_encryption_keys": sum(resource["type"] == "kms_key" for resource in inventory["resources"]),
                  "snapshot_bytes": len(snapshot_bytes), "contract_bytes": len(contract_bytes),
                  "snapshot_sha256": snapshot_hash, "contract_sha256": contract_hash},
        "measurement": {"engine_wall_seconds": analyzed_at - generated_at,
                        "import_and_generation_wall_seconds": generated_at - started,
                        "worker_wall_seconds_at_result": monotonic() - started,
                        "process_peak_rss_bytes": peak_bytes,
                        "result_json_bytes": len(encoded_result)},
        "engine": {"version": result["evidence"]["engine_version"],
                   "source_sha256": source_before["combined_sha256"], "status": result["status"],
                   "analysis_complete": result["summary"]["analysis_complete"],
                   "initial_recoverable": result["summary"]["initial_recoverable"],
                   "attack_states": result["summary"]["attack_states"],
                   "mode_a_total_states": exploration["total_states"],
                   "mode_a_recovery_queries": exploration["recovery_queries"],
                   "mode_a_full_recovery_queries": exploration.get("recovery_full_queries"),
                   "mode_a_existential_recovery_queries": exploration.get("recovery_existential_queries"),
                   "mode_a_recovery_alternatives_checked": exploration.get("recovery_alternatives_checked"),
                   "mode_a_full_recovery_cache_hits": exploration.get("recovery_full_cache_hits"),
                   "mode_a_existential_recovery_cache_hits": exploration.get("recovery_existential_cache_hits"),
                   "initial_plans_exported": len(result["recovery_plans"]),
                   "initial_feasible_plans": sum(plan["feasible"] is True for plan in result["recovery_plans"]),
                   "explored_depth": exploration["explored_depth"],
                   "counterexamples_exported": len(result["attack_sequences"]),
                   "counterexample_export_limit": 24,
                   "counterexample_export_truncation_possible": len(result["attack_sequences"]) == 24,
                   "atomic_containment_status": strategy["atomic_model_status"],
                   "containment_synthesis_complete": strategy["synthesis_complete"],
                   "containment_game_states": strategy["evaluated_game_states"],
                   "containment_graph_nodes": len(strategy["policy"]["nodes"]),
                   "containment_graph_edges": len(strategy["policy"]["edges"]),
                   "containment_graph_complete": strategy["graph_complete"],
                   "containment_omitted_target_count": strategy["omitted_target_count"],
                   "containment_omitted_edge_count": strategy["omitted_edge_count"],
                   "limit_messages": sorted({finding["explanation"] for finding in result["findings"]
                                              if "Analysis exceeded" in finding["explanation"]}),
                   "containment_limit_reached": strategy["limit_reached"],
                   "live_cloud_verified": result["summary"]["live_cloud_verified"],
                   "actual_aws_mode_b_verified": strategy["actual_aws_mode_b_verified"]},
        "integrity": {"input_not_mutated": sha256(inventory) == snapshot_hash and sha256(contract) == contract_hash,
                      "engine_evidence_matches_input": snapshot_hash == result["evidence"]["snapshot_sha256"]
                                                       and contract_hash == result["evidence"]["contract_sha256"],
                      "engine_source_stable_during_case": engine_source(engine_directory) == source_before}}
    record["measurement"]["process_peak_rss_bytes"] = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss *
                                                           (1 if sys.platform == "darwin" else 1024))
    print(json.dumps(record, sort_keys=True), flush=True)


def run_case(case, account_id, region, watchdog_grace_seconds, engine_directory=None):
    started = monotonic()
    command = [sys.executable, str(Path(__file__).resolve()), "--worker-case", json.dumps(case),
               "--account-id", account_id, "--region", region]
    if engine_directory:
        command.extend(["--engine-directory", str(engine_directory)])
    environment = {**os.environ, "AWS_EC2_METADATA_DISABLED": "true"}
    process = subprocess.Popen(command, cwd=ROOT, env=environment,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    wall_limit = case["bounds"]["timeout_seconds"] + watchdog_grace_seconds
    try:
        stdout, stderr = process.communicate(timeout=wall_limit)
    except subprocess.TimeoutExpired:
        process.kill()
        stdout, stderr = process.communicate()
        return {**case, "outcome": "parent_watchdog_terminated", "worker_exit_code": process.returncode,
                "fixture_scope": "generated_closed_fragment_model_test",
                "parent_wall_seconds": monotonic() - started, "watchdog_seconds": wall_limit,
                "error": stderr[-2000:]}
    if process.returncode != 0:
        return {**case, "outcome": "worker_failed", "worker_exit_code": process.returncode,
                "fixture_scope": "generated_closed_fragment_model_test",
                "parent_wall_seconds": monotonic() - started, "error": stderr[-2000:]}
    record = json.loads(stdout)
    record["measurement"]["parent_wall_seconds"] = monotonic() - started
    record["watchdog_seconds"] = wall_limit
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", type=int, nargs="+", default=[1, 10, 100, 1000])
    parser.add_argument("--repetitions", type=int, default=1)
    parser.add_argument("--timeout-seconds", type=float, default=3)
    parser.add_argument("--max-states", type=int, default=20000)
    parser.add_argument("--attack-depth", type=int, choices=range(7), default=1)
    parser.add_argument("--recovery-depth", type=int, choices=range(1, 17), default=8)
    parser.add_argument("--depth-sweep", type=int, choices=range(7), nargs="*", default=[2, 3],
                        help="Additional attack depths on ten generated recovery alternatives")
    parser.add_argument("--watchdog-grace-seconds", type=float, default=15)
    parser.add_argument("--account-id", default="123456789012", help="Generated ARN namespace; never used to connect")
    parser.add_argument("--region", default="us-east-1", help="Generated ARN namespace; never used to connect")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--worker-case", help=argparse.SUPPRESS)
    parser.add_argument("--engine-directory", type=Path,
                        help="Optional preserved engine package for local comparison")
    args = parser.parse_args()
    if len(args.account_id) != 12 or not args.account_id.isdecimal():
        parser.error("--account-id must have exactly twelve decimal digits")
    if args.worker_case:
        worker(json.loads(args.worker_case), args.account_id, args.region, args.engine_directory)
        return
    if any(size < 1 for size in args.sizes) or args.repetitions < 1:
        parser.error("sizes and repetitions must be positive")
    if not .01 <= args.timeout_seconds <= 300 or args.watchdog_grace_seconds <= 0:
        parser.error("timeout must be .01 to 300 seconds and watchdog grace positive")
    if not 1 <= args.max_states <= 200000:
        parser.error("max states must be between 1 and 200000")
    bounds = {"attack_depth": args.attack_depth, "recovery_depth": args.recovery_depth,
              "max_states": args.max_states, "timeout_seconds": args.timeout_seconds}
    cases = []
    for repetition in range(1, args.repetitions + 1):
        for family in ("recovery_candidates", "unrelated_inventory"):
            for size in sorted(set(args.sizes)):
                cases.append({"id": f"{family}-{size}-r{repetition}", "family": family,
                              "size": size, "repetition": repetition, "bounds": bounds})
        for depth in sorted(set(args.depth_sweep) - {args.attack_depth}):
            cases.append({"id": f"attack-depth-{depth}-candidates-10-r{repetition}",
                          "family": "recovery_candidates", "size": 10, "repetition": repetition,
                          "bounds": {**bounds, "attack_depth": depth}})
    # Guard cases use their own declared bounds so changing the performance
    # sweep's bounds cannot disable a known destructive witness or limit test.
    guard_bounds = {"attack_depth": 1, "recovery_depth": 8,
                    "max_states": 20000, "timeout_seconds": 3.0}
    cases.extend([
        {"id": "destructive-authority-1", "family": "destructive_authority", "size": 1,
         "repetition": 1, "bounds": guard_bounds},
        {"id": "state-limit-guard-10", "family": "recovery_candidates", "size": 10,
         "repetition": 1, "bounds": {**guard_bounds, "max_states": 2}},
        {"id": "deadline-guard-100", "family": "recovery_candidates", "size": 100,
         "repetition": 1, "bounds": {**guard_bounds, "timeout_seconds": .01}}])
    created_at = datetime.now(timezone.utc)
    output = args.output or ROOT / "artifacts" / "validation" / f"scalability-{created_at:%Y%m%dT%H%M%SZ}.json"
    report = {
        "schema_version": 1, "created_at": created_at.isoformat(),
        "claim_scope": "Local finite-model scalability measurements; no cloud production qualification",
        "source": {"engine": engine_source(args.engine_directory),
                   "benchmark_script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                   "requirements_lock_sha256": hashlib.sha256((ROOT / "requirements.lock").read_bytes()).hexdigest()},
        "fixtures": {"generated": True, "aws_collected": False, "database_written": False,
                     "namespace_account_id": args.account_id, "namespace_region": args.region,
                     "observation_time": FIXTURE_AT,
                     "assumptions": ["Each selected EBS recovery alternative is associated with the same generated workload",
                                     "Each alternative has its own symmetric AWS_KMS key; Backup Vault Lock is immutable",
                                     "Policy collection is complete; session, SCP, RCP and grant layers are absent in this model",
                                     "Recovery can repair keys, submit restore, pass its declared execution role and restrict the attacker",
                                     "Restore metadata, destination availability and application validation are declared model facts",
                                     "Completed atomic writes and full observation are assumed; no AWS restore or policy write occurred"]},
        "method": {"fresh_process_per_case": True, "engine": "backend.app.engine.analyze_inventory",
                   "memory": "getrusage(RUSAGE_SELF).ru_maxrss; Darwin bytes, Linux KiB converted to bytes; includes imports, fixture and result",
                   "engine_clock": "monotonic wall clock around the complete analysis call, including normalization and containment",
                   "deadline_scope": "Engine deadline bounds search checks; input construction and result serialization are outside it",
                   "watchdog": "Parent kills its child if timeout_seconds plus configured grace is exceeded",
                   "repetitions": args.repetitions,
                   "base_bounds": bounds, "small_depth_sweep": {"candidate_count": 10, "attack_depths": args.depth_sweep},
                   "limits": ["Single machine measurements depend on concurrent load and are not a throughput SLA",
                              "These families do not exercise every IAM policy shape or attacker game branch",
                              "The recovery oracle evaluates all selected alternatives and scans shared relationships; increasing candidates can cost more than a linear increase",
                              "Recovery state caches are shared within each analysis call; fresh processes avoid sharing those caches between measurements",
                              "A violation is a modeled witness; unknown from bounds establishes no safety result",
                              "State counters exported before containment are labeled Mode A; game counters are recorded separately"]},
        "environment": {"python": platform.python_version(), "platform": platform.platform(),
                        "machine": platform.machine(), "logical_cpu_count": os.cpu_count()},
        "cases": []}
    output.parent.mkdir(parents=True, exist_ok=True)
    for case in cases:
        record = run_case(case, args.account_id, args.region, args.watchdog_grace_seconds, args.engine_directory)
        report["cases"].append(record)
        output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        if record["outcome"] == "completed":
            measurement, engine = record["measurement"], record["engine"]
            print(f"{case['id']}: {engine['status']}, {measurement['engine_wall_seconds']:.3f}s, "
                  f"peak {measurement['process_peak_rss_bytes'] / 1024**2:.1f} MiB, "
                  f"Mode A states {engine['mode_a_total_states']}, "
                  f"containment {engine['atomic_containment_status']}", flush=True)
        else:
            print(f"{case['id']}: {record['outcome']}", flush=True)
    report["completed_at"] = datetime.now(timezone.utc).isoformat()
    report["engine_source_stable_during_run"] = report["source"]["engine"] == engine_source(args.engine_directory)
    report["worker_sources_match_manifest"] = all(
        record.get("engine", {}).get("source_sha256") == report["source"]["engine"]["combined_sha256"]
        for record in report["cases"] if record["outcome"] == "completed")
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"Report: {output}")
    if any(record["outcome"] != "completed" for record in report["cases"]):
        raise SystemExit(1)
    guards = {record["id"]: record for record in report["cases"]}
    if guards["state-limit-guard-10"]["engine"]["status"] != "unknown":
        raise SystemExit("State-limit guard did not return unknown")
    if guards["destructive-authority-1"]["engine"]["status"] != "violation":
        raise SystemExit("Known destructive model case did not produce a violation")
    if any(not all(record["integrity"].values()) for record in report["cases"]):
        raise SystemExit("Benchmark inputs, engine evidence or source changed unexpectedly")
    if not report["engine_source_stable_during_run"] or not report["worker_sources_match_manifest"]:
        raise SystemExit("Engine source changed while benchmarking; rerun with stable sources")


if __name__ == "__main__":
    main()
