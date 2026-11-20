"""Compare complete production policies with a new independent interpreter."""
from copy import deepcopy
from dataclasses import asdict
from itertools import product
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app.engine import analyze_inventory
from backend.validation.certificates import canonical_sha256, verify_strategy_certificate
from backend.validation.joint_recovery import _joint_fixture
from backend.validation.policy_kernel import Spec, check
from backend.validation.reporting import source_manifest


def configurations():
    for shared, child_held, delayed in product((False, True), repeat=3):
        yield {"shared": shared, "child_held": child_held, "delayed": delayed}


def inputs(config):
    snapshot, contract, bounds = _joint_fixture(2)
    keys = tuple(sorted(r["id"] for r in snapshot["resources"] if r["type"] == "kms_key"))
    if config["shared"]:
        snapshot["resources"] = [r for r in snapshot["resources"] if r["id"] != keys[1]]
        for relation in snapshot["relationships"]:
            if relation["kind"] == "encrypted_by":
                relation["target"] = keys[0]
        keys = keys[:1]
    parent, responder = contract["compromised_principal_arn"], contract["recovery_principal_arn"]
    child = parent + "Retained"
    helper = deepcopy(snapshot["principals"][0])
    helper.update(arn=child, identity_policies=[{"Statement": [{"Effect": "Allow", "Action": "kms:DisableKey", "Resource": "*"}]}],
                  trust_policy={"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": parent}}]})
    snapshot["principals"].append(helper)
    snapshot["principals"][0]["identity_policies"] = [{"Statement": [
        {"Effect": "Allow", "Action": "kms:DisableKey", "Resource": "*"},
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": child}]}]
    snapshot["principals"][1]["identity_policies"] = [{"Statement": [{"Effect": "Allow", "Action": [
        "iam:PutRolePolicy", "kms:EnableKey", "kms:CancelKeyDeletion", "backup:StartRestoreJob", "iam:PassRole", "backup:DescribeRestoreJob"], "Resource": "*"}]}]
    spec = Spec(keys, (parent, child), responder, contract["workload_id"], tuple(contract["backup_ids"]),
                (0, 0) if config["shared"] else (0, 1), held=3 if config["child_held"] else 1,
                delay=int(config["delayed"]), lag=int(config["delayed"]))
    timing = bounds["containment_timing"]
    timing.update(recovery_containment="strategy_specific", horizon_ticks=spec.horizon, observation_lag_ticks=spec.lag,
                  initial_attacker_role_arns=list(spec.roles) if config["child_held"] else [parent])
    interval = {"min_ticks": 0, "max_ticks": spec.delay}
    for operation in timing["operation_delays"]:
        timing["operation_delays"][operation] = deepcopy(interval)
    recovery = timing["recovery"]
    recovery.update(deadline_ticks=spec.deadline, sessions_valid_through_tick=32)
    for operation in recovery["operation_delays"]:
        recovery["operation_delays"][operation] = deepcopy(interval)
    bounds.update(attack_depth=spec.attack_budget, recovery_depth=spec.response_budget, timeout_seconds=60,
                  max_states=200000, strategy_certificate=True)
    return {"snapshot": snapshot, "contract": contract, "bounds": bounds}, spec


def bindings(source):
    return {key: canonical_sha256(value) for key, value in source.items()}


def manifest():
    rows = [{"configuration": cfg, "source_sha256": canonical_sha256(inputs(cfg)[0]), "spec": asdict(inputs(cfg)[1])}
            for cfg in configurations()]
    return {"schema_version": 1, "cases": rows, "case_sha256": canonical_sha256(rows)}


def compare(certificate, source, spec):
    independent = check(certificate, spec, bindings(source))
    replay = verify_strategy_certificate(certificate, **source, timeout_seconds=30, max_states=200000)
    return {"independent": independent, "existing_replay": replay,
            "agreed": independent["status"] == replay["status"]}


def write_new(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, allow_nan=False)
        stream.write("\n")


def run(frozen, output):
    if json.loads(json.dumps(manifest())) != frozen:
        raise ValueError("Frozen cases changed")
    output.mkdir(parents=True)
    rows = []
    for index, config in enumerate(configurations()):
        source, spec = inputs(config)
        result = analyze_inventory(**source)["strategy"]["timed_model"]
        row = {"configuration": config, "spec": asdict(spec), "model_status": result["model_status"],
               "source_sha256": canonical_sha256(source), "controls": []}
        capture = result.get("strategy_certificate", {})
        certificate = capture.get("certificate")
        if not certificate:
            row.update(passed=False, capture_status=capture.get("status"), reason=capture.get("reason"))
        else:
            write_new(output / f"policy-{index}.json", {"inputs": source, "spec": asdict(spec), "certificate": certificate})
            row["comparison"] = compare(certificate, source, spec)
            for mutation in ("missing_branch", "wrong_action", "wrong_budget", "invented_terminal"):
                damaged = deepcopy(certificate)
                if mutation == "missing_branch":
                    next(n for n in damaged["nodes"] if n["branches"])["branches"].pop()
                elif mutation == "wrong_action":
                    next(n for n in damaged["nodes"] if n["action"]["action"] == "iam:PutRolePolicy")["action"] = {"action": "wait"}
                elif mutation == "wrong_budget":
                    damaged["nodes"][-1]["response_actions_remaining"] += 1
                else:
                    damaged["nodes"][0]["action"] = {"action": "validated_terminal"}
                control = compare(damaged, source, spec)
                control.update(mutation=mutation, passed=control["agreed"] and control["independent"]["status"] == "invalid")
                row["controls"].append(control)
            row["passed"] = (result["model_status"] == "winning_within_model" and row["comparison"]["agreed"]
                             and row["comparison"]["independent"]["status"] == "verified"
                             and all(c["passed"] for c in row["controls"]))
        rows.append(row)
        print(f"case {index}: {'passed' if row['passed'] else 'failed'}", flush=True)
    report = {"schema_version": 1, "case_sha256": frozen["case_sha256"], "rows": rows,
              "status": "passed" if all(row["passed"] for row in rows) else "failed",
              "source_manifest": source_manifest(["scripts/validate_policy_refinement.py", "backend/validation/policy_kernel.py",
                  "backend/validation/joint_recovery.py", "backend/validation/reference.py", "backend/validation/certificates.py",
                  "backend/validation/reporting.py", "backend/validation/recovery_closure.py",
                  "backend/validation/shared_key_recovery.py", "backend/validation/authority_recovery.py"])}
    write_new(output / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--freeze-manifest", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    if args.freeze_manifest and not args.manifest and not args.output_dir:
        write_new(args.freeze_manifest, manifest())
        return 0
    if args.freeze_manifest or not args.manifest or not args.output_dir:
        parser.error("Use --freeze-manifest alone or --manifest with --output-dir")
    report = run(json.loads(args.manifest.read_text()), args.output_dir)
    return int(report["status"] != "passed")


if __name__ == "__main__":
    raise SystemExit(main())
