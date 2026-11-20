"""Compare complete production policies with a new independent interpreter."""
from copy import deepcopy
from dataclasses import asdict, replace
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
from backend.validation import policy_kernel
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
    snapshot["principals"][1]["identity_policies"] = [{"Statement": [
        {"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": [parent, child]},
        {"Effect": "Allow", "Action": ["kms:EnableKey", "kms:CancelKeyDeletion", "backup:StartRestoreJob",
         "iam:PassRole", "backup:DescribeRestoreJob"], "Resource": "*"}]}]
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
    omissions = [{"omission": name, "source_sha256": canonical_sha256(source), "spec": asdict(actual),
                  "weakened_spec": asdict(weak), "certificate_sha256": canonical_sha256(certificate)}
                 for name, source, actual, weak, certificate in omission_cases()]
    return {"schema_version": 1, "cases": rows, "omission_cases": omissions,
            "case_sha256": canonical_sha256({"cases": rows, "omission_cases": omissions})}


def compare(certificate, source, spec):
    independent = check(certificate, spec, bindings(source))
    replay = verify_strategy_certificate(certificate, **source, timeout_seconds=30, max_states=200000)
    return {"independent": independent, "existing_replay": replay,
            "agreed": independent["status"] == replay["status"]}


def write_new(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, allow_nan=False)
        stream.write("\n")


def simple_policy(spec, source):
    """Fixed zero-delay, fresh-observation controller for omission controls.

    Deny held roles in order, hand off, choose an enabled alternative, restore,
    validate. This is not a search or a substitute for production synthesis.
    """
    nodes = []

    def visit(token):
        tick, budget, phase, _, encoded = token
        obs = json.loads(encoded)
        fields = obs["fields"]
        if not phase:
            targets = [role for i, role in enumerate(spec.roles)
                       if spec.held & (1 << i) and role not in fields["denied_roles"]]
            action = ({"actor": spec.responder, "action": "iam:PutRolePolicy", "resource_id": targets[0]}
                      if targets else {"action": "enter_recovery"})
        elif fields.get("restore_jobs", ["", "NOT_STARTED"])[1] == "NOT_STARTED":
            enabled = [state == "Enabled" for _, state in fields["keys"]]
            target = next(i for i, slot in enumerate(spec.slots) if enabled[slot])
            action = {"actor": spec.responder, "action": "backup:StartRestoreJob", "resource_id": spec.backups[target]}
        elif fields["application_validation"] == ["not_started"]:
            action = {"actor": spec.responder, "action": "application:Validate", "resource_id": spec.workload}
        else:
            action = {"action": "validated_terminal"}
        identity = f"control-{len(nodes)}"
        node = {"id": identity, "phase": "recovery" if phase else "containment", "elapsed_ticks": tick,
                "response_actions_remaining": budget, "observation": obs, "action": action, "branches": []}
        nodes.append(node)
        children, _ = policy_kernel.advance(spec, token, action)
        node["branches"] = [{"observation": json.loads(key), "target": visit(child)} for key, child in sorted(children.items())]
        return identity

    root_id = visit(policy_kernel.root(spec))
    return {"schema_version": 1, "kind": "cloudsentinel_joint_strategy", "engine_version": "omission-control",
            "inputs_sha256": bindings(source), "root_node_id": root_id, "nodes": nodes}


def omission_cases():
    """Bind policies to real declared inputs but evaluate a deliberately false Spec."""
    for omission in ("retained_session", "shared_key", "delayed_effect", "stale_observation", "restore_failure"):
        source, weak = inputs({"shared": False, "child_held": omission == "shared_key", "delayed": False})
        actual = weak
        timing = source["bounds"]["containment_timing"]
        if omission == "retained_session":
            timing["initial_attacker_role_arns"] = list(weak.roles)
            actual = replace(weak, held=3)
        elif omission == "shared_key":
            # Keep the second physical key as an unused resource: backup identity
            # must not invent a second encryption dependency for the shared key.
            for relation in source["snapshot"]["relationships"]:
                if relation["kind"] == "encrypted_by":
                    relation["target"] = weak.keys[0]
            actual = replace(weak, slots=(0, 0))
        elif omission == "delayed_effect":
            for section in (timing, timing["recovery"]):
                for delay in section["operation_delays"].values():
                    delay["max_ticks"] = 1
            actual = replace(weak, delay=1)
        elif omission == "stale_observation":
            timing["observation_lag_ticks"] = 1
            actual = replace(weak, lag=1)
        else:
            timing["recovery"]["restore_outcomes"] = ["COMPLETED", "FAILED"]
            actual = replace(weak, restores=("COMPLETED", "FAILED"))
        yield omission, source, actual, weak, simple_policy(weak, source)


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
    omissions = []
    for name, source, actual, weak, certificate in omission_cases():
        weakened = check(certificate, weak, bindings(source))
        result = compare(certificate, source, actual)
        expected_replay = "unsupported" if name == "shared_key" else "invalid"
        replay_ok = result["existing_replay"]["status"] == expected_replay
        if name == "shared_key":
            replay_ok &= result["existing_replay"].get("reason") == "Every original resource/relationship must belong to the validated slices"
        result.update(omission=name, weakened_model=weakened,
                      expected_existing_replay=expected_replay,
                      passed=weakened["status"] == "verified" and replay_ok and result["independent"]["status"] == "invalid")
        omissions.append(result)
        write_new(output / f"omission-{name}.json", {"inputs": source, "spec": asdict(actual),
                  "weakened_spec": asdict(weak), "certificate": certificate})
    report = {"schema_version": 1, "case_sha256": frozen["case_sha256"], "rows": rows, "omission_controls": omissions,
              "status": "passed" if all(row["passed"] for row in rows + omissions) else "failed",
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
