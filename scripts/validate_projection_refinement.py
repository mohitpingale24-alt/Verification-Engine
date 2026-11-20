"""Finite projection closure and key-transition correspondence experiment."""
from __future__ import annotations

import argparse
from copy import deepcopy
from dataclasses import replace
from itertools import product
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app.engine.analysis import Model
from backend.app.engine.common_recovery import Event, Frame, RecoveryGame, RecoveryWorld
from backend.validation.certificates import canonical_sha256
from backend.validation.joint_recovery import _joint_fixture
from backend.validation.projection_kernel import (
    CANCEL, DISABLE, ENABLE, NAMES, SCHEDULE, key_attacks, projection, repair_effect, repair_region,
)
from backend.validation.reporting import source_manifest


def configurations():
    for topology, grants, held, denied, other in product(("shared", "distinct"), range(8), (1, 3), range(4), (False, True)):
        yield dict(topology=topology, grants=[grants, grants ^ 3], held=held, denied=denied, other_authority=other)


def inputs(config):
    snapshot, contract, bounds = _joint_fixture(2)
    key_ids = sorted(r["id"] for r in snapshot["resources"] if r["type"] == "kms_key")
    if config["topology"] == "shared":
        for relation in snapshot["relationships"]:
            if relation["kind"] == "encrypted_by":
                relation["target"] = key_ids[0]
        snapshot["resources"] = [r for r in snapshot["resources"] if r["id"] != key_ids[1]]
        key_ids = key_ids[:1]
    parent = contract["compromised_principal_arn"]
    helper = deepcopy(snapshot["principals"][0])
    helper["arn"] = parent + "HeldChild"
    # Held sessions can remain after trust is removed. When acquisition is
    # enabled, both the identity grant and trust grant are explicit.
    helper["trust_policy"] = {"Statement": ([{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": parent}}]
                                          if config["other_authority"] else [])}
    helper["permissions_boundary"] = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    snapshot["principals"].append(helper)
    actors = (parent, helper["arn"])
    for actor, mask in zip((snapshot["principals"][0], helper), config["grants"]):
        actions = [operation for bit, operation in ((1, DISABLE), (2, SCHEDULE)) if mask & bit]
        statements = ([{"Effect": "Allow", "Action": actions, "Resource": key_ids[0] if mask & 4 else "*"}]
                      if actions else [])
        if config["other_authority"]:
            statements.append({"Effect": "Allow", "Action": ["kms:PutKeyPolicy", "iam:PutRolePolicy",
                "iam:UpdateAssumeRolePolicy", "iam:DeleteRolePermissionsBoundary", "sts:AssumeRole",
                "backup:DeleteRecoveryPoint", "backup:DeleteBackupVaultLockConfiguration", "ec2:DeleteSnapshot"], "Resource": "*"})
        actor["identity_policies"] = [{"Statement": statements}]
    bounds.update(max_states=200000, timeout_seconds=60)
    return snapshot, contract, bounds, actors, tuple(key_ids)


def manifest():
    rows = [{"configuration": config, "inputs_sha256": canonical_sha256(inputs(config)[:3])}
            for config in configurations()]
    return {"schema_version": 1, "cases": rows, "case_sha256": canonical_sha256(rows)}


def _state(model, actors, keys, values, config):
    return replace(model.initial, keys=tuple(zip(keys, map(NAMES.__getitem__, values))),
                   attacker_roles=frozenset(actor for i, actor in enumerate(actors) if config["held"] & (1 << i)),
                   denied_roles=frozenset(actor for i, actor in enumerate(actors) if config["denied"] & (1 << i)))


def _labels(edges):
    return {(a["actor"], a["action"], a["resource_id"], canonical_sha256(a.get("request_context", {})))
            for a, _ in edges}


def check_case(config):
    snapshot, contract, bounds, actors, keys = inputs(config)
    model = Model(snapshot, contract, bounds)
    game = RecoveryGame(model, bounds["containment_timing"])
    row = {"configuration": config, "inputs_sha256": canonical_sha256((snapshot, contract, bounds)),
           "states": [], "closure_pairs": 0, "quiescent_pairs": 0, "repair_effects": 0, "errors": []}
    all_labels = {}
    for values in product(range(4), repeat=len(keys)):
        state = _state(model, actors, keys, values, config)
        attacks = model.attacks(state)
        if model.last_attack_unknown:
            row["errors"].append({"state": values, "unknown": sorted(model.last_attack_unknown)})
        mapped = set()
        for action, child in attacks:
            if action["action"] in (DISABLE, SCHEDULE):
                mapped.add((actors.index(action["actor"]), action["action"], keys.index(action["resource_id"]),
                            tuple(NAMES.index(child.key(key)) for key in keys)))
                if replace(child, keys=state.keys) != state:
                    row["errors"].append({"state": values, "error": "Key attack changed an unrelated state field"})
        expected = key_attacks(values, config["grants"], config["held"], config["denied"])
        if mapped != expected:
            row["errors"].append({"state": values, "expected": sorted(expected), "actual": sorted(mapped)})
        all_labels[values] = _labels(attacks)
        row["states"].append({"keys": values, "key_edges": len(mapped), "all_attack_labels": sorted(all_labels[values]),
                              "key_transition_sha256": canonical_sha256(sorted(mapped))})
        world = RecoveryWorld(Frame(state), model.trusted, (), (Frame(state),))
        for slot, operation in product(range(len(keys)), (CANCEL, ENABLE)):
            expected_status = "PendingDeletion" if operation == CANCEL else "Disabled"
            event = Event(model.recovery, operation, keys[slot], 0, 0, expected_status)
            children, unknown = game._effect(world, event, 0)
            numeric = repair_effect(values, slot, operation)
            expected_state = replace(state, keys=tuple(zip(keys, map(NAMES.__getitem__, numeric))))
            expected_world = replace(world, frame=replace(world.frame, state=expected_state))
            row["repair_effects"] += 1
            if unknown or children != [expected_world]:
                row["errors"].append({"state": values, "slot": slot, "operation": operation, "error": "Repair effect mapping differs"})
    for base, labels in all_labels.items():
        upper = all_labels[projection(base)]
        for reachable in repair_region(base):
            row["closure_pairs"] += 1
            if not upper:
                row["quiescent_pairs"] += 1
            if not all_labels[reachable] <= upper:
                row["errors"].append({"base": base, "reachable": reachable, "error": "Projected state omitted attack label"})
    row["passed"] = not row["errors"]
    return row


def run(frozen):
    if json.loads(json.dumps(manifest())) != frozen:
        raise ValueError("Generated cases differ from frozen manifest")
    rows = [check_case(config) for config in configurations()]
    return {"schema_version": 1, "case_sha256": frozen["case_sha256"],
            "scope": "Generated finite key-state refinement and attack-availability closure; no full joint or AWS refinement",
            "source_manifest": source_manifest(["scripts/validate_projection_refinement.py",
                "backend/validation/projection_kernel.py", "backend/validation/joint_recovery.py",
                "backend/validation/reference.py", "backend/validation/certificates.py", "backend/validation/reporting.py"]),
            "configurations": len(rows), "states": sum(len(row["states"]) for row in rows),
            "key_edges": sum(state["key_edges"] for row in rows for state in row["states"]),
            "closure_pairs": sum(row["closure_pairs"] for row in rows),
            "quiescent_pairs": sum(row["quiescent_pairs"] for row in rows),
            "repair_effects": sum(row["repair_effects"] for row in rows),
            "status": "passed" if all(row["passed"] for row in rows) else "failed", "rows": rows}


def write_new(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, allow_nan=False)
        stream.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--freeze-manifest", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.freeze_manifest and not args.manifest and not args.output:
        write_new(args.freeze_manifest, manifest())
        return 0
    if args.freeze_manifest or not args.manifest or not args.output:
        parser.error("Use --freeze-manifest alone, or --manifest with --output")
    result = run(json.loads(args.manifest.read_text()))
    write_new(args.output, result)
    print(json.dumps({key: value for key, value in result.items() if key not in ("rows", "source_manifest")}))
    return int(result["status"] != "passed")


if __name__ == "__main__":
    raise SystemExit(main())
