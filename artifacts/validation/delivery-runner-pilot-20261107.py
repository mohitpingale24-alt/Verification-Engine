"""Compare production one-tick branches with independent committed schedules."""
from __future__ import annotations

import argparse
from dataclasses import asdict, replace
from itertools import product
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app.engine.analysis import Model
from backend.app.engine.common_recovery import Event, Frame, RecoveryGame, RecoveryWorld
from backend.validation import delivery_kernel as kernel
from backend.validation.certificates import canonical_sha256
from backend.validation.joint_recovery import _joint_fixture
from backend.validation.reporting import source_manifest

OPERATIONS = {"start": "backup:StartRestoreJob", "complete": "backup:WaitForRestoreCompletion", "validate": "application:Validate"}
KINDS = {value: key for key, value in OPERATIONS.items()}


def manifest():
    rows = list(kernel.cases())
    return {"schema_version": 1, "cases": rows, "case_sha256": canonical_sha256(rows)}


def production(case):
    snapshot, contract, bounds = _joint_fixture()
    snapshot["principals"][0]["identity_policies"] = [{"Statement": []}]
    # Replace responder grants explicitly so polling absence is intentional.
    actions = ["backup:StartRestoreJob", "iam:PassRole"]
    if case["can_poll"]:
        actions.append("backup:DescribeRestoreJob")
    snapshot["principals"][1]["identity_policies"] = [{"Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}]
    timing = bounds["containment_timing"]
    timing["observation_lag_ticks"] = case["lag"]
    timing["recovery_containment"] = "strategy_specific"
    profile = timing["recovery"]
    profile.update(observation_fields=["restore_jobs", "application_validation"],
                   restore_outcomes=list(case["restores"]), validation_outcomes=list(case["validations"]),
                   sessions_valid_through_tick=case["session_until"])
    for kind, operation in OPERATIONS.items():
        profile["operation_delays"][operation] = dict(zip(("min_ticks", "max_ticks"), case[kind]))
    model = Model(snapshot, contract, bounds)
    game = RecoveryGame(model, timing)
    backup = model.backups[0]
    # Construct equivalent input state independently of kernel.initial.
    stage = case["stage"]
    job = "RUNNING" if stage == "pending_complete" else "COMPLETED" if "validation" in stage else "NOT_STARTED"
    def frame(job, validation="not_started"):
        return Frame(model.initial, ("" if job == "NOT_STARTED" else backup, job), validation)
    current = frame(job)
    history = (frame("NOT_STARTED"),) * case["lag"] + (current,)
    pending = ()
    if stage.startswith("pending_"):
        kind = {"pending_start": "start", "pending_complete": "complete", "pending_validation": "validate"}[stage]
        lo, hi = case[kind]
        pending = (Event(model.restore_role if kind == "complete" else model.recovery, OPERATIONS[kind],
                         contract["workload_id"] if kind == "validate" else backup,
                         case["tick"] + lo, case["tick"] + max(1, hi)),)
    world = RecoveryWorld(current, model.trusted, pending, history)
    observation = (case["tick"], (("application_validation", ("not_started",)), ("restore_jobs", current.job)))
    token = (case["tick"], 3, frozenset({world}), observation)
    action = None
    if stage in ("issue_start", "issue_validation"):
        operation = OPERATIONS["start" if stage == "issue_start" else "validate"]
        action = {"actor": model.recovery, "action": operation,
                  "resource_id": contract["workload_id"] if stage == "issue_validation" else backup}
        candidates, uncertain = game.candidates(token[2])
        if uncertain or action not in candidates:
            raise ValueError("Fixture action is not uniformly executable")
    children, unknown, bad = game.transition(token, action)
    mapped = {}
    for obs, child in children.items():
        tick, actions_left, belief, own_obs = child
        assert own_obs == obs
        fields = dict(obs[1])
        key = (obs[0], fields["restore_jobs"][1], fields["application_validation"][0])
        expanded = set()
        for w in belief:
            assert w.frame.state == model.initial and w.actors == model.trusted
            assert len(w.pending) <= 1
            commitments = (None,)
            if w.pending:
                event, = w.pending
                commitments = tuple((KINDS[event.operation], due) for due in range(max(tick + 1, event.earliest), event.latest + 1))
                if not commitments:
                    raise ValueError("A pending event has no permitted future delivery tick")
            for commitment in commitments:
                expanded.add(kernel.World(w.frame.job[1], w.frame.validation, commitment,
                                          tuple((f.job[1], f.validation) for f in w.history)))
        mapped[key] = (tick, actions_left, frozenset(expanded))
    return (mapped, unknown, bad), canonical_sha256((snapshot, contract, bounds))


def record(result):
    groups, unknown, bad = result
    return {"unknown": unknown, "bad": bad, "groups": [
        {"observation": obs, "tick": tick, "remaining_actions": actions,
         "worlds": sorted((asdict(w) for w in worlds), key=lambda w: json.dumps(w, sort_keys=True))}
        for obs, (tick, actions, worlds) in sorted(groups.items())]}


def run(frozen):
    if json.loads(json.dumps(manifest())) != frozen:
        raise ValueError("Cases differ from the frozen manifest")
    rows = []
    for case in kernel.cases():
        expected = kernel.step(case)
        actual, digest = production(case)
        rows.append({"case": case, "inputs_sha256": digest, "agreed": actual == expected,
                     "expected": record(expected), "actual": record(actual)})
    return {"schema_version": 1, "case_sha256": frozen["case_sha256"], "cases": len(rows),
            "agreed": sum(row["agreed"] for row in rows),
            "scope": "One-tick serialized recovery delivery and observation correspondence; no full joint refinement",
            "source_manifest": source_manifest(["scripts/validate_delivery_refinement.py", "backend/validation/delivery_kernel.py",
                "backend/validation/joint_recovery.py", "backend/validation/reference.py", "backend/validation/certificates.py",
                "backend/validation/reporting.py"]), "rows": rows,
            "status": "passed" if all(row["agreed"] for row in rows) else "failed"}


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
    print(f"{result['status']}: {result['agreed']}/{result['cases']} comparisons agree")
    return int(result["status"] != "passed")


if __name__ == "__main__":
    raise SystemExit(main())
