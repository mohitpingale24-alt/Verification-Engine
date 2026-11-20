"""Retain selected-policy replay and deliberate certificate-corruption checks.

Generated inputs stay in this local experiment. Nothing opens an AWS client,
calls a cloud service or writes the normal application's database.
"""
from __future__ import annotations

import argparse
from collections import defaultdict, deque
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app.engine import analyze_inventory
from backend.app.engine.analysis import VERSION
from backend.validation.certificates import (
    CERTIFICATE_VERIFIER_VERSION, canonical_sha256, verify_strategy_certificate)
from backend.validation.joint_recovery import _joint_fixture
from backend.validation.recovery_closure import generated_recovery_closure_cases
from backend.validation.reporting import source_manifest

EXTRA_SOURCES = (
    "backend/app/schemas.py", "backend/validation/certificates.py",
    "backend/validation/recovery_closure.py", "backend/validation/joint_recovery.py",
    "backend/validation/reference.py", "backend/validation/reporting.py",
    "scripts/validate_strategy_certificates.py", "backend/tests/test_certificate_mutations.py")
POSITIVE_FLAGS = ("verified", "model_policy_verified", "model_recovery_strategy_verified",
                  "model_overall_restore_deadline_verified")
PROVIDER_FLAGS = ("live_cloud_verified", "provider_conformance_verified", "certificate_authenticity_verified")


def generated_certificate_cases(max_matrix_cases=20):
    """Select across existing hand-derived families, then add graph stresses."""
    families = defaultdict(deque)
    for case in generated_recovery_closure_cases():
        if case["comparable"] and case["hand_checked_statuses"]["strategy_specific"] == "winning_within_model":
            families[case["family"]].append(case)
    selected = []
    while families and len(selected) < max_matrix_cases:
        for family in list(families):
            selected.append(families[family].popleft())
            if not families[family]:
                del families[family]
            if len(selected) >= max_matrix_cases:
                break
    for case in selected:
        inputs = deepcopy({name: case[name] for name in ("snapshot", "contract", "bounds")})
        inputs["bounds"]["strategy_certificate"] = True
        yield {"id": case["id"], "family": case["family"], "inputs": inputs,
               "hand_checked_reason": case["hand_checked_reason"]}

    for helper, lag, mixed in ((False, 0, False), (True, 0, False), (False, 1, False),
                               (False, 0, True), (True, 1, True)):
        snapshot, contract, bounds = _joint_fixture(2, helper)
        bounds.update(max_states=200000, strategy_certificate=True)
        profile = bounds["containment_timing"]
        profile.update(recovery_containment="strategy_specific", observation_lag_ticks=lag,
                       horizon_ticks=4)
        profile["recovery"].update(deadline_ticks=12, sessions_valid_through_tick=16)
        # A start that may arrive at tick one can schedule completion at
        # ticks one/two. Unlike completion 0..1 by itself, this creates an
        # observable RUNNING versus COMPLETED branch after the first step.
        for operation in ("backup:StartRestoreJob", "backup:WaitForRestoreCompletion"):
            profile["recovery"]["operation_delays"][operation] = {"min_ticks": 0, "max_ticks": 1}
        if mixed:
            snapshot["principals"][0]["identity_policies"] = [{"Statement": [
                {"Effect": "Allow", "Action": "kms:DisableKey", "Resource": "*"}]}]
            profile["operation_delays"]["iam:PutRolePolicy"] = {"min_ticks": 0, "max_ticks": 1}
        yield {"id": f"async-helper{int(helper)}-lag{lag}-mixed{int(mixed)}",
               "family": "asynchronous_observation_graph", "inputs": {
                   "snapshot": snapshot, "contract": contract, "bounds": bounds},
               "hand_checked_reason": "A complete deny, when needed, drains by tick one. Two backups retain a usable alternative. Acquiring the optional helper, observing fresh keys, starting one restore, every declared completion time, and observed passed validation fit the supplied absolute deadline."}


def certificate_mutations(certificate, inputs):
    """Deterministic corruptions; each records its external expected inputs."""
    def make(identity, mutate, *, external=None):
        changed = deepcopy(certificate)
        mutate(changed)
        return {"id": identity, "certificate": changed,
                "inputs": inputs if external is None else external, "expected_status": "invalid"}

    nodes = certificate["nodes"]
    edge_node = next(node for node in nodes if node["branches"])
    operation_node = next(node for node in nodes if set(node["action"]) == {"actor", "action", "resource_id"})
    recovery_node = next(node for node in nodes if node["phase"] == "recovery" and node["branches"])
    terminal = next(node for node in nodes if node["action"] == {"action": "validated_terminal"})

    def at(changed, identity):
        return next(node for node in changed["nodes"] if node["id"] == identity)

    yield make("remove_opposing_branch", lambda c: at(c, edge_node["id"])["branches"].pop())

    def add_branch(changed):
        branch = deepcopy(at(changed, edge_node["id"])["branches"][0])
        branch["observation"]["observed_tick"] += 1000
        at(changed, edge_node["id"])["branches"].append(branch)
    yield make("invent_opposing_branch", add_branch)
    yield make("change_branch_timestamp", lambda c: at(c, edge_node["id"])["branches"][0]["observation"].update(observed_tick=1000))
    yield make("change_selected_actor", lambda c: at(c, operation_node["id"])["action"].update(actor=inputs["contract"]["destination"]["restore_role_arn"]))
    yield make("change_selected_operation", lambda c: at(c, operation_node["id"])["action"].update(action="kms:PutKeyPolicy"))
    yield make("change_selected_resource", lambda c: at(c, operation_node["id"])["action"].update(resource_id="unobserved-certificate-target"))
    yield make("change_root_tick", lambda c: at(c, c["root_node_id"]).update(elapsed_ticks=1000))
    yield make("boolean_root_tick", lambda c: at(c, c["root_node_id"]).update(elapsed_ticks=True))
    yield make("change_root_budget", lambda c: at(c, c["root_node_id"]).update(response_actions_remaining=1000))
    yield make("change_root_phase", lambda c: at(c, c["root_node_id"]).update(phase="recovery"))
    yield make("forge_early_terminal", lambda c: at(c, c["root_node_id"]).update(action={"action": "validated_terminal"}, branches=[]))
    yield make("forge_recovery_handoff", lambda c: at(c, recovery_node["id"]).update(action={"action": "enter_recovery"}))
    yield make("mix_root_with_terminal", lambda c: c.update(root_node_id=terminal["id"]))
    yield make("duplicate_node_identifier", lambda c: c["nodes"].append(deepcopy(c["nodes"][0])))

    def unreachable(changed):
        extra = deepcopy(terminal)
        extra["id"] += "-unreachable"
        changed["nodes"].append(extra)
    yield make("insert_unreachable_node", unreachable)
    yield make("cycle_to_root", lambda c: at(c, edge_node["id"])["branches"][0].update(target=c["root_node_id"]))
    yield make("remove_terminal_node", lambda c: c.update(nodes=[node for node in c["nodes"] if node["id"] != terminal["id"]]))
    yield make("truncate_control_graph", lambda c: c.update(nodes=c["nodes"][:1]))
    yield make("claim_unpinned_snapshot_hash", lambda c: c["inputs_sha256"].update(snapshot=canonical_sha256({**inputs["snapshot"], "certificate_mutation": True})))
    yield make("change_terminal_deadline_tick", lambda c: at(c, terminal["id"]).update(elapsed_ticks=inputs["bounds"]["containment_timing"]["recovery"]["deadline_ticks"] + 1))
    yield make("invent_node_world_claim", lambda c: at(c, c["root_node_id"]).update(possible_worlds=[]))

    branching = next((node for node in nodes if len(node["branches"]) > 1), None)
    if branching:
        yield make("merge_incompatible_observation_nodes", lambda c: at(c, branching["id"])["branches"][1].update(target=at(c, branching["id"])["branches"][0]["target"]))

    changed_inputs = deepcopy(inputs)
    compromised = changed_inputs["contract"]["compromised_principal_arn"]
    for principal in changed_inputs["snapshot"]["principals"]:
        if principal["arn"] != compromised:
            principal["identity_policies"] = []
    # Recomputing every content hash cannot substitute for replaying the
    # changed permissions. These are new external expected inputs too.
    yield make("rebind_inputs_after_removing_recovery_authority", lambda c: c.update(inputs_sha256={name: canonical_sha256(value) for name, value in changed_inputs.items()}), external=changed_inputs)


def build_report():
    sources = source_manifest(EXTRA_SOURCES)
    rows = []
    for case in generated_certificate_cases():
        inputs = case["inputs"]
        original = canonical_sha256(inputs)
        actual = analyze_inventory(**inputs)
        timed = actual["strategy"]["timed_model"]
        bundle = timed.get("strategy_certificate", {})
        certificate = bundle.get("certificate")
        if not isinstance(certificate, dict):
            raise RuntimeError(f"No selected certificate produced for {case['id']}: {bundle}")
        checked = verify_strategy_certificate(certificate, **inputs)
        mutations = []
        for mutation in certificate_mutations(certificate, inputs):
            result = verify_strategy_certificate(mutation["certificate"], **mutation["inputs"])
            mutations.append({"id": mutation["id"], "expected_status": mutation["expected_status"],
                "certificate_sha256": canonical_sha256(mutation["certificate"]),
                "external_inputs_sha256": {name: canonical_sha256(value) for name, value in mutation["inputs"].items()},
                "verification": result, "rejected_as_expected": result["status"] == mutation["expected_status"]
                    and not any(result[flag] for flag in POSITIVE_FLAGS)})
        rows.append({"id": case["id"], "family": case["family"], "input_kind": "generated_local_model",
            "inputs": inputs, "inputs_sha256": original, "inputs_unchanged": canonical_sha256(inputs) == original,
            "hand_checked_reason": case["hand_checked_reason"], "model_status": timed["model_status"],
            "certificate": certificate, "certificate_sha256": canonical_sha256(certificate),
            "verification": checked, "mutations": mutations,
            "node_count": len(certificate["nodes"]),
            "edge_count": sum(len(node["branches"]) for node in certificate["nodes"]),
            "branching_node_count": sum(len(node["branches"]) > 1 for node in certificate["nodes"]),
            "certificate_bytes": len(json.dumps(certificate, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode())})
    all_mutations = [mutation for row in rows for mutation in row["mutations"]]
    summary = {"valid_policy_cases": len(rows), "families": len({row["family"] for row in rows}),
        "verified_valid_policies": sum(row["verification"]["verified"] for row in rows),
        "valid_policy_rejections": sum(not row["verification"]["verified"] for row in rows),
        "mutation_checks": len(all_mutations),
        "mutation_families": len({mutation["id"] for mutation in all_mutations}),
        "rejected_mutations": sum(mutation["rejected_as_expected"] for mutation in all_mutations),
        "accepted_mutations": sum(mutation["verification"]["verified"] for mutation in all_mutations),
        "branching_policy_cases": sum(row["branching_node_count"] > 0 for row in rows),
        "all_inputs_unchanged": all(row["inputs_unchanged"] for row in rows),
        "provider_and_authenticity_flags_remain_false": all(not any(result[flag] for flag in PROVIDER_FLAGS)
            for result in [*(row["verification"] for row in rows), *(mutation["verification"] for mutation in all_mutations)])}
    return {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
        "engine_version": VERSION, "verifier_version": CERTIFICATE_VERIFIER_VERSION,
        "evidence_kind": "generated_local_selected_policy_replay_and_mutation_experiment",
        "aws_calls": 0, "application_database_writes": 0,
        "environment": {"python": platform.python_version(), "platform": platform.platform()},
        "sources": sources, "sources_unchanged_during_run": source_manifest(EXTRA_SOURCES) == sources,
        "summary": summary, "cases": rows,
        "independence": "The verifier never solves for or synthesizes a replacement policy. It replays only the supplied choices using the previous independent numeric reference's structural validation, policy matcher and transitions. It imports no production engine or schema helpers; this is not a second independent implementation of the inherited reference.",
        "mutation_reproduction": "For each retained certificate and external inputs, certificate_mutations() in the source-hashed driver deterministically produces every retained mutation. Mutated graph hashes and external-input hashes are retained with each rejection. Changing content hashes does not bypass either external input binding or permission/transition replay.",
        "claim_scope": "A selected complete finite policy for one/two distinct-key same-account EBS alternatives, one attacker and optional responder helper, unconditional complete policies and bounded supplied timing/observations/outcomes. Verifier 1.1 uses completion-only validation observations with independently retained pending events, delays and opposing outcomes. Success is neither producer authentication, general formal proof, AWS conformance, actual restoration nor a cloud deadline guarantee."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/validation/strategy-certificates-v1.4-20261017.json")
    args = parser.parse_args()
    report = build_report()
    report["report_payload_sha256"] = canonical_sha256(report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    summary = report["summary"]
    print(json.dumps({"report": str(args.output.resolve()), **summary,
                      "sources_unchanged_during_run": report["sources_unchanged_during_run"]}))
    return 0 if (summary["valid_policy_rejections"] == 0 and summary["mutation_checks"] == summary["rejected_mutations"]
                 and summary["accepted_mutations"] == 0 and summary["branching_policy_cases"] > 0
                 and summary["all_inputs_unchanged"] and summary["provider_and_authenticity_flags_remain_false"]
                 and report["sources_unchanged_during_run"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
