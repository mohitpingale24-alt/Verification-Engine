"""Frozen generated cases for conservative selected-policy requalification.

These are synthetic AWS-shaped facts, not collected cloud observations. Case
construction imports only established reference fixtures, never either replay
implementation or a synthesis function. The caller must compute every outcome.
Structural families, not random seeds, define the development/held-out split.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta
from hashlib import sha256
import json

from .authority_recovery import _authority_fixture
from .joint_recovery import _joint_fixture


CASESET_VERSION = "1.0.0"
FROZEN_ON = "2026-10-30"


def _policy(snapshot, index, action, resource="*"):
    snapshot["principals"][index]["identity_policies"] = [{"Statement": [
        {"Effect": "Allow", "Action": action, "Resource": resource}]}]


def _small(alternatives=1, helper=False):
    snapshot, contract, bounds = _joint_fixture(alternatives, helper)
    _policy(snapshot, 0, "kms:DisableKey")
    bounds.update(strategy_certificate=True, max_states=200000, timeout_seconds=10)
    bounds["containment_timing"]["recovery_containment"] = "strategy_specific"
    bounds["containment_timing"]["recovery"]["deadline_ticks"] = 12
    return {"snapshot": snapshot, "contract": contract, "bounds": bounds}


def _combined(*, acquired):
    """Same physical/authority composition as the retained combined fixture.

    Copied construction, rather than importing the production-facing validator
    script: one shared key, two backups, two potentially held attacker roles,
    delayed denial/restore/validation, and stale observations.
    """
    snapshot, contract, bounds = _authority_fixture(1, 2)
    keys = [r["id"] for r in snapshot["resources"] if r["type"] == "kms_key"]
    for relation in snapshot["relationships"]:
        if relation["kind"] == "encrypted_by":
            relation["target"] = keys[0]
    snapshot["resources"] = [r for r in snapshot["resources"] if r["id"] != keys[1]]
    next(r for r in snapshot["resources"] if r["type"] == "kms_key")["properties"]["state"] = "Enabled" if acquired else "Disabled"
    roles = [snapshot["principals"][index]["arn"] for index in (0, 3)]
    for actor in (0, 3):
        _policy(snapshot, actor, "kms:DisableKey")
    snapshot["principals"][1]["identity_policies"][0]["Statement"][1]["Resource"] = roles
    bounds.update(strategy_certificate=True, max_states=200000, timeout_seconds=10)
    timing = bounds["containment_timing"]
    timing.update(initial_attacker_role_arns=roles, horizon_ticks=6,
                  observation_lag_ticks=1, recovery_containment="strategy_specific")
    timing["operation_delays"]["iam:PutRolePolicy"] = {"min_ticks": 0, "max_ticks": 1}
    recovery = timing["recovery"]
    recovery.update(deadline_ticks=16, sessions_valid_through_tick=16)
    for operation in ("backup:StartRestoreJob", "backup:WaitForRestoreCompletion"):
        recovery["operation_delays"][operation] = {"min_ticks": 0, "max_ticks": 1}
    recovery["operation_delays"]["application:Validate"] = {"min_ticks": 1, "max_ticks": 3}
    if acquired:
        _policy(snapshot, 0, "sts:AssumeRole", roles[1])
        timing["initial_attacker_role_arns"] = [roles[0]]
        timing["operation_delays"]["iam:PutRolePolicy"] = {"min_ticks": 1, "max_ticks": 1}
        timing["observation_fields"].remove("attacker_roles")
    return {"snapshot": snapshot, "contract": contract, "bounds": bounds}


def _bases():
    yield "single_direct", "single_backup_direct_recovery", "development", _small()
    yield "distinct_alternatives", "distinct_key_backup_alternatives", "development", _small(2)
    yield "recovery_helper", "legitimate_recovery_role_acquisition", "development", _small(helper=True)
    yield "shared_held_delayed", "shared_key_held_roles_and_delayed_validation", "held_out", _combined(acquired=False)
    yield "shared_hidden_acquisition", "shared_key_hidden_acquisition_and_stale_observation", "held_out", _combined(acquired=True)


def _display_labels(inputs):
    for index, resource in enumerate(inputs["snapshot"]["resources"]):
        resource["name"] = f"Changed display label {index}"
    for index, principal in enumerate(inputs["snapshot"]["principals"]):
        principal["name"] = f"Changed principal display label {index}"


def _description(inputs):
    inputs["contract"]["name"] = "Renamed generated recovery requirement"
    inputs["contract"]["validation"]["description"] = "Reworded description; operation and evidence declarations unchanged"


def _revoke_restore(inputs):
    # Include any legitimate helper: revoking only the primary role would not
    # remove restoration authority in the helper development family.
    for principal in inputs["snapshot"]["principals"]:
        for policy in principal["identity_policies"]:
            kept = []
            for statement in policy["Statement"]:
                actions = statement["Action"]
                actions = actions if isinstance(actions, list) else [actions]
                remaining = [a for a in actions if a.lower() != "backup:startrestorejob"]
                if remaining:
                    statement["Action"] = remaining
                    kept.append(statement)
            policy["Statement"] = kept


def _key_state(inputs):
    key = next(r for r in inputs["snapshot"]["resources"] if r["type"] == "kms_key")
    key["properties"]["state"] = "Disabled" if key["properties"]["state"] == "Enabled" else "Enabled"


def _validation_failure(inputs):
    inputs["bounds"]["containment_timing"]["recovery"]["validation_outcomes"] = ["passed", "failed"]


def _new_hostile_role(inputs):
    snapshot = inputs["snapshot"]
    attacker = inputs["contract"]["compromised_principal_arn"]
    added = deepcopy(snapshot["principals"][0])
    added["arn"] = attacker.rsplit("/", 1)[0] + "/NewUnselectedHostileRole"
    added["identity_policies"] = [{"Statement": [{"Effect": "Allow", "Action": "kms:DisableKey", "Resource": "*"}]}]
    added["trust_policy"] = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": attacker}}]}
    snapshot["principals"].append(added)
    snapshot["principals"][0]["identity_policies"][0]["Statement"].append(
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": added["arn"]})


def _condition(inputs):
    inputs["snapshot"]["principals"][0]["identity_policies"][0]["Statement"][0]["Condition"] = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}


def _coverage(inputs):
    inputs["snapshot"]["principals"][0]["coverage"]["identity_policies_complete"] = False


def _gap(inputs):
    inputs["snapshot"]["gaps"].append({"service": "iam", "region": inputs["snapshot"]["regions"][0],
        "operation": "ListRolePolicies", "message": "Generated missing coverage for evaluation only"})


def _clock(inputs):
    old = datetime.fromisoformat(inputs["snapshot"]["collected_at"])
    inputs["snapshot"]["collected_at"] = (old + timedelta(seconds=1)).isoformat()


# Defined before any measured results. Categories describe the intervention,
# not an expected solver outcome. In particular semantic drift may still admit
# a different winning policy, while the old selected policy fails replay.
_CHANGES = (
    ("unchanged", "metadata", None, "No input change; establish same-policy replay agreement."),
    ("display_labels", "metadata", _display_labels, "Display labels change; effective authority and physical state do not."),
    ("contract_description", "metadata", _description, "Descriptive contract fields change; declared actions do not."),
    ("revoke_restore", "semantic", _revoke_restore, "Required restore authority is removed, including any helper."),
    ("key_state", "semantic", _key_state, "Initial physical encryption state changes."),
    ("validation_failure", "semantic", _validation_failure, "A new opposing application-failure outcome is possible."),
    ("new_hostile_role", "semantic", _new_hostile_role, "New role/caller/trust facts may create an attack absent from the old selected actions."),
    ("conditional_policy", "unsupported", _condition, "Conditional policy semantics exceed the current closed replay fragment."),
    ("missing_coverage", "unsupported", _coverage, "Known policy coverage is no longer complete."),
    ("recorded_gap", "unsupported", _gap, "New inventory evidence gap prevents closed-world qualification."),
    ("collection_clock", "clock", _clock, "New collection time must not silently restart the original model clock."),
    ("missing_branch", "certificate", None, "Remove one outgoing branch from the supplied selected certificate."),
)


def generated_requalification_cases():
    """Yield 60 fresh cases: 36 development and 24 structural held-out cases.

    ``certificate_mutation == 'remove_first_branch'`` instructs the runner to
    remove the first branch of the first nonterminal certificate node. Apply it
    identically to every method, including the session's baseline certificate;
    a corrupted baseline must never initialize reusable evidence successfully.
    """
    for base_id, family, split, original in _bases():
        for change_id, category, mutate, purpose in _CHANGES:
            updated = deepcopy(original)
            if mutate:
                mutate(updated)
            case = {"id": base_id + "__" + change_id, "base_id": base_id,
                    "family": family, "split": split, "change": change_id,
                    "category": category, "purpose": purpose,
                    "input_kind": "generated_model_test", "caseset_version": CASESET_VERSION,
                    "original_inputs": deepcopy(original), "updated_inputs": updated}
            if change_id == "missing_branch":
                case["certificate_mutation"] = "remove_first_branch"
            yield case


def requalification_case_manifest():
    """Deterministic case fingerprints for retaining the predeclared split."""
    def digest(value):
        return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
    rows = [{key: case[key] for key in ("id", "base_id", "family", "split", "change", "category")}
            | {"original_inputs_sha256": digest(case["original_inputs"]),
               "updated_inputs_sha256": digest(case["updated_inputs"]),
               "certificate_mutation": case.get("certificate_mutation")}
            for case in generated_requalification_cases()]
    return {"caseset_version": CASESET_VERSION, "frozen_on": FROZEN_ON,
            "case_count": len(rows), "development_count": sum(r["split"] == "development" for r in rows),
            "held_out_count": sum(r["split"] == "held_out" for r in rows), "cases": rows,
            "case_manifest_sha256": digest(rows)}
