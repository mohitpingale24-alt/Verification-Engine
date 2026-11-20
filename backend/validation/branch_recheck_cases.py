"""Frozen workloads for incremental verification of generated recovery policies.

Construction depends only on existing synthetic fixtures and explicit edits.
Neither synthesis nor a verifier decides the cases, their order, or their
interventions. Feasibility pilots used the uncached verifier only.
"""
from __future__ import annotations

from copy import deepcopy
from hashlib import sha256
import json

from .requalification_cases import _combined, _small
from .shared_key_recovery import _shared_key_fixture


CASESET_VERSION = "1.0.0"
FROZEN_ON = "2026-11-04"
_WIDTHS = (0, 1, 2, 4)
_TOPOLOGIES = ("distinct", "shared", "shared_held_roles")
_DELAYED_STEPS = ("backup:StartRestoreJob", "backup:WaitForRestoreCompletion", "application:Validate")


def _base(topology, width):
    if topology == "distinct":
        inputs = _small(2)
    elif topology == "shared":
        snapshot, contract, bounds = _shared_key_fixture()
        snapshot["principals"][0]["identity_policies"] = [{"Statement": [
            {"Effect": "Allow", "Action": "kms:DisableKey", "Resource": "*"}]}]
        inputs = {"snapshot": snapshot, "contract": contract, "bounds": bounds}
    else:
        inputs = _combined(acquired=False)

    bounds = inputs["bounds"]
    bounds.update(strategy_certificate=True, max_states=200000, timeout_seconds=10)
    timing = bounds["containment_timing"]
    timing.update(horizon_ticks=8, observation_lag_ticks=min(1, width), recovery_containment="strategy_specific")
    timing["operation_delays"]["iam:PutRolePolicy"] = {"min_ticks": 0, "max_ticks": min(1, width)}
    recovery = timing["recovery"]
    recovery["deadline_ticks"] = 16
    for operation in _DELAYED_STEPS:
        recovery["operation_delays"][operation] = {"min_ticks": 0, "max_ticks": width}
    return inputs


def _rename_contract(inputs):
    inputs["contract"]["name"] = "Renamed generated branch recheck contract"


def _unused_repair_delay(inputs):
    # This operation is supported, but none of these scenarios starts with a
    # pending deletion or permits the attacker to schedule one.
    recovery = inputs["bounds"]["containment_timing"]["recovery"]
    recovery["operation_delays"]["kms:CancelKeyDeletion"] = {"min_ticks": 1, "max_ticks": 1}


def _validation_delay(inputs):
    recovery = inputs["bounds"]["containment_timing"]["recovery"]
    interval = recovery["operation_delays"]["application:Validate"]
    interval["min_ticks"] = 1 if interval["max_ticks"] else 0
    interval["max_ticks"] = max(1, interval["max_ticks"])


def _revoke_restore(inputs):
    for principal in inputs["snapshot"]["principals"]:
        for policy in principal["identity_policies"]:
            kept = []
            for statement in policy["Statement"]:
                actions = statement["Action"]
                actions = [actions] if isinstance(actions, str) else actions
                remaining = [action for action in actions if action.lower() != "backup:startrestorejob"]
                if remaining:
                    kept.append({**statement, "Action": remaining})
            policy["Statement"] = kept


def _delete_encryption_link(inputs):
    backup = inputs["contract"]["backup_ids"][0]
    snapshot = inputs["snapshot"]
    snapshot["relationships"] = [relation for relation in snapshot["relationships"]
                                 if not (relation["source"] == backup and relation["kind"] == "encrypted_by")]


def _malformed_recovery_policy(inputs):
    recovery_role = inputs["contract"]["recovery_principal_arn"]
    principal = next(item for item in inputs["snapshot"]["principals"] if item["arn"] == recovery_role)
    principal["identity_policies"][0]["Statement"][0]["Action"] = {"invalid": "action must be a string or list"}


_CHANGES = (
    ("unchanged", "unchanged", None, None),
    ("renamed_contract", "metadata", _rename_contract, None),
    ("unused_repair_delay", "timing", _unused_repair_delay, None),
    ("changed_validation_delay", "timing", _validation_delay, None),
    ("revoked_restore", "authority", _revoke_restore, None),
    ("deleted_encryption_link", "deleted", _delete_encryption_link, None),
    ("malformed_recovery_policy", "invalid", _malformed_recovery_policy, None),
    ("deleted_certificate_branch", "corruption", None, "remove_first_branch"),
)


def generated_branch_recheck_cases():
    """Yield fresh, ordered originals and interventions for the balanced matrix."""
    for topology in _TOPOLOGIES:
        for width in _WIDTHS:
            base_id = f"{topology}_delay_{width}"
            original = _base(topology, width)
            for change, category, mutate, corruption in _CHANGES:
                updated = deepcopy(original)
                if mutate is not None:
                    mutate(updated)
                yield {"id": f"{base_id}__{change}", "base_id": base_id, "topology": topology,
                       "delay_width": width, "change": change, "category": category,
                       "certificate_mutation": corruption,
                       "original_inputs": deepcopy(original), "updated_inputs": updated}


def branch_recheck_case_manifest(cases=None):
    def digest(value):
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        return sha256(raw).hexdigest()

    cases = generated_branch_recheck_cases() if cases is None else cases
    rows = [{key: case[key] for key in ("id", "base_id", "topology", "delay_width", "change",
                                      "category", "certificate_mutation")}
            | {"original_inputs_sha256": digest(case["original_inputs"]),
               "updated_inputs_sha256": digest(case["updated_inputs"])} for case in cases]
    return {"caseset_version": CASESET_VERSION, "frozen_on": FROZEN_ON,
            "scope": "Generated two-backup models, with no live provider observations",
            "selection": "Topology and delay tiers fixed after uncached feasibility pilots, before any branch reuse results",
            "base_count": len({row["base_id"] for row in rows}), "case_count": len(rows),
            "cases": rows, "case_manifest_sha256": digest(rows)}
