"""Independent joint reference extension with physical shared-key identity.

Provenance: the numeric belief graph, event enumeration, policy evaluator and
atomic structural validator come from the independent ``joint_recovery`` and
``reference`` modules. This module imports no application engine or schema.
It is an extension of that reference, not an independently reimplemented graph.

Before any structural projection, every original identity/trust document and
all omitted mutation authority against every original target are checked.
Each original backup/key/vault slice then retains the actual principals,
policies, trust, properties and contract unchanged while the prior reference
validates it. Only unrelated resources/relationships and the other selected
backup IDs are removed from that slice. Every original resource/relationship
must belong to the union of the slices. Nothing is renamed or policy-expanded.

The combined world stores each real key exactly once. A backup-to-key index
maps both shared alternatives to that same physical slot. Repairs, attacks,
pending-effect guards and observations therefore cannot split a shared key.
Deletion remains a separate bit for each backup. All prior fragment exclusions
remain: one attacker role, optional recovery helper, serialized jobs, no key
destruction timers, trust/policy replacement, renewal or live provider claims.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from itertools import product
from time import monotonic

from .joint_recovery import (_JointReference, _joint_fixture, Frame, World,
                             KEY_NAMES, JOINT_REFERENCE_VERSION)
from .reference import _decision, _require, _statements, UnsupportedFragment

SHARED_KEY_REFERENCE_VERSION = "1.0.0"
SHARED_KEY_FRAGMENT = "one-or-two-EBS-alternatives/shared-or-distinct-physical-keys/one-attacker/delayed-joint-belief-game"
STRUCTURAL_PROJECTION = (
    "Validate original identity/trust documents and global omitted authority; "
    "validate each original workload/key/vault/backup slice with unchanged real "
    "principals/policies/trust/properties/contract except its one backup ID; "
    "require the slices' union to equal all original resources/relationships. "
    "Recombine one physical key slot per original key ID, without key aliases.")


class _SharedKeyReference(_JointReference):
    """Reuse the independent graph with unique physical keys and backup map."""

    def __init__(self, snapshot, contract, bounds):
        _require(isinstance(snapshot, dict) and isinstance(contract, dict) and isinstance(bounds, dict), "Mappings required")
        resources, relations = snapshot.get("resources"), snapshot.get("relationships")
        selected, workload = contract.get("backup_ids"), contract.get("workload_id")
        _require(isinstance(resources, list) and all(isinstance(r, dict) and isinstance(r.get("id"), str) for r in resources), "Original resource mappings and string IDs required")
        by_id = {r["id"]: r for r in resources}
        _require(len(by_id) == len(resources), "Original resources must be unique")
        _require(isinstance(selected, list) and 1 <= len(selected) <= 2 and all(isinstance(s, str) for s in selected)
                 and len(set(selected)) == len(selected), "One or two original selected alternatives required")
        _require(isinstance(workload, str) and workload in by_id, "Original workload required")
        _require(isinstance(relations, list) and all(isinstance(r, dict) and all(isinstance(r.get(k), str)
                 for k in ("source", "target", "kind")) for r in relations), "Original relationship mappings required")
        relation_set = {(r["source"], r["target"], r["kind"]) for r in relations}
        _require(len(relation_set) == len(relations), "Duplicate original relationships excluded")
        backup_ids = tuple(sorted(selected))
        slices, expected_relations, expected_resources = [], set(), {workload}
        for backup in backup_ids:
            _require(backup in by_id and by_id[backup].get("type") == "recovery_point", "Original selected recovery point required")
            keys = [t for s, t, k in relation_set if s == backup and k == "encrypted_by"]
            vaults = [t for s, t, k in relation_set if s == backup and k == "stored_in"]
            _require(len(keys) == len(vaults) == 1 and keys[0] in by_id and vaults[0] in by_id, "Exactly one original observed key/vault per backup required")
            _require(by_id[keys[0]].get("type") == "kms_key" and by_id[vaults[0]].get("type") == "backup_vault", "Original key/vault types required")
            wanted = {(workload, backup, "backed_up_by"), (backup, keys[0], "encrypted_by"), (backup, vaults[0], "stored_in")}
            expected_relations |= wanted
            expected_resources.update((backup, keys[0], vaults[0]))
            slices.append((backup, keys[0], vaults[0], wanted))
        _require(set(by_id) == expected_resources and relation_set == expected_relations,
                 "Every original resource/relationship must belong to the validated slices")

        # Validate real facts before dropping any target from a structural
        # slice. Wildcard authority and an exact grant on the other key must
        # never vanish because that target was not in the first slice.
        principals = snapshot.get("principals")
        _require(isinstance(principals, list) and all(isinstance(p, dict) for p in principals), "Original principal mappings required")
        targets = [*by_id, *[p.get("arn") for p in principals], workload, "*"]
        for resource in resources:
            props = resource.get("properties")
            _require(isinstance(props, dict), "Original resource properties required")
            if "arn" in props:
                targets.append(props["arn"])
        _require(all(isinstance(t, str) for t in targets), "String original policy targets required")
        omitted = ("kms:PutKeyPolicy", "iam:UpdateAssumeRolePolicy", "iam:DeleteRolePermissionsBoundary",
                   "backup:DeleteBackupVaultLockConfiguration", "ec2:DeleteSnapshot")
        for principal in principals:
            docs = principal.get("identity_policies")
            _require(isinstance(docs, list), "Original identity policy collection required")
            for doc in docs:
                _statements(doc)
            _statements(principal.get("trust_policy"), principals=True)
            _require(not any(_decision(docs, operation, target) for operation, target in product(omitted, targets)),
                     "Unmodeled mutation authority in original source")

        validated = []
        for backup, key, vault, wanted in slices:
            projected = deepcopy(snapshot)
            projected["resources"] = [deepcopy(by_id[r]) for r in (workload, key, vault, backup)]
            projected["relationships"] = [{"source": s, "target": t, "kind": k} for s, t, k in sorted(wanted)]
            projected_contract = deepcopy(contract)
            projected_contract["backup_ids"] = [backup]
            # The prior constructor validates actual policies/trust before
            # its explicitly documented atomic structural-only projection.
            validated.append(_JointReference(projected, projected_contract, bounds))

        self.__dict__.update(validated[0].__dict__)
        self.backups = backup_ids
        self.keys = tuple(dict.fromkeys(key for _, key, _, _ in slices))
        self.backup_key_slots = tuple(self.keys.index(key) for _, key, _, _ in slices)
        self.vaults = tuple(vault for _, _, vault, _ in slices)
        self.unlocked = tuple(model.unlocked[0] for model in validated)
        self.backup_arns = tuple(model.backup_arns[0] for model in validated)
        self.fresh = tuple(model.fresh[0] for model in validated)
        self.initial_keys = tuple(KEY_NAMES.index(by_id[key]["properties"]["state"]) for key in self.keys)
        self.time_limit = min(model.time_limit for model in validated)
        # The inherited constructor has not solved anything. Rebuild only its
        # initial physical world with the validated combined topology.
        initial = Frame(self.initial_keys)
        root_world = World(initial, self.attack_limit, 1 << 1, (), ((0, initial),))
        self.root = (0, self.response_limit, 0, frozenset({root_world}), (0, self.projection(initial, self.containment_fields)))

    def runtime_ok(self, frame, alternative):
        slot = self.backup_key_slots[alternative]
        return (not frame.deleted & (1 << alternative) and frame.keys[slot] == 0 and self.fresh[alternative]
                and self.destination_ok and self.service_trust
                and self.allowed(frame, 2, "ec2:CreateVolume", "*")
                and self.allowed(frame, 2, "kms:Decrypt", self.keys[slot]))

    def attack_states(self, frame):
        result = []
        for slot, state in enumerate(frame.keys):
            for operation, successor in (("kms:DisableKey", 1), ("kms:ScheduleKeyDeletion", 2)):
                executable = state == 0 if successor == 1 else state in (0, 1)
                if executable and self.allowed(frame, 0, operation, self.keys[slot]):
                    keys = list(frame.keys); keys[slot] = successor
                    result.append(replace(frame, keys=tuple(keys)))
        # Backup deletion is independent of key identity: a shared key must
        # not merge the two physical recovery point deletion bits.
        for alternative, arn in enumerate(self.backup_arns):
            if (not frame.deleted & (1 << alternative) and self.unlocked[alternative]
                    and self.allowed(frame, 0, "backup:DeleteRecoveryPoint", arn)):
                result.append(replace(frame, deleted=frame.deleted | (1 << alternative)))
        for actor in (1, 2):
            if not frame.denied & (1 << actor) and self.allowed(frame, 0, "iam:PutRolePolicy", self.roles[actor]):
                result.append(replace(frame, denied=frame.denied | (1 << actor)))
        return result


def shared_key_recovery_reference_analyze(snapshot, contract, bounds=None):
    """Computed finite reference label; unsupported or exhausted is unknown."""
    started = monotonic()
    result = {"reference_version": SHARED_KEY_REFERENCE_VERSION, "base_joint_reference_version": JOINT_REFERENCE_VERSION,
              "fragment": SHARED_KEY_FRAGMENT, "structural_projection": STRUCTURAL_PROJECTION,
              "supported": False, "complete": False, "model_status": "unknown",
              "live_cloud_verified": False, "provider_conformance_verified": False,
              "recovery_strategy_verified": False, "overall_restore_deadline_verified": False,
              "model_recovery_strategy_verified": False, "model_overall_restore_deadline_verified": False}
    model = None
    try:
        model = _SharedKeyReference(snapshot, contract, bounds or {})
        result["supported"] = True
        result["model_status"] = model.solve()
        result["complete"] = True
        won = result["model_status"] == "winning_within_model"
        result.update(model_recovery_strategy_verified=won, model_overall_restore_deadline_verified=won)
    except (UnsupportedFragment, TimeoutError) as exc:
        result["reason"] = str(exc)
    if model:
        result.update(examined_states=model.examined, belief_states=model.beliefs, transition_branches=model.branches,
                      observation_branches=model.observation_branches, maximum_belief_width=model.max_width,
                      phase_entry_count=len(model.phase_entries), phase_entry_ticks=sorted({a[0] for a, _ in model.phase_entries}),
                      phase_entries_preserve_tick_budget_belief_observation=all(a[:2] == b[:2] and a[3:] == b[3:] for a, b in model.phase_entries),
                      alternatives=len(model.backups), physical_keys=len(model.keys),
                      shared_key=len(model.backups) > len(model.keys), backup_key_slots=list(model.backup_key_slots),
                      recovery_helper=len(model.roles) == 4)
    result["duration_seconds"] = round(monotonic() - started, 6)
    return result


def _shared_key_fixture(design="shared", helper=False):
    _require(design in {"one", "shared", "distinct"}, "Known generated topology required")
    snapshot, contract, bounds = _joint_fixture(1 if design == "one" else 2, helper)
    if design == "shared":
        keys = [r["id"] for r in snapshot["resources"] if r["type"] == "kms_key"]
        for relationship in snapshot["relationships"]:
            if relationship["kind"] == "encrypted_by" and relationship["target"] == keys[1]:
                relationship["target"] = keys[0]
        snapshot["resources"] = [r for r in snapshot["resources"] if r["id"] != keys[1]]
    return snapshot, contract, bounds


def generated_shared_key_recovery_cases():
    """Generated paired topologies with retained elementary hand obligations."""
    def case(identity, family, design="shared", helper=False, expected="winning_within_model", reason="", mutate=None,
             supported=True, complete=True, comparison_group=None):
        snapshot, contract, bounds = _shared_key_fixture(design, helper)
        if mutate:
            mutate(snapshot, contract, bounds)
        return {"id": identity, "family": family, "design": design, "comparison_group": comparison_group,
                "input_kind": "generated_model_test", "snapshot": snapshot, "contract": contract, "bounds": bounds,
                "hand_checked_model_status": expected, "hand_checked_reason": reason,
                "hand_checked_supported": supported, "hand_checked_complete": complete}

    def keys(snapshot):
        return [r for r in snapshot["resources"] if r["type"] == "kms_key"]

    def attack(snapshot, operation, target="*"):
        snapshot["principals"][0]["identity_policies"] = [{"Statement": [{"Effect": "Allow", "Action": operation, "Resource": target}]}]

    def remove_repairs(snapshot):
        for principal in snapshot["principals"][1:]:
            for document in principal["identity_policies"]:
                for statement in document["Statement"]:
                    actions = statement["Action"]
                    if isinstance(actions, list):
                        statement["Action"] = [a for a in actions if a not in {"kms:EnableKey", "kms:CancelKeyDeletion"}]

    def deny_delay(bounds, lo, hi):
        bounds["containment_timing"]["operation_delays"]["iam:PutRolePolicy"] = {"min_ticks": lo, "max_ticks": hi}

    for design, helper, state in product(("one", "shared", "distinct"), (False, True), KEY_NAMES):
        repairs = KEY_NAMES.index(state)
        needed = 2 + repairs + int(helper)
        for deadline in (needed - 1, needed):
            def mutate(s, c, b, state=state, deadline=deadline):
                for resource in keys(s):
                    resource["properties"]["state"] = state
                b["containment_timing"]["recovery"]["deadline_ticks"] = deadline
            yield case(f"serial-{design}-helper{int(helper)}-{state.lower()}-d{deadline}", "physical_key_serial_repairs", design, helper,
                       expected="winning_within_model" if state != "Deleted" and deadline >= needed else "no_winning_strategy",
                       reason=f"Harmless attacker; one chosen physical key needs {repairs if state != 'Deleted' else 'irreversible'} repairs. Shared and distinct equal-state alternatives still require only the chosen key. Acquisition adds {int(helper)} tick; start/validation add two. Deleted keys never recover.",
                       mutate=mutate, comparison_group=f"serial-helper{int(helper)}-{state}-d{deadline}")

    for design in ("one", "shared", "distinct"):
        def mutate(s, c, b, design=design):
            keys(s)[0]["properties"]["state"] = "Deleted"
        yield case(f"permanent-common-failure-{design}", "common_dependency_vs_independent_survivor", design,
                   expected="winning_within_model" if design == "distinct" else "no_winning_strategy",
                   reason="The first physical key is irreversibly Deleted. A distinct second key supplies a live alternative; both backups sharing the first key fail together.",
                   mutate=mutate, comparison_group="permanent-common-failure")

    for design, operation, repair in product(("one", "shared", "distinct"), ("kms:DisableKey", "kms:ScheduleKeyDeletion"), (False, True)):
        repair_steps = 1 if operation == "kms:DisableKey" else 2
        needed = 3 if design == "distinct" else 3 + repair_steps
        for deadline in (needed - 1, needed):
            def mutate(s, c, b, operation=operation, repair=repair, deadline=deadline):
                attack(s, operation, keys(s)[0]["id"])
                deny_delay(b, 1, 1)
                if not repair:
                    remove_repairs(s)
                b["containment_timing"]["recovery"]["deadline_ticks"] = deadline
            possible = design == "distinct" or repair
            yield case(f"race-{design}-{operation.split(':')[1].lower()}-repair{int(repair)}-d{deadline}", "common_key_attack_and_repair_race", design,
                       expected="winning_within_model" if possible and deadline >= needed else "no_winning_strategy",
                       reason=f"Deny arrives at tick one after one attacker key action. Distinct second key remains usable; a shared key disables every backup, requiring {repair_steps} repairs and their permission. One containment tick plus restore/validation and any repairs gives bound {needed}.",
                       mutate=mutate, comparison_group=f"race-{operation}-repair{int(repair)}-d{deadline}")

    for design, visible, deadline in product(("one", "shared", "distinct"), (False, True), (3, 4)):
        def mutate(s, c, b, visible=visible, deadline=deadline):
            attack(s, "backup:DeleteRecoveryPoint")
            next(r for r in s["resources"] if r["type"] == "backup_vault")["properties"].update(locked=False, lock_mode="none")
            deny_delay(b, 1, 1)
            b["containment_timing"]["observation_fields"] = ["denied_roles"]
            recovery = b["containment_timing"]["recovery"]
            recovery.update(deadline_ticks=deadline, observation_fields=["restore_jobs", "application_validation"] + (["deleted"] if visible else []))
        yield case(f"backup-survivor-{design}-visible{int(visible)}-d{deadline}", "backup_redundancy_and_common_hidden_choice", design,
                   expected="winning_within_model" if design != "one" and visible and deadline >= 4 else "no_winning_strategy",
                   reason="One deletion consumes the attacker bound. Two physical backups offer a survivor even with one shared key, but hidden deletion supplies no common backup choice. Observation needs one recovery wait, then start/validate by tick four; a single backup loses outright.",
                   mutate=mutate, comparison_group=f"backup-survivor-visible{int(visible)}-d{deadline}")

    for design, state, depth in product(("one", "shared", "distinct"), KEY_NAMES[:3], (2, 3, 4, 5)):
        repairs = KEY_NAMES.index(state)
        def mutate(s, c, b, state=state, depth=depth):
            for resource in keys(s):
                resource["properties"]["state"] = state
            b["recovery_depth"] = depth
        yield case(f"budget-{design}-{state.lower()}-a{depth}", "shared_action_bound", design,
                   expected="winning_within_model" if depth >= 3 + repairs else "no_winning_strategy",
                   reason=f"Pointwise full recovery requires {repairs} repairs plus three restore steps. A shared key repair is counted once, never once per backup; the chosen distinct-key alternative also needs only its own repairs.",
                   mutate=mutate, comparison_group=f"budget-{state}-a{depth}")

    for design, state, delay_hi in product(("shared", "distinct"), ("Disabled", "PendingDeletion"), (1, 2)):
        repairs = KEY_NAMES.index(state)
        needed = repairs * delay_hi + 2
        for deadline in (needed - 1, needed):
            def mutate(s, c, b, state=state, delay_hi=delay_hi, deadline=deadline):
                for resource in keys(s):
                    resource["properties"]["state"] = state
                recovery = b["containment_timing"]["recovery"]
                for operation in ("kms:CancelKeyDeletion", "kms:EnableKey"):
                    recovery["operation_delays"][operation] = {"min_ticks": 0, "max_ticks": delay_hi}
                recovery["deadline_ticks"] = deadline
            yield case(f"interval-{design}-{state.lower()}-hi{delay_hi}-d{deadline}", "physical_key_pending_effect_interval", design,
                       expected="winning_within_model" if deadline >= needed else "no_winning_strategy",
                       reason=f"Each of {repairs} necessary physical-key repairs can arrive as late as {delay_hi} ticks. Serialized guards wait for that common state; restore/validation add two, so bound {needed}. Shared key has one pending slot.",
                       mutate=mutate, comparison_group=f"interval-{state}-hi{delay_hi}-d{deadline}")

    for design, outcome in product(("one", "shared", "distinct"), ("restore", "validation")):
        def mutate(s, c, b, outcome=outcome):
            recovery = b["containment_timing"]["recovery"]
            recovery.update(**({"restore_outcomes": ["COMPLETED", "FAILED"]} if outcome == "restore" else {"validation_outcomes": ["passed", "failed"]}))
        yield case(f"universal-{design}-{outcome}", "universal_outcome_failure", design, expected="no_winning_strategy",
                   reason="A supplied failing outcome belongs to every available serialized job or validation. No backup choice establishes a universal success guarantee.", mutate=mutate,
                   comparison_group=f"universal-{outcome}")

    for design, missing in product(("shared", "distinct"), ("enable-delay", "job-observation", "poll-permission", "coverage", "key-policy")):
        def mutate(s, c, b, missing=missing):
            recovery = b["containment_timing"]["recovery"]
            if missing == "enable-delay":
                for resource in keys(s):
                    resource["properties"]["state"] = "Disabled"
                recovery["operation_delays"].pop("kms:EnableKey")
                # Containment repair cannot substitute for undeclared
                # recovery timing because attacker is already contained.
            elif missing == "job-observation":
                recovery["observation_fields"].remove("restore_jobs")
            elif missing == "poll-permission":
                s["principals"][1]["identity_policies"][0]["Statement"].pop()
            elif missing == "coverage":
                s["principals"][2]["coverage"]["identity_policies_complete"] = False
            else:
                keys(s)[-1]["properties"]["key_policy_complete"] = False
        closed = missing not in {"coverage", "key-policy"}
        yield case(f"missing-{design}-{missing}", "missing_evidence_conservative_unknown", design, expected="unknown",
                   reason="Required evidence is absent; extra backups cannot turn missing authorization, timing, observation or complete structural coverage into success.",
                   mutate=mutate, supported=closed, complete=closed, comparison_group=f"missing-{missing}")
