"""Independent finite joint containment/recovery oracle for a closed fragment.

Numeric worlds and a reachable belief graph are tabulated backwards. No
application solver, schema, authorizer or transition function is imported.
The independent atomic reference validates each alternative's *structure*;
actual policies are validated separately before those structural projections.
The independent unconditional policy evaluator is the only shared semantics.

Supported: one or two same-account EBS Backup alternatives, one distinct
single-region root-delegating key per alternative, immutable or unlocked
vaults, one attacker role, one initially available responder, one Backup
execution role and optionally one recovery-only assumed helper role. Attacker
disable/schedule/delete and deny-recovery/restore moves are atomic. Defender
containment and repairs have bounded delayed effects. Serialized recovery
has delayed role acquisition/repairs and one asynchronous job with universal
outcomes. Physical destruction timers, attacker role acquisition, changed
trust/policies/boundaries, retries and credential renewal are excluded.
Generated facts are validation inputs, never application data or AWS calls.
"""
from __future__ import annotations

from collections import deque
from copy import deepcopy
from dataclasses import dataclass, replace
from itertools import product, permutations
from math import isfinite
from time import monotonic

from .reference import (_Reference, _decision, _generated_fixture, _require,
                        _statements, UnsupportedFragment)

JOINT_REFERENCE_VERSION = "1.0.0"
JOINT_FRAGMENT = "one-or-two-EBS-alternatives/distinct-keys/one-attacker/recovery-helper/delayed-joint-belief-game"
PHYSICAL_FIELDS = ("keys", "deleted", "unlocked", "denied_roles", "denied_keys",
                   "attacker_roles", "changed_trust", "removed_boundaries")
RECOVERY_FIELDS = (*PHYSICAL_FIELDS, "restore_jobs", "application_validation")
CONTAINMENT_OPERATIONS = ("iam:PutRolePolicy", "kms:CancelKeyDeletion", "kms:EnableKey")
RECOVERY_OPERATIONS = ("sts:AssumeRole", "kms:CancelKeyDeletion", "kms:EnableKey",
                       "backup:StartRestoreJob", "backup:WaitForRestoreCompletion", "application:Validate")
KEY_NAMES = ("Enabled", "Disabled", "PendingDeletion", "Deleted")
DENY, CANCEL, ENABLE, ASSUME, START, COMPLETE, VALIDATE = range(1, 8)
EVENT_OPERATIONS = {DENY: "iam:PutRolePolicy", CANCEL: "kms:CancelKeyDeletion", ENABLE: "kms:EnableKey",
                    ASSUME: "sts:AssumeRole", START: "backup:StartRestoreJob",
                    COMPLETE: "backup:WaitForRestoreCompletion", VALIDATE: "application:Validate"}
LABELS = {True: "winning_within_model", False: "no_winning_strategy", None: "unknown"}


@dataclass(frozen=True)
class Frame:
    keys: tuple[int, ...]
    deleted: int = 0
    denied: int = 0
    backup: int = -1
    job: int = 0                 # not started, running, complete, failed, aborted
    validation: int = 0          # absent, running, passed, failed


@dataclass(frozen=True, order=True)
class Event:
    kind: int
    target: int
    earliest: int
    latest: int
    expected: int = -1


@dataclass(frozen=True)
class World:
    frame: Frame
    attacks_left: int
    actors: int
    pending: tuple[Event, ...]
    history: tuple[tuple[int, Frame], ...]


class _JointReference:
    """Separate numeric state model, explicit graph and backward fixed table."""

    def __init__(self, snapshot, contract, bounds):
        _require(isinstance(snapshot, dict) and isinstance(contract, dict) and isinstance(bounds, dict), "Mappings required")
        _require(isinstance(contract.get("destination"), dict) and isinstance(contract.get("validation"), dict), "Destination and validation mappings required")
        timeout, state_limit = bounds.get("timeout_seconds", 60), bounds.get("max_states", 20000)
        _require(type(timeout) in {int, float} and isfinite(timeout) and timeout > 0
                 and type(state_limit) is int and state_limit > 0, "Finite positive state/time limits required")
        rpo = contract.get("rpo_minutes")
        _require(type(rpo) in {int, float} and isfinite(rpo) and rpo >= 0, "Finite nonnegative RPO required")
        _require(not contract.get("required_operations") and not contract.get("independent_recovery_principal_arn"),
                 "Additional preservation operations and initial recovery actors are excluded")
        _require(not snapshot.get("gaps"), "Closed complete inventory required")
        resources = snapshot.get("resources")
        principals = snapshot.get("principals")
        _require(isinstance(resources, list) and all(isinstance(r, dict) for r in resources), "Resource mappings required")
        _require(isinstance(principals, list) and all(isinstance(p, dict) for p in principals), "Principal mappings required")
        _require(all(isinstance(r.get("id"), str) for r in resources), "String resource identifiers required")
        _require(len({r["id"] for r in resources}) == len(resources), "Unique resources required")
        selected = contract.get("backup_ids")
        _require(isinstance(selected, list) and 1 <= len(selected) <= 2 and all(isinstance(s, str) for s in selected)
                 and len(set(selected)) == len(selected),
                 "One or two unique selected alternatives required")
        by_id = {r["id"]: r for r in resources}
        self.backups = tuple(sorted(selected))
        relations = snapshot.get("relationships")
        _require(isinstance(relations, list) and all(isinstance(r, dict) for r in relations), "Relationship mappings required")
        _require(all(all(isinstance(r.get(k), str) for k in ("source", "target", "kind")) for r in relations),
                 "String relationships required")
        relation_set = {(r["source"], r["target"], r["kind"]) for r in relations}
        self.roles = [contract.get("compromised_principal_arn"), contract.get("recovery_principal_arn"),
                      contract.get("destination", {}).get("restore_role_arn")]
        _require(all(isinstance(role, str) for role in self.roles), "String required role ARNs required")
        account = snapshot.get("account_id")
        _require(isinstance(account, str) and len(account) == 12 and account.isdigit(), "Single account required")
        _require(all(isinstance(p.get("arn"), str) for p in principals), "String principal ARNs required")
        principal_map = {p["arn"]: p for p in principals}
        _require(len(principal_map) == len(principals) and all(role in principal_map for role in self.roles), "Unique required principals missing")
        extras = set(principal_map) - set(self.roles)
        _require(len(principals) in {3, 4} and len(extras) == len(principals) - 3, "Exactly three roles and at most one helper required")
        if extras:
            self.roles.append(next(iter(extras)))
        _require(len(set(self.roles)) == len(self.roles) and all(role.startswith(f"arn:aws:iam::{account}:role/") for role in self.roles),
                 "Distinct same-account role ARNs required")
        self.policies = []
        for role in self.roles:
            p = principal_map[role]
            _require(p.get("account_id") == account and not any(str(k).startswith("_") for k in p), "Canonical same-account principal required")
            coverage = p.get("coverage", {})
            _require(isinstance(coverage, dict), "Principal coverage must be a mapping")
            _require(all(coverage.get(k) is True for k in ("identity_policies_complete", "boundary_complete", "trust_complete")),
                     "Complete principal policy/trust coverage required")
            _require(all(coverage.get(k) in {"absent", "not_applicable"} for k in ("session_policies", "scp", "rcp")),
                     "Session and organization policy layers must be absent")
            _require(not p.get("session_policies") and p.get("permissions_boundary") is None and not p.get("request_context"),
                     "Session policy, boundary and request contexts are excluded")
            docs = p.get("identity_policies")
            _require(isinstance(docs, list), "Explicit identity policy collection required")
            for doc in docs:
                _statements(doc)
            self.policies.append(docs)
        for role in self.roles[:2]:
            _require(not _statements(principal_map[role].get("trust_policy"), principals=True), "Initial attacker/responder assumption paths excluded")
        self.helper_trusted = False
        if len(self.roles) == 4:
            trust = _statements(principal_map[self.roles[3]].get("trust_policy"), principals=True)
            _require(len(trust) == 1 and trust[0].get("Principal") == {"AWS": self.roles[1]}
                     and trust[0].get("Action") == "sts:AssumeRole" and trust[0].get("Resource", "*") in {"*", self.roles[3]},
                     "Helper must trust only the initially available responder directly")
            self.helper_trusted = trust[0]["Effect"] == "Allow"
        _require(isinstance(contract.get("workload_id"), str), "String workload identifier required")
        targets = (*self.roles, *by_id, *(r.get("properties", {}).get("arn") for r in resources
                    if isinstance(r.get("properties"), dict) and isinstance(r["properties"].get("arn"), str)),
                   contract["workload_id"], "*")
        omitted = ("kms:PutKeyPolicy", "iam:UpdateAssumeRolePolicy", "iam:DeleteRolePermissionsBoundary",
                   "backup:DeleteBackupVaultLockConfiguration", "ec2:DeleteSnapshot")
        # Refuse actual source authority before a sanitized structural slice
        # is even built. A wildcard grant must not hide an omitted mutation.
        for actor, docs in enumerate(self.policies):
            _require(not any(_decision(docs, op, target) for op, target in product(omitted, targets)), "Unmodeled mutation authority")
            for target in self.roles:
                permitted_assumption = actor == 1 and len(self.roles) == 4 and target == self.roles[3]
                _require(permitted_assumption or not _decision(docs, "sts:AssumeRole", target), "Only responder-to-helper role acquisition is supported")
            allowed_targets = {1, 2} if actor == 0 else {0} if actor == 1 else set()
            _require(not any(index not in allowed_targets and _decision(docs, "iam:PutRolePolicy", role)
                             for index, role in enumerate(self.roles)), "Unmodeled role-deny target authority")
        keys, vaults, structural = [], [], []
        expected_relations = set()
        for backup in self.backups:
            _require(backup in by_id and by_id[backup].get("type") == "recovery_point", "Selected EBS recovery point required")
            key = [target for source, target, kind in relation_set if source == backup and kind == "encrypted_by"]
            vault = [target for source, target, kind in relation_set if source == backup and kind == "stored_in"]
            _require(len(key) == len(vault) == 1 and key[0] in by_id and vault[0] in by_id, "Exactly one observed key/vault per alternative required")
            keys.append(key[0]); vaults.append(vault[0])
            key_properties = by_id[key[0]].get("properties")
            _require(isinstance(key_properties, dict) and isinstance(key_properties.get("state"), str)
                     and key_properties["state"] in KEY_NAMES, "Canonical known numeric key-state source required")
            wanted = {(contract.get("workload_id"), backup, "backed_up_by"), (backup, key[0], "encrypted_by"), (backup, vault[0], "stored_in")}
            expected_relations |= wanted
            # All real principal documents were checked above. Structural
            # projection intentionally removes policies, never evaluates them.
            projected = deepcopy(snapshot)
            projected["resources"] = [deepcopy(by_id[r]) for r in (contract.get("workload_id"), key[0], vault[0], backup) if r in by_id]
            projected["principals"] = [deepcopy(principal_map[role]) for role in self.roles[:3]]
            for p in projected["principals"]:
                p["identity_policies"] = [{"Statement": []}]
            projected["relationships"] = [{"source": s, "target": t, "kind": k} for s, t, k in sorted(wanted)]
            selected_contract = deepcopy(contract)
            selected_contract["backup_ids"] = [backup]
            ref = _Reference(projected, selected_contract, bounds)
            _require(ref.lock_mode in {"none", "immutable"}, "Removable vault locks excluded")
            structural.append(ref)
        _require(len(set(keys)) == len(keys), "Distinct per-alternative keys required; shared key dependency excluded")
        expected_resources = {contract.get("workload_id"), *keys, *vaults, *self.backups}
        _require(set(by_id) == expected_resources and relation_set == expected_relations
                 and len(relations) == len(relation_set), "Additional resources/relationships excluded")
        self.keys, self.vaults = tuple(keys), tuple(vaults)
        self.unlocked = tuple(ref.lock_mode == "none" for ref in structural)
        self.backup_arns = tuple(ref.backup_arn for ref in structural)
        self.fresh = tuple(ref.fresh for ref in structural)
        self.destination_ok = structural[0].destination_ok
        self.service_trust = structural[0].service_trust
        self.workload = contract["workload_id"]
        self.initial_keys = tuple(ref.initial[0] for ref in structural)
        self.response_limit, self.attack_limit = structural[0].recovery_depth, structural[0].attack_depth
        self.limit, self.time_limit = structural[0].limit, structural[0].deadline
        profile = bounds.get("containment_timing")
        required = {"tick_seconds", "horizon_ticks", "operation_delays", "observation_lag_ticks", "observation_fields",
                    "initial_attacker_role_arns", "sessions_complete", "assumptions_reference", "max_belief_states", "recovery"}
        _require(isinstance(profile, dict) and set(profile) == required, "Explicit complete joint timing profile required")
        _require(type(profile["tick_seconds"]) in {int, float} and isfinite(profile["tick_seconds"]) and 0 < profile["tick_seconds"] <= 86400,
                 "Finite positive tick duration required")
        self.horizon, self.lag, self.belief_limit = profile["horizon_ticks"], profile["observation_lag_ticks"], profile["max_belief_states"]
        _require(type(self.horizon) is int and 1 <= self.horizon <= 12 and type(self.lag) is int and 0 <= self.lag <= 2,
                 "Joint reference horizon/lag outside range")
        _require(type(self.belief_limit) is int and 1 <= self.belief_limit <= 10000, "Bounded belief width required")
        _require(profile["initial_attacker_role_arns"] == [self.roles[0]] and profile["sessions_complete"] is True,
                 "Exactly one complete initially acquired attacker role required")
        _require(isinstance(profile["assumptions_reference"], str) and profile["assumptions_reference"].strip(), "Containment assumptions required")
        self.containment_fields = self.fields(profile["observation_fields"], PHYSICAL_FIELDS)
        self.containment_delays = self.delays(profile["operation_delays"], CONTAINMENT_OPERATIONS)
        recovery = profile["recovery"]
        needed = {"deadline_ticks", "sessions_valid_through_tick", "operation_delays", "observation_fields",
                  "restore_outcomes", "validation_outcomes", "assumptions_reference"}
        _require(isinstance(recovery, dict) and set(recovery) == needed, "Explicit complete recovery profile required")
        self.deadline, self.sessions_valid = recovery["deadline_ticks"], recovery["sessions_valid_through_tick"]
        _require(type(self.deadline) is int and 1 <= self.deadline <= 16 and type(self.sessions_valid) is int and 0 <= self.sessions_valid <= 64,
                 "Joint reference deadline/session validity outside range")
        self.recovery_fields = self.fields(recovery["observation_fields"], RECOVERY_FIELDS)
        self.recovery_delays = self.delays(recovery["operation_delays"], RECOVERY_OPERATIONS)
        self.restore_outcomes = self.outcomes(recovery["restore_outcomes"], {"COMPLETED": 2, "FAILED": 3, "ABORTED": 4})
        self.validation_outcomes = self.outcomes(recovery["validation_outcomes"], {"passed": 2, "failed": 3})
        _require(isinstance(recovery["assumptions_reference"], str) and recovery["assumptions_reference"].strip(), "Recovery assumptions required")
        self.examined = self.beliefs = self.branches = self.observation_branches = 0
        self.max_width = 1
        self.repair_cache = {}
        self.containment_cache = {}
        self.graph, self.phase_entries, self.results = {}, [], {}
        initial = Frame(self.initial_keys)
        root_world = World(initial, self.attack_limit, 1 << 1, (), ((0, initial),))
        self.root = (0, self.response_limit, 0, frozenset({root_world}), (0, self.projection(initial, self.containment_fields)))

    @staticmethod
    def fields(values, allowed):
        _require(isinstance(values, list) and values and all(isinstance(v, str) for v in values)
                 and len(values) == len(set(values)) and all(v in allowed for v in values),
                 "Known unique nonempty observation fields required")
        return tuple(sorted(values))

    @staticmethod
    def delays(values, allowed):
        _require(isinstance(values, dict) and set(values) <= set(allowed), "Unknown effect-delay operation")
        result = {}
        for op, interval in values.items():
            _require(isinstance(interval, dict) and set(interval) == {"min_ticks", "max_ticks"}, "Explicit min/max delay required")
            lo, hi = interval["min_ticks"], interval["max_ticks"]
            _require(type(lo) is int and type(hi) is int and 0 <= lo <= hi <= 4, "Ordered bounded integer delay required")
            result[op] = (lo, hi)
        return result

    @staticmethod
    def outcomes(values, allowed):
        _require(isinstance(values, list) and values and all(isinstance(v, str) for v in values)
                 and len(set(values)) == len(values) and all(v in allowed for v in values),
                 "Known unique nonempty outcomes required")
        return tuple(allowed[v] for v in values)

    def check(self):
        self.examined += 1
        if self.examined > self.limit or monotonic() > self.time_limit:
            raise TimeoutError("Independent joint state/time limit reached")

    def allowed(self, frame, actor, operation, resource):
        return not frame.denied & (1 << actor) and _decision(self.policies[actor], operation, resource)

    def can_assume(self, frame, actor):
        return (actor == 1 and len(self.roles) == 4 and self.helper_trusted and not frame.denied & (1 << 3)
                and self.allowed(frame, actor, "sts:AssumeRole", self.roles[3]))

    def runtime_ok(self, frame, alternative):
        return (not frame.deleted & (1 << alternative) and frame.keys[alternative] == 0 and self.fresh[alternative]
                and self.destination_ok and self.service_trust
                and self.allowed(frame, 2, "ec2:CreateVolume", "*")
                and self.allowed(frame, 2, "kms:Decrypt", self.keys[alternative]))

    def submit_ok(self, frame, actors, alternative):
        return self.runtime_ok(frame, alternative) and any(
            actors & (1 << actor) and self.allowed(frame, actor, "backup:StartRestoreJob", self.backup_arns[alternative])
            and self.allowed(frame, actor, "iam:PassRole", self.roles[2]) for actor in (1, 3) if actor < len(self.roles))

    def repairable(self, frame):
        """Pointwise independent repair/acquisition BFS; full job costs three."""
        physical = replace(frame, backup=-1, job=0, validation=0)
        if physical in self.repair_cache:
            return self.repair_cache[physical]
        queue = deque([(physical, 1 << 1, 0)])
        seen = {(physical, 1 << 1)}
        while queue:
            state, actors, used = queue.popleft()
            self.check()
            if used + 3 <= self.response_limit and any(self.submit_ok(state, actors, alt) for alt in range(len(self.backups))):
                self.repair_cache[physical] = True
                return True
            if used + 3 >= self.response_limit:
                continue
            next_states = []
            for actor in (1, 3):
                if actor >= len(self.roles) or not actors & (1 << actor) or state.denied & (1 << actor):
                    continue
                if not actors & (1 << 3) and self.can_assume(state, actor):
                    next_states.append((state, actors | (1 << 3)))
                for key, value in enumerate(state.keys):
                    op = "kms:CancelKeyDeletion" if value == 2 else "kms:EnableKey" if value == 1 else None
                    if op and self.allowed(state, actor, op, self.keys[key]):
                        keys = list(state.keys); keys[key] = value - 1
                        next_states.append((replace(state, keys=tuple(keys)), actors))
            for token in next_states:
                if token not in seen:
                    seen.add(token); queue.append((*token, used + 1))
        self.repair_cache[physical] = False
        return False

    def attack_states(self, frame):
        result = []
        for key, value in enumerate(frame.keys):
            for operation, target in (("kms:DisableKey", 1), ("kms:ScheduleKeyDeletion", 2)):
                executable = value == 0 if target == 1 else value in (0, 1)
                if executable and self.allowed(frame, 0, operation, self.keys[key]):
                    keys = list(frame.keys); keys[key] = target
                    result.append(replace(frame, keys=tuple(keys)))
            if (not frame.deleted & (1 << key) and self.unlocked[key]
                    and self.allowed(frame, 0, "backup:DeleteRecoveryPoint", self.backup_arns[key])):
                result.append(replace(frame, deleted=frame.deleted | (1 << key)))
        for actor in (1, 2):
            if not frame.denied & (1 << actor) and self.allowed(frame, 0, "iam:PutRolePolicy", self.roles[actor]):
                result.append(replace(frame, denied=frame.denied | (1 << actor)))
        return result

    def durable_containment(self, frame):
        """Recovery must not make a temporarily disabled attacker able to act.

        Project every Disabled/PendingDeletion key to Enabled, keeping Deleted
        irreversible. This is deliberately conservative even for an unselected
        key or missing repair permission. No new policy/role state is invented.
        """
        physical = replace(frame, backup=-1, job=0, validation=0)
        if physical in self.containment_cache:
            return self.containment_cache[physical]
        if physical.denied & 1:
            self.containment_cache[physical] = True
            return True
        self.check()
        projected = replace(physical, keys=tuple(0 if key in (1, 2) else key for key in physical.keys))
        answer = not self.attack_states(physical) and not self.attack_states(projected)
        self.containment_cache[physical] = answer
        return answer

    def contained(self, belief):
        return all(not world.pending and self.durable_containment(world.frame) for world in belief)

    def projection(self, frame, fields):
        values = {"keys": tuple(sorted((identity, KEY_NAMES[value]) for identity, value in zip(self.keys, frame.keys))),
                  "deleted": tuple(backup for alt, backup in enumerate(self.backups) if frame.deleted & (1 << alt)),
                  "unlocked": (), "denied_roles": tuple(sorted(role for actor, role in enumerate(self.roles) if frame.denied & (1 << actor))),
                  "denied_keys": (), "attacker_roles": (self.roles[0],), "changed_trust": (), "removed_boundaries": (),
                  "restore_jobs": (self.backups[frame.backup] if frame.backup >= 0 else "", ("NOT_STARTED", "RUNNING", "COMPLETED", "FAILED", "ABORTED")[frame.job]),
                  "application_validation": (("not_started", "running", "passed", "failed")[frame.validation],)}
        return tuple((field, values[field]) for field in fields)

    def actions(self, phase, belief):
        proposed = set()
        if phase == 0:
            for world in belief:
                frame = world.frame
                if not frame.denied & 1 and self.allowed(frame, 1, "iam:PutRolePolicy", self.roles[0]):
                    proposed.add((1, DENY, 0))
                for key, value in enumerate(frame.keys):
                    kind = CANCEL if value == 2 else ENABLE if value == 1 else None
                    if kind and self.allowed(frame, 1, EVENT_OPERATIONS[kind], self.keys[key]):
                        proposed.add((1, kind, key))
            return [None, *sorted(action for action in proposed if all(self.uniform(world, action, phase) for world in belief))]
        if any(world.pending for world in belief):
            return [None]
        common = (1 << len(self.roles)) - 1
        for world in belief:
            common &= world.actors & ~world.frame.denied
        for actor in (1, 3):
            if not common & (1 << actor):
                continue
            if all(not world.actors & (1 << 3) and self.can_assume(world.frame, actor) for world in belief):
                proposed.add((actor, ASSUME, 3))
            for key in range(len(self.keys)):
                states = {world.frame.keys[key] for world in belief}
                kind = CANCEL if states == {2} else ENABLE if states == {1} else None
                if kind and all(self.allowed(world.frame, actor, EVENT_OPERATIONS[kind], self.keys[key]) for world in belief):
                    proposed.add((actor, kind, key))
            if all(world.frame.job == 0 for world in belief):
                for alt in range(len(self.backups)):
                    if all(self.submit_ok(world.frame, 1 << actor, alt) for world in belief):
                        proposed.add((actor, START, alt))
            if all(world.frame.job == 2 and world.frame.validation == 0 for world in belief):
                proposed.add((actor, VALIDATE, 0))
        return [None, *sorted(proposed)]

    def uniform(self, world, action, phase):
        actor, kind, target = action
        resource = self.roles[0] if kind == DENY else self.keys[target]
        blocked = any((event.kind == DENY) == (kind == DENY) and event.target == target for event in world.pending)
        expected = 2 if kind == CANCEL else 1 if kind == ENABLE else None
        return (not blocked and (expected is None or world.frame.keys[target] == expected)
                and self.allowed(world.frame, actor, EVENT_OPERATIONS[kind], resource))

    def effect(self, world, event, tick, phase):
        self.check(); self.branches += 1
        frame = world.frame
        if event.kind == DENY:
            return {replace(world, frame=replace(frame, denied=frame.denied | 1))}, False
        if event.kind in (CANCEL, ENABLE):
            keys = list(frame.keys)
            if keys[event.target] == event.expected:
                keys[event.target] = 1 if event.kind == CANCEL else 0
            return {replace(world, frame=replace(frame, keys=tuple(keys)))}, False
        if event.kind == ASSUME:
            return {replace(world, actors=world.actors | (1 << event.target))}, False
        if event.kind == START:
            running = replace(world, frame=replace(frame, backup=event.target, job=1))
            delay = self.recovery_delays.get(EVENT_OPERATIONS[COMPLETE])
            if delay is None:
                return set(), True
            pending = Event(COMPLETE, event.target, tick + delay[0], tick + delay[1])
            return self.enqueue(running, pending, tick, phase)
        if event.kind == COMPLETE:
            outcomes = self.restore_outcomes if self.runtime_ok(frame, event.target) else (3,)
            return {replace(world, frame=replace(frame, job=value)) for value in outcomes}, False
        return {replace(world, frame=replace(frame, validation=value)) for value in self.validation_outcomes}, False

    def enqueue(self, world, event, tick, phase):
        result, unknown = set(), False
        if tick >= event.earliest:
            immediate, unknown = self.effect(world, event, tick, phase)
            result.update(immediate)
        if tick < event.latest:
            result.add(replace(world, pending=tuple(sorted((*world.pending, event)))))
        return result, unknown

    def deliver(self, world, tick, phase):
        result = set(); bad = unknown = False
        choices = [tuple(choice for choice, allowed in ((False, tick < event.latest), (True, tick >= event.earliest)) if allowed)
                   for event in world.pending]
        for selected in product(*choices):
            arrived = tuple(event for event, yes in zip(world.pending, selected) if yes)
            kept = tuple(event for event, yes in zip(world.pending, selected) if not yes)
            for order in permutations(arrived):
                current = {replace(world, pending=kept)}
                for event in order:
                    following = set()
                    for branch in current:
                        children, uncertain = self.effect(branch, event, tick, phase)
                        unknown |= uncertain
                        for child in children:
                            if phase == 0 and not self.repairable(child.frame):
                                bad = True
                            else:
                                following.add(child)
                    current = following
                result.update(current)
        return result, bad, unknown

    def transition(self, token, action):
        elapsed, responses, phase, belief, _ = token
        delays = self.containment_delays if phase == 0 else self.recovery_delays
        if action and (EVENT_OPERATIONS[action[1]] not in delays or action[1] == START and EVENT_OPERATIONS[COMPLETE] not in delays):
            return None, frozenset()
        possible = set(); bad = unknown = False
        for world in belief:
            issued = {world}
            if action:
                _, kind, target = action
                lo, hi = delays[EVENT_OPERATIONS[kind]]
                event = Event(kind, target, elapsed + lo, elapsed + hi,
                              world.frame.keys[target] if kind in (CANCEL, ENABLE) else -1)
                submitted = replace(world, frame=replace(world.frame, validation=1)) if kind == VALIDATE else world
                issued, uncertain = self.enqueue(submitted, event, elapsed, phase)
                unknown |= uncertain
            for accepted in issued:
                if phase == 0 and not self.repairable(accepted.frame):
                    bad = True; continue
                attacked = {accepted}
                if phase == 0 and accepted.attacks_left:
                    attacked.update(replace(accepted, frame=frame, attacks_left=accepted.attacks_left - 1)
                                    for frame in self.attack_states(accepted.frame))
                for branch in attacked:
                    if phase == 0 and not self.repairable(branch.frame):
                        bad = True; continue
                    delivered, lost, uncertain = self.deliver(branch, elapsed + 1, phase)
                    bad |= lost; unknown |= uncertain
                    possible.update(delivered)
        if phase == 1:
            if any(world.frame.job in (3, 4) or world.frame.validation == 3 for world in possible):
                bad = True
            # Known adversarial loss precedes unknown read permission/lifetime.
            if bad:
                return True, frozenset()
            if elapsed + 1 > self.sessions_valid:
                return None, frozenset()
            if any(world.frame.job != 0 for world in possible):
                common = (1 << len(self.roles)) - 1
                for world in possible:
                    common &= world.actors & ~world.frame.denied
                if not any(common & (1 << actor) and all(self.allowed(world.frame, actor, "backup:DescribeRestoreJob", "*")
                                                       for world in possible) for actor in (1, 3) if actor < len(self.roles)):
                    return None, frozenset()
        groups = {}
        fields = self.containment_fields if phase == 0 else self.recovery_fields
        for world in possible:
            tick = elapsed + 1
            history = tuple((t, frame) for t, frame in (*world.history, (tick, world.frame)) if t >= tick - self.lag)
            world = replace(world, history=history)
            for timestamp, frame in history:
                observation = timestamp, self.projection(frame, fields)
                groups.setdefault(observation, set()).add(world)
        children = set()
        for observation, worlds in groups.items():
            self.observation_branches += 1
            if len(worlds) > self.belief_limit:
                raise TimeoutError("Independent joint belief-width limit reached")
            self.max_width = max(self.max_width, len(worlds))
            children.add((elapsed + 1, responses - int(action is not None), phase, frozenset(worlds), observation))
        return True if bad else None if unknown else False, frozenset(children)

    def terminal_recovery(self, token):
        elapsed, _, _, belief, observation = token
        visible = dict(observation[1])
        job = visible.get("restore_jobs", ("", ""))
        return (elapsed <= self.deadline and visible.get("application_validation") == ("passed",) and job[1] == "COMPLETED"
                and all(world.frame.job == 2 and world.frame.validation == 2 and not world.pending
                        and self.backups[world.frame.backup] == job[0] for world in belief))

    def solve(self):
        queue = deque([self.root]); scheduled = {self.root}; terminals = {}
        while queue:
            token = queue.popleft(); self.check(); self.beliefs += 1
            elapsed, responses, phase, belief, observation = token
            if phase == 0 and not all(self.repairable(world.frame) for world in belief):
                terminals[token] = False; continue
            if phase == 0 and self.contained(belief):
                # No tick/action/observation reset and no new physical facts.
                child = elapsed, responses, 1, belief, observation
                self.phase_entries.append((token, child))
                self.graph[token] = [("enter_recovery", False, frozenset({child}))]
                if child not in scheduled:
                    scheduled.add(child); queue.append(child)
                continue
            if phase == 1:
                if self.terminal_recovery(token):
                    terminals[token] = True; continue
                if any(world.frame.job in (3, 4) or world.frame.validation == 3 for world in belief):
                    terminals[token] = False; continue
                if not {"restore_jobs", "application_validation"} <= set(self.recovery_fields) or elapsed > self.sessions_valid:
                    terminals[token] = None; continue
            deadline = self.horizon if phase == 0 else self.deadline
            if elapsed >= deadline:
                terminals[token] = False; continue
            edges = []
            for action in self.actions(phase, belief) if responses else [None]:
                bad, children = self.transition(token, action)
                edges.append((action, bad, children))
                for child in children:
                    if child not in scheduled:
                        scheduled.add(child); queue.append(child)
            self.graph[token] = edges
        results = dict(terminals)
        # Phase transition keeps its time but goes from 0 to 1. Recovery at
        # that tick is therefore tabulated first; all other edges increase time.
        for token in sorted(self.graph, key=lambda t: (t[0], t[2]), reverse=True):
            win = uncertain = False
            for _, bad, children in self.graph[token]:
                if bad is True or any(results[child] is False for child in children):
                    continue
                if bad is False and children and all(results[child] is True for child in children):
                    win = True
                elif bad is None or any(results[child] is None for child in children):
                    uncertain = True
            results[token] = True if win else None if uncertain else False
        self.results = results
        return LABELS[results[self.root]]


def joint_recovery_reference_analyze(snapshot, contract, bounds=None):
    """Return a computed finite label or explicit unsupported/limited unknown."""
    started = monotonic()
    result = {"reference_version": JOINT_REFERENCE_VERSION, "fragment": JOINT_FRAGMENT,
              "supported": False, "complete": False, "model_status": "unknown",
              "live_cloud_verified": False, "provider_conformance_verified": False,
              "recovery_strategy_verified": False, "overall_restore_deadline_verified": False,
              "model_recovery_strategy_verified": False, "model_overall_restore_deadline_verified": False}
    model = None
    try:
        model = _JointReference(snapshot, contract, bounds or {})
        result["supported"] = True
        result["model_status"] = model.solve()
        result["complete"] = True
        won = result["model_status"] == "winning_within_model"
        result.update(model_recovery_strategy_verified=won, model_overall_restore_deadline_verified=won)
    except (UnsupportedFragment, TimeoutError) as exc:
        result["reason"] = str(exc)
    if model:
        entries = model.phase_entries
        result.update(examined_states=model.examined, belief_states=model.beliefs, transition_branches=model.branches,
                      observation_branches=model.observation_branches, maximum_belief_width=model.max_width,
                      phase_entry_count=len(entries), phase_entry_ticks=sorted({entry[0][0] for entry in entries}),
                      phase_entries_preserve_tick_budget_belief_observation=all(a[:2] == b[:2] and a[3:] == b[3:] for a, b in entries),
                      alternatives=len(model.backups), recovery_helper=len(model.roles) == 4)
    result["duration_seconds"] = round(monotonic() - started, 6)
    return result


def _joint_fixture(alternatives=1, helper=False):
    snapshot, contract, bounds = _generated_fixture()
    attacker, recovery, restore = (principal["arn"] for principal in snapshot["principals"])
    key = snapshot["resources"][1]["id"]
    snapshot["principals"][1]["identity_policies"][0]["Statement"].extend([
        {"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": attacker},
        {"Effect": "Allow", "Action": "backup:DescribeRestoreJob", "Resource": "*"}])
    if alternatives == 2:
        second_key = deepcopy(snapshot["resources"][1]); second_key["id"] = key[:-1] + "6"
        second_backup = deepcopy(snapshot["resources"][3])
        second_backup["id"] = second_backup["id"][:-1] + "2"
        second_backup["properties"]["arn"] = second_backup["properties"]["arn"][:-1] + "2"
        snapshot["resources"].extend([second_key, second_backup])
        contract["backup_ids"].append(second_backup["id"])
        snapshot["relationships"].extend([
            {"source": contract["workload_id"], "target": second_backup["id"], "kind": "backed_up_by"},
            {"source": second_backup["id"], "target": second_key["id"], "kind": "encrypted_by"},
            {"source": second_backup["id"], "target": snapshot["resources"][2]["id"], "kind": "stored_in"}])
    if helper:
        helper_role = recovery.rsplit("/", 1)[0] + "/ModelHelper"
        helper_principal = deepcopy(snapshot["principals"][1])
        helper_principal["arn"] = helper_role
        helper_principal["identity_policies"] = [{"Statement": [{"Effect": "Allow", "Action":
            ["backup:StartRestoreJob", "iam:PassRole", "kms:EnableKey", "kms:CancelKeyDeletion", "backup:DescribeRestoreJob"], "Resource": "*"}]}]
        helper_principal["trust_policy"] = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": recovery}}]}
        snapshot["principals"].append(helper_principal)
        snapshot["principals"][1]["identity_policies"] = [{"Statement": [
            {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": helper_role},
            {"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": attacker},
            {"Effect": "Allow", "Action": "backup:DescribeRestoreJob", "Resource": "*"}]}]
    bounds.update(attack_depth=1, recovery_depth=8, max_states=1000000, timeout_seconds=30)
    zero = {"min_ticks": 0, "max_ticks": 0}
    bounds["containment_timing"] = {
        "tick_seconds": 1.0, "horizon_ticks": 3, "operation_delays": {op: deepcopy(zero) for op in CONTAINMENT_OPERATIONS},
        "observation_lag_ticks": 0, "observation_fields": ["keys", "deleted", "denied_roles"],
        "initial_attacker_role_arns": [attacker], "sessions_complete": True,
        "assumptions_reference": "Generated joint finite-model assumptions; not AWS measurements", "max_belief_states": 10000,
        "recovery": {"deadline_ticks": 8, "sessions_valid_through_tick": 64,
            "operation_delays": {op: deepcopy(zero) for op in RECOVERY_OPERATIONS},
            "observation_fields": ["keys", "deleted", "denied_roles", "restore_jobs", "application_validation"],
            "restore_outcomes": ["COMPLETED"], "validation_outcomes": ["passed"],
            "assumptions_reference": "Generated serial recovery assumptions; not a provider guarantee"}}
    return snapshot, contract, bounds


def generated_joint_recovery_cases():
    """Deterministic matrix; labels follow retained elementary timing arguments."""
    def case(identity, family, alternatives=1, helper=False, expected="winning_within_model", reason="", mutate=None):
        snapshot, contract, bounds = _joint_fixture(alternatives, helper)
        if mutate:
            mutate(snapshot, contract, bounds)
        return {"id": identity, "family": family, "input_kind": "generated_model_test", "snapshot": snapshot,
                "contract": contract, "bounds": bounds, "hand_checked_model_status": expected, "hand_checked_reason": reason}

    def keys(snapshot):
        return [r for r in snapshot["resources"] if r["type"] == "kms_key"]

    def attack(snapshot, operation, target="*"):
        snapshot["principals"][0]["identity_policies"] = [{"Statement": [{"Effect": "Allow", "Action": operation, "Resource": target}]}]

    def delay(bounds, phase, operation, lo, hi):
        profile = bounds["containment_timing"]
        if phase == "recovery":
            profile = profile["recovery"]
        profile["operation_delays"][operation] = {"min_ticks": lo, "max_ticks": hi}

    # Independently count the serial requests. Each request needs at least a
    # tick before its next request, including zero-effect-time requests. The
    # pointwise preservation guard separately includes three restore steps.
    for alternatives, helper, state in product((1, 2), (False, True), KEY_NAMES[:3]):
        repairs = KEY_NAMES.index(state)
        needed = 2 + repairs + int(helper)
        for deadline in (needed - 1, needed, needed + 1):
            def mutate(s, c, b, state=state, deadline=deadline):
                for resource in keys(s):
                    resource["properties"]["state"] = state
                b["containment_timing"]["recovery"]["deadline_ticks"] = deadline
            yield case(f"serial-a{alternatives}-helper{int(helper)}-{state.lower()}-deadline{deadline}", "serial_acquisition_and_repair", alternatives, helper,
                       expected="winning_within_model" if deadline >= needed else "no_winning_strategy",
                       reason=f"Attacker is already harmless. Selected key needs {repairs} serial repairs; helper acquisition costs {int(helper)} request; start and validation cost two ticks. Worst completion tick {needed}.", mutate=mutate)
    for helper, state in product((False, True), KEY_NAMES[:3]):
        repairs = KEY_NAMES.index(state)
        required = 3 + repairs + int(helper)
        for depth in (required - 1, required, required + 1):
            def mutate(s, c, b, state=state, depth=depth):
                keys(s)[0]["properties"]["state"] = state
                b["recovery_depth"] = depth
            yield case(f"budget-helper{int(helper)}-{state.lower()}-depth{depth}", "pointwise_full_recovery_budget", helper=helper,
                       expected="winning_within_model" if depth >= required else "no_winning_strategy",
                       reason=f"Pointwise repair/acquire plus complete start/completion/validate requires {required} actions; timed workflow uses one fewer because completion is autonomous.", mutate=mutate)
    for state, deny_delay in product(("Enabled", "Disabled", "PendingDeletion"), (0, 1, 2)):
        repairs = KEY_NAMES.index(state)
        needed = max(1, deny_delay) + repairs + 2
        for deadline in (needed - 1, needed):
            def mutate(s, c, b, state=state, deny_delay=deny_delay, deadline=deadline):
                keys(s)[0]["properties"]["state"] = state
                attack(s, "iam:PutRolePolicy", c["destination"]["restore_role_arn"])
                # A nonzero deny delay lets attacker deny the service role
                # immediately, breaking the invariant irreversibly.
                delay(b, "containment", "iam:PutRolePolicy", deny_delay, deny_delay)
                b["containment_timing"]["recovery"]["deadline_ticks"] = deadline
            expected = "winning_within_model" if deny_delay == 0 and deadline >= needed else "no_winning_strategy"
            yield case(f"contain-service-race-{state.lower()}-delay{deny_delay}-deadline{deadline}", "irreversible_service_role_race",
                       expected=expected, reason="An effective zero-time deny precedes attacker; any later deny admits irreversible service-role denial. With immediate containment, one containment tick plus key repairs and two recovery ticks consume the absolute deadline.", mutate=mutate)
    for operation, repairs, containment_delay in product(("kms:DisableKey", "kms:ScheduleKeyDeletion"), (0, 1), (0, 1, 2)):
        attack_repairs = 1 if operation == "kms:DisableKey" else 2
        needed = max(1, containment_delay) + (attack_repairs if containment_delay else 0) + 2
        for deadline in (needed - 1, needed):
            def mutate(s, c, b, operation=operation, repairs=repairs, containment_delay=containment_delay, deadline=deadline):
                attack(s, operation, keys(s)[0]["id"])
                delay(b, "containment", "iam:PutRolePolicy", containment_delay, containment_delay)
                if not repairs:
                    for statement in s["principals"][1]["identity_policies"][0]["Statement"]:
                        if isinstance(statement["Action"], list):
                            statement["Action"] = [a for a in statement["Action"] if a not in ("kms:EnableKey", "kms:CancelKeyDeletion")]
                b["containment_timing"]["recovery"]["deadline_ticks"] = deadline
            won = deadline >= needed and (containment_delay == 0 or repairs == 1)
            yield case(f"key-race-{operation.split(':')[1].lower()}-repair{repairs}-deny{containment_delay}-deadline{deadline}", "key_repair_containment_race",
                       expected="winning_within_model" if won else "no_winning_strategy",
                       reason="Immediate deny prevents attack. Delayed deny admits one key attack; every such key remains repairable only with required repair permissions, then serial repairs plus restore/validate must fit original deadline.", mutate=mutate)
    for visible in (False, True):
        for deadline in (3, 4, 5):
            def mutate(s, c, b, visible=visible, deadline=deadline):
                attack(s, "backup:DeleteRecoveryPoint")
                s["resources"][2]["properties"].update(locked=False, lock_mode="none")
                delay(b, "containment", "iam:PutRolePolicy", 1, 1)
                b["containment_timing"]["observation_fields"] = ["denied_roles"]
                recovery = b["containment_timing"]["recovery"]
                recovery["observation_fields"] = ["restore_jobs", "application_validation"] + (["deleted"] if visible else [])
                recovery["deadline_ticks"] = deadline
            yield case(f"hidden-survivor-visible{int(visible)}-deadline{deadline}", "two_alternative_hidden_survivor", 2,
                       expected="winning_within_model" if visible and deadline >= 4 else "no_winning_strategy",
                       reason="At most one backup deleted before deny. Every physical world has a survivor; hidden deletion admits no common backup. Revealing deleted requires one recovery wait, then start/validate at ticks three/four.", mutate=mutate)
    for alternative in (0, 1):
        def mutate(s, c, b, alternative=alternative):
            ks = keys(s); ks[alternative]["properties"]["state"] = "Deleted"
            attack(s, "kms:DisableKey", ks[alternative]["id"])
        yield case(f"unusable-alternative-{alternative}", "alternative_specific_dependencies", 2,
                   reason="One selected alternative has a Deleted key and the attacker can only disable that unusable key; the other distinct key/backup remains directly restorable.", mutate=mutate)
    for state, operation, can_deny in product(("Disabled", "PendingDeletion"), ("kms:DisableKey", "kms:ScheduleKeyDeletion"), (False, True)):
        def mutate(s, c, b, state=state, operation=operation, can_deny=can_deny):
            keys(s)[0]["properties"]["state"] = state
            attack(s, operation, keys(s)[0]["id"])
            if not can_deny:
                s["principals"][1]["identity_policies"][0]["Statement"].pop(1)
        yield case(f"durable-{state.lower()}-{operation.split(':')[1].lower()}-deny{int(can_deny)}", "recovery_cannot_reopen_attacker_authority",
                   expected="winning_within_model" if can_deny else "no_winning_strategy",
                   reason="A currently nonexecutable key attack returns after repair. Effective attacker denial must precede recovery; temporary service-state quiescence is not durable containment.", mutate=mutate)
    for lag in (1, 2):
        for deadline in (lag + 2, lag + 3):
            def mutate(s, c, b, lag=lag, deadline=deadline):
                attack(s, "kms:DisableKey", keys(s)[0]["id"])
                b["containment_timing"]["observation_lag_ticks"] = lag
                b["containment_timing"]["recovery"]["deadline_ticks"] = deadline
            yield case(f"carried-observation-lag{lag}-deadline{deadline}", "stale_phase_handoff", expected="winning_within_model" if deadline >= lag + 3 else "no_winning_strategy",
                       reason=f"Immediate deny contains at tick one; start/validate finish at tick three, but adversary can show lag-{lag} history until tick {lag + 3}. Phase entry grants no new observation.", mutate=mutate)
    for outcomes in (("COMPLETED", "FAILED"), ("ABORTED",), ("FAILED",)):
        yield case("joint-restore-" + "-".join(outcomes).lower(), "universal_restore_outcomes", 2, True,
                   expected="no_winning_strategy", reason="Every selected job admits a declared failing/aborted adversarial outcome; choosing another alternative cannot evade a global outcome profile.",
                   mutate=lambda s, c, b, outcomes=outcomes: b["containment_timing"]["recovery"].update(restore_outcomes=list(outcomes)))
    yield case("joint-validation-passed-or-failed", "universal_validation_outcomes", 2, True, expected="no_winning_strategy",
               reason="A supplied failed application outcome defeats every finite choice.", mutate=lambda s, c, b: b["containment_timing"]["recovery"].update(validation_outcomes=["passed", "failed"]))
    yield case("joint-failure-before-missing-poll", "known_failure_before_unknown", 2, True, expected="no_winning_strategy",
               reason="Known restore failure defeats a job before an unknown poll route can mask it.", mutate=lambda s, c, b: (
                   b["containment_timing"]["recovery"].update(restore_outcomes=["FAILED"]),
                   s["principals"][1]["identity_policies"][0]["Statement"].pop(),
                   s["principals"][3]["identity_policies"][0]["Statement"][0]["Action"].remove("backup:DescribeRestoreJob")))
    for op in ("sts:AssumeRole", "kms:CancelKeyDeletion", "kms:EnableKey"):
        def mutate(s, c, b, op=op):
            keys(s)[0]["properties"]["state"] = "PendingDeletion"
            b["containment_timing"]["recovery"]["operation_delays"].pop(op)
        yield case("joint-missing-delay-" + op.replace(":", "-").lower(), "required_transition_refusal", helper=True, expected="unknown",
                   reason="A necessary acquisition/repair operation has no declared timing interval; waiting cannot establish its effect.", mutate=mutate)
    for expiry in (0, 1, 2, 3):
        yield case(f"joint-helper-expiry{expiry}", "acquired_credentials_lifetime", helper=True,
                   expected="unknown" if expiry < 3 else "winning_within_model",
                   reason="Helper acquisition, start and validation need three ticks; expiry before tick three is unmodeled, so unknown.",
                   mutate=lambda s, c, b, expiry=expiry: b["containment_timing"]["recovery"].update(sessions_valid_through_tick=expiry))
    # Interval uncertainty is genuine: pending arrival ages and available
    # credentials are hidden; a common next request must wait until every
    # branch permits it. The upper endpoint supplies a hand-countable bound.
    intervals = (
        ((0, 1), (0, 1), (0, 1), (0, 1), (0, 1), (0, 1)),
        ((1, 2), (0, 1), (1, 2), (0, 1), (1, 2), (0, 1)),
        ((0, 2), (1, 2), (0, 2), (0, 2), (0, 2), (0, 2)),
        ((2, 2), (2, 2), (2, 2), (1, 1), (1, 1), (1, 1)),
    )
    for alternatives, state, settings in product((1, 2), ("Disabled", "PendingDeletion"), intervals):
        acquire, cancel, enable, start, completion, validate = settings
        required = max(1, acquire[1]) + (max(1, cancel[1]) if state == "PendingDeletion" else 0) + max(1, enable[1]) + max(1, start[1] + completion[1]) + max(1, validate[1])
        label = "-".join(f"{lo}{hi}" for lo, hi in settings)
        for deadline in (required - 1, required):
            def mutate(s, c, b, settings=settings, state=state, deadline=deadline):
                for resource in keys(s):
                    resource["properties"]["state"] = state
                for operation, interval in zip(RECOVERY_OPERATIONS, settings):
                    delay(b, "recovery", operation, *interval)
                b["containment_timing"]["recovery"]["deadline_ticks"] = deadline
            yield case(f"interval-a{alternatives}-{state.lower()}-{label}-deadline{deadline}", "bounded_acquisition_repair_job_intervals", alternatives, True,
                       expected="winning_within_model" if deadline >= required else "no_winning_strategy",
                       reason=f"Worst interval endpoints plus serialized requests require observed validation by tick {required}; each zero-time request still advances one tick, while start/completion sum automatically.", mutate=mutate)
    for helper, states in product((False, True), (("Enabled", "Disabled"), ("PendingDeletion", "Enabled"),
                                                ("Deleted", "PendingDeletion"), ("Disabled", "PendingDeletion"),
                                                ("Deleted", "Deleted"))):
        possible = [KEY_NAMES.index(state) for state in states if state != "Deleted"]
        needed = 2 + min(possible, default=0) + int(helper)
        for deadline in (max(1, needed - 1), needed):
            def mutate(s, c, b, states=states, deadline=deadline):
                for resource, state in zip(keys(s), states):
                    resource["properties"]["state"] = state
                b["containment_timing"]["recovery"]["deadline_ticks"] = deadline
            yield case(f"mixed-keys-helper{int(helper)}-{'-'.join(states).lower()}-deadline{deadline}", "distinct_alternative_repair_costs", 2, helper,
                       expected="winning_within_model" if possible and deadline >= needed else "no_winning_strategy",
                       reason=f"Alternative keys have independent states; choose the surviving alternative with fewest repairs. Minimum serial completion is tick {needed} if any key survives; Deleted has no repair.", mutate=mutate)
    for operation, visible, deadline in product(("kms:DisableKey", "kms:ScheduleKeyDeletion"), (False, True), (3, 4, 5)):
        def mutate(s, c, b, operation=operation, visible=visible, deadline=deadline):
            attack(s, operation)
            delay(b, "containment", "iam:PutRolePolicy", 1, 1)
            b["containment_timing"]["observation_fields"] = ["denied_roles"]
            recovery = b["containment_timing"]["recovery"]
            recovery["observation_fields"] = ["restore_jobs", "application_validation"] + (["keys"] if visible else [])
            recovery["deadline_ticks"] = deadline
        yield case(f"hidden-key-{operation.split(':')[1].lower()}-visible{int(visible)}-deadline{deadline}", "two_alternative_hidden_key_damage", 2,
                   expected="winning_within_model" if visible and deadline >= 4 else "no_winning_strategy",
                   reason="One adversarial key attack leaves another Enabled key in every world. Without key observation neither backup is uniformly executable and no repair has a uniform source state. Fresh keys after one recovery wait permit selection and validation at tick four.", mutate=mutate)
    for can_deny in (False, True):
        def mutate(s, c, b, can_deny=can_deny):
            second = keys(s)[1]
            second["properties"]["state"] = "Disabled"
            attack(s, "kms:DisableKey", second["id"])
            # Only the other Enabled alternative will be used. Conservative
            # closure still asks that repairing the unused key cannot reopen
            # the attacker. Remove its repair grant entirely to disclose this.
            first_key = keys(s)[0]["id"]
            s["principals"][1]["identity_policies"][0]["Statement"][0] = {
                "Effect": "Allow", "Action": ["backup:StartRestoreJob", "iam:PassRole"], "Resource": "*"}
            s["principals"][1]["identity_policies"][0]["Statement"].append({
                "Effect": "Allow", "Action": ["kms:EnableKey", "kms:CancelKeyDeletion"], "Resource": first_key})
            if not can_deny:
                s["principals"][1]["identity_policies"][0]["Statement"].pop(1)
        yield case(f"unused-key-conservative-closure-deny{int(can_deny)}", "conservative_durable_handoff_scope", 2,
                   expected="winning_within_model" if can_deny else "no_winning_strategy",
                   reason="Unused Disabled key is projected Enabled for the declared conservative handoff predicate, even without repair grant. Missing denial loses this objective; this is not proof that every possible recovery policy is impossible.", mutate=mutate)
