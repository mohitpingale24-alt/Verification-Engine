"""Independent finite timing/observation oracle for a closed small fragment.

The numeric permission and repair reference is shared with the independent
atomic reference; no application engine is imported. This module constructs
an explicit reachable belief graph and tabulates its winning sets backwards
by elapsed tick. Generated facts are validation inputs, never app seed data.

Only one initially Enabled key, one EBS recovery point and one attacker role
are checked. The attacker can disable that key, delete the recovery point,
deny the recovery role, or have no operation. Accepted responder writes have
bounded adversarial completion times; observations can be stale and omit
state fields. A recovery guard is pointwise over each physical world, not a
proof that one recovery strategy works for every indistinguishable world.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, replace
from itertools import product
from time import monotonic

from .reference import _Reference, _decision, _generated_fixture, _require, UnsupportedFragment

TIMING_REFERENCE_VERSION = "1.0.0"
TIMING_FRAGMENT = "single-EBS-Backup/Enabled-key/one-attacker/bounded-delay-stale-observation"
OBSERVATION_FIELDS = ("keys", "deleted", "unlocked", "denied_roles", "denied_keys",
                      "attacker_roles", "changed_trust", "removed_boundaries")
OPERATIONS = ("iam:PutRolePolicy", "kms:EnableKey", "kms:CancelKeyDeletion")


@dataclass(frozen=True)
class Pending:
    operation: str
    target: str
    age: int
    minimum: int
    maximum: int
    expected_key: int = -1


@dataclass(frozen=True)
class World:
    physical: tuple[int, int, int, int]
    attacks_left: int
    responses_left: int
    pending: tuple[Pending, ...]
    history: tuple[tuple[int, tuple[int, int, int, int]], ...]


class _TimingReference:
    def __init__(self, snapshot, contract, bounds):
        self.physical = _Reference(snapshot, contract, bounds)
        self.bounds = bounds
        profile = bounds.get("containment_timing")
        _require(isinstance(profile, dict), "Explicit containment_timing profile required")
        required = {"tick_seconds", "horizon_ticks", "operation_delays", "observation_lag_ticks",
                    "observation_fields", "initial_attacker_role_arns", "sessions_complete",
                    "assumptions_reference", "max_belief_states"}
        _require(required <= set(profile), "Timing profile is incomplete")
        _require(set(profile) <= required, "Unknown timing profile fields")
        self.horizon = profile["horizon_ticks"]
        self.lag = profile["observation_lag_ticks"]
        self.belief_limit = profile["max_belief_states"]
        _require(type(self.horizon) is int and 1 <= self.horizon <= 32, "Horizon outside reference range")
        _require(type(self.lag) is int and 0 <= self.lag <= 4, "Observation lag outside reference range")
        _require(type(self.belief_limit) is int and self.belief_limit > 0, "Positive belief limit required")
        _require(type(profile["tick_seconds"]) in {int, float} and 0 < profile["tick_seconds"] <= 86400, "Finite positive tick duration required")
        _require(profile["sessions_complete"] is True, "Existing attacker sessions must be declared complete")
        _require(profile["initial_attacker_role_arns"] == [self.physical.roles[0]], "Exactly the observed compromised role must be initially acquired")
        _require(isinstance(profile["assumptions_reference"], str) and profile["assumptions_reference"].strip(), "Timing assumptions reference required")
        fields = profile["observation_fields"]
        _require(isinstance(fields, list) and fields and len(set(fields)) == len(fields)
                 and all(field in OBSERVATION_FIELDS for field in fields), "Known unique observation fields required")
        self.fields = tuple(sorted(fields))
        delays = profile["operation_delays"]
        _require(isinstance(delays, dict) and set(delays) <= set(OPERATIONS), "Known responder operation delay keys required")
        self.delays = {}
        for operation, interval in delays.items():
            _require(isinstance(interval, dict) and set(interval) == {"min_ticks", "max_ticks"}, "Explicit min/max tick delay required")
            lo, hi = interval["min_ticks"], interval["max_ticks"]
            _require(type(lo) is int and type(hi) is int and 0 <= lo <= hi <= 32, "Invalid bounded operation delay")
            self.delays[operation] = (lo, hi)
        _require(self.physical.initial[0] == 0, "Only initially Enabled keys are in the timing reference")
        _require(self.physical.lock_mode in {"none", "immutable"}, "Mutable vault locks are outside the timing fragment")
        _require(not contract.get("required_operations"), "Additional preservation obligations are outside this fragment")
        # Refuse authority whose transition semantics this oracle omits.
        omitted = ("kms:ScheduleKeyDeletion", "kms:PutKeyPolicy", "sts:AssumeRole",
                   "iam:UpdateAssumeRolePolicy", "iam:DeleteRolePermissionsBoundary",
                   "backup:DeleteBackupVaultLockConfiguration", "ec2:DeleteSnapshot")
        targets = (*self.physical.roles, self.physical.key, self.physical.vault,
                   self.physical.backup, self.physical.backup_arn, self.physical.workload)
        _require(not any(_decision(self.physical.policies[0], action, target)
                         for action, target in product(omitted, targets)), "Unmodeled attacker transition authority")
        allowed_attacks = set()
        for action, target in (("kms:DisableKey", self.physical.key),
                               ("backup:DeleteRecoveryPoint", self.physical.backup_arn),
                               ("iam:PutRolePolicy", self.physical.roles[1]),
                               ("iam:PutRolePolicy", self.physical.roles[2])):
            if _decision(self.physical.policies[0], action, target):
                _require(target != self.physical.roles[2], "Attacking the restore execution role is outside this timing fragment")
                allowed_attacks.add(action)
        _require(len(allowed_attacks) <= 1, "Only one attacker operation kind is supported")
        self.examined = 0
        self.beliefs = 0
        self.transition_branches = 0
        self.observation_branches = 0
        self.max_belief_width = 1
        self.graph = {}
        self.initial = World(self.physical.initial, self.physical.attack_depth,
                             self.physical.recovery_depth, (), ((0, self.physical.initial),))
        self.root = (0, frozenset({self.initial}))

    def check(self, amount=1):
        self.examined += amount
        if self.examined + self.physical.examined > self.physical.limit or monotonic() > self.physical.deadline:
            raise TimeoutError("Independent timing reference state/time limit reached")

    def recoverable(self, physical):
        self.check()
        return self.physical.recover(physical)[0]

    def terminal(self, belief):
        # The attack action budget is not proof of containment. Every acquired
        # attacker must actually be denied or have no operation in the library.
        return all(not world.pending and (world.physical[3] & 1 or not self.physical.attacks(world.physical))
                   for world in belief)

    def actions(self, belief):
        common = None
        for world in belief:
            actions = set()
            if world.responses_left:
                blocked = {pending.target for pending in world.pending}
                for operation, _ in self.physical.responses(world.physical):
                    target = self.physical.roles[0] if operation == "iam:PutRolePolicy" else self.physical.key
                    if target not in blocked:
                        actions.add((operation, target))
            common = actions if common is None else common & actions
        return [None, *sorted(common or ())]

    def commit(self, world, pending):
        key, deleted, unlocked, denied = world.physical
        if pending.operation == "iam:PutRolePolicy":
            # A previously authorized accepted request can complete even when
            # its submitting actor is subsequently denied.
            denied |= 1
        elif key == pending.expected_key:
            key = 0 if pending.operation == "kms:EnableKey" else 1
        return replace(world, physical=(key, deleted, unlocked, denied))

    def issue(self, world, action):
        if action is None:
            return [world], False
        operation, target = action
        lo, hi = self.delays[operation]
        pending = Pending(operation, target, 0, lo, hi, world.physical[0] if operation != "iam:PutRolePolicy" else -1)
        submitted = replace(world, responses_left=world.responses_left - 1)
        outcomes = []
        lost = False
        if lo == 0:
            immediate = self.commit(submitted, pending)
            if self.recoverable(immediate.physical):
                outcomes.append(immediate)
            else:
                lost = True
        if hi > 0:
            outcomes.append(replace(submitted, pending=tuple(sorted((*submitted.pending, pending), key=lambda p: (p.target, p.operation)))))
        return outcomes, lost

    def after_attack(self, world):
        outcomes = [world]
        if world.attacks_left:
            outcomes.extend(replace(world, physical=successor, attacks_left=world.attacks_left - 1)
                            for _, successor in self.physical.attacks(world.physical))
        return outcomes

    def delivery(self, world):
        """Enumerate each legal end-of-tick commit set and every commit order."""
        aged = tuple(replace(pending, age=pending.age + 1) for pending in world.pending)
        world = replace(world, pending=aged)
        outcomes = set()
        lost = False

        def visit(current, remaining, deferred):
            nonlocal lost
            self.check()
            if not remaining:
                if all(p.age < p.maximum for p in deferred):
                    outcomes.add(replace(current, pending=tuple(sorted(deferred, key=lambda p: (p.target, p.operation)))))
                return
            # Pick every ordering of the still unresolved operations; an
            # intermediate guard can fail even if a later commit repairs it.
            for index, pending in enumerate(remaining):
                rest = remaining[:index] + remaining[index + 1:]
                if pending.age < pending.maximum:
                    visit(current, rest, (*deferred, pending))
                if pending.age >= pending.minimum:
                    committed = self.commit(current, pending)
                    if self.recoverable(committed.physical):
                        visit(committed, rest, deferred)
                    else:
                        lost = True

        visit(world, aged, ())
        return outcomes, lost

    def projection(self, physical):
        key, deleted, _, denied = physical
        values = {"keys": ((self.physical.key, ("Enabled", "Disabled", "PendingDeletion", "Deleted")[key]),),
                  "deleted": (self.physical.backup,) if deleted else (),
                  "unlocked": (), "denied_roles": tuple(sorted(role for index, role in enumerate(self.physical.roles) if denied & (1 << index))),
                  "denied_keys": (), "attacker_roles": (self.physical.roles[0],),
                  "changed_trust": (), "removed_boundaries": ()}
        return tuple((field, values[field]) for field in self.fields)

    def successors(self, elapsed, belief, action):
        possible = set()
        losing = False
        for world in belief:
            issued, failed = self.issue(world, action)
            losing |= failed
            for accepted in issued:
                self.check()
                if not self.recoverable(accepted.physical):
                    losing = True
                    continue
                for attacked in self.after_attack(accepted):
                    self.transition_branches += 1
                    if not self.recoverable(attacked.physical):
                        losing = True
                        continue
                    delivered, failed = self.delivery(attacked)
                    losing |= failed
                    for child in delivered:
                        time = elapsed + 1
                        history = tuple((t, state) for t, state in (*child.history, (time, child.physical)) if t >= time - self.lag)
                        possible.add(replace(child, history=history))
        # The timestamp belongs to the observation. Pending requests, action
        # budgets and any omitted physical field remain hidden from the actor.
        groups = {}
        for world in possible:
            for timestamp, physical in world.history:
                observation = (timestamp, self.projection(physical))
                groups.setdefault(observation, set()).add(world)
        children = set()
        for worlds in groups.values():
            self.observation_branches += 1
            if len(worlds) > self.belief_limit:
                raise TimeoutError("Independent timing reference belief-width limit reached")
            self.max_belief_width = max(self.max_belief_width, len(worlds))
            children.add((elapsed + 1, frozenset(worlds)))
        return losing, frozenset(children)

    def solve(self):
        """Build every reachable action, then tabulate by decreasing time."""
        queue = deque([self.root])
        scheduled = {self.root}
        terminals = {}
        while queue:
            token = queue.popleft()
            self.check()
            self.beliefs += 1
            elapsed, belief = token
            if not all(self.recoverable(world.physical) for world in belief):
                terminals[token] = False
            elif self.terminal(belief):
                terminals[token] = True
            elif elapsed >= self.horizon:
                terminals[token] = False
            else:
                edges = []
                for action in self.actions(belief):
                    if action is not None and action[0] not in self.delays:
                        # Missing timing for an available operation is an
                        # unverified choice. A different fully bounded winning
                        # choice can still establish a finite model result.
                        edges.append((action, None, frozenset()))
                        continue
                    lost, children = self.successors(elapsed, belief, action)
                    edges.append((action, lost, children))
                    for child in children:
                        if child not in scheduled:
                            scheduled.add(child)
                            queue.append(child)
                self.graph[token] = edges
        outcomes = dict(terminals)
        for token in sorted(self.graph, key=lambda item: item[0], reverse=True):
            edges = self.graph[token]
            winning = any(lost is False and children and all(outcomes[child] is True for child in children)
                          for _, lost, children in edges)
            uncertain = any(lost is None or (lost is False and children
                                             and not any(outcomes[child] is False for child in children)
                                             and any(outcomes[child] is None for child in children))
                            for _, lost, children in edges)
            outcomes[token] = True if winning else None if uncertain else False
        return {True: "winning_within_model", False: "no_winning_strategy", None: "unknown"}[outcomes[self.root]]


def timing_reference_analyze(snapshot: dict, contract: dict, bounds: dict | None = None) -> dict:
    """Return a finite model conclusion, or refuse unsupported/limited facts."""
    started = monotonic()
    result = {"reference_version": TIMING_REFERENCE_VERSION, "fragment": TIMING_FRAGMENT,
              "supported": False, "complete": False, "model_status": "unknown",
              "provider_conformance_verified": False, "live_cloud_verified": False,
              "recovery_strategy_verified": False, "overall_restore_deadline_verified": False}
    model = None
    try:
        model = _TimingReference(snapshot, contract, bounds or {})
        result["supported"] = True
        result["model_status"] = model.solve()
        result["complete"] = True
    except (UnsupportedFragment, TimeoutError) as exc:
        result["reason"] = str(exc)
    if model:
        result.update(examined_states=model.examined + model.physical.examined,
                      belief_states=model.beliefs, maximum_belief_width=model.max_belief_width,
                      transition_branches=model.transition_branches, observation_branches=model.observation_branches)
    result["duration_seconds"] = round(monotonic() - started, 6)
    return result


def _timing_fixture(attack, minimum=0, maximum=0, horizon=3, lag=0, fields=None):
    snapshot, contract, bounds = _generated_fixture()
    attacker, responder, _ = (principal["arn"] for principal in snapshot["principals"])
    key, vault, backup = snapshot["resources"][1:]
    action, resource = {"delete": ("backup:DeleteRecoveryPoint", backup["properties"]["arn"]),
                        "deny": ("iam:PutRolePolicy", responder),
                        "disable": ("kms:DisableKey", key["id"]),
                        "none": ("ec2:DescribeVolumes", "*")}[attack]
    snapshot["principals"][0]["identity_policies"] = [{"Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}]}]
    snapshot["principals"][1]["identity_policies"][0]["Statement"].append({"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": attacker})
    vault["properties"].update(locked=False, lock_mode="none")
    bounds.update(attack_depth=2, max_states=200000)
    bounds["containment_timing"] = {
        "tick_seconds": 1, "horizon_ticks": horizon,
        "operation_delays": {operation: {"min_ticks": minimum if operation == "iam:PutRolePolicy" else 0,
                                         "max_ticks": maximum if operation == "iam:PutRolePolicy" else 0}
                             for operation in OPERATIONS},
        "observation_lag_ticks": lag, "observation_fields": list(OBSERVATION_FIELDS if fields is None else fields),
        "initial_attacker_role_arns": [attacker], "sessions_complete": True,
        "assumptions_reference": "Generated finite timing-validation assumptions; no AWS measurements",
        "max_belief_states": 10000,
    }
    return snapshot, contract, bounds


def generated_timing_cases():
    """Computed validation inputs plus hand-checked obligations for this scope."""
    def case(identity, family, attack, lo=0, hi=0, horizon=3, lag=0, fields=None, expected=None, mutate=None):
        snapshot, contract, bounds = _timing_fixture(attack, lo, hi, horizon, lag, fields)
        if mutate:
            mutate(snapshot, contract, bounds)
        return {"id": identity, "family": family, "input_kind": "generated_model_test",
                "snapshot": snapshot, "contract": contract, "bounds": bounds,
                "hand_checked_model_status": expected}

    for attack, (lo, hi), horizon in product(("delete", "deny", "disable", "none"), ((0, 0), (0, 1), (1, 1), (1, 2), (2, 3)), (1, 2, 3)):
        winning = (attack == "none" or (attack in {"delete", "deny"} and hi == 0)
                   or (attack == "disable" and hi <= horizon))
        yield case(f"{attack}-delay-{lo}-{hi}-horizon-{horizon}", "delay_interval_and_deadline", attack, lo, hi, horizon,
                   expected="winning_within_model" if winning else "no_winning_strategy")
    for attack, lag, (label, fields) in product(("delete", "disable"), (1, 2),
                                               (("attacker-only", ("attacker_roles",)),
                                                ("denies", ("denied_roles",)),
                                                ("keys-and-denies", ("keys", "denied_roles")))):
        yield case(f"{attack}-lag-{lag}-fields-{label}", "stale_and_partial_observation", attack, 1, 2, 3, lag, fields,
                   "winning_within_model" if attack == "disable" else "no_winning_strategy")
    for horizon in (1, 2):
        yield case(f"no-attacks-left-horizon-{horizon}", "action_bound_is_not_containment", "delete", 1, 2, horizon,
                   expected="winning_within_model" if horizon == 2 else "no_winning_strategy",
                   mutate=lambda s, c, b: b.update(attack_depth=0))
    for hi in (0, 1):
        yield case(f"repair-depth-three-delay-{hi}", "pointwise_repair_bound", "disable", hi, hi,
                   expected="winning_within_model" if hi == 0 else "no_winning_strategy",
                   mutate=lambda s, c, b: b.update(recovery_depth=3))
    yield case("containment-authority-absent", "responder_authority", "disable", 0, 0,
               expected="no_winning_strategy",
               mutate=lambda s, c, b: s["principals"][1]["identity_policies"][0]["Statement"].pop())
    yield case("incomplete-sessions", "explicit_coverage_refusal", "delete", expected="unknown",
               mutate=lambda s, c, b: b["containment_timing"].update(sessions_complete=False))
    yield case("missing-operation-delay", "explicit_timing_refusal", "delete", expected="unknown",
               mutate=lambda s, c, b: b["containment_timing"]["operation_delays"].pop("iam:PutRolePolicy"))
    yield case("unused-repair-delay-absent", "needed_timing_only", "delete", expected="winning_within_model",
               mutate=lambda s, c, b: b["containment_timing"]["operation_delays"].pop("kms:EnableKey"))
    yield case("no-moves-no-delays-needed", "needed_timing_only", "none", expected="winning_within_model",
               mutate=lambda s, c, b: b["containment_timing"].update(operation_delays={}))
    yield case("missing-policy-layer", "explicit_coverage_refusal", "delete", expected="unknown",
               mutate=lambda s, c, b: s["principals"][0]["coverage"].update(scp="unknown"))
    yield case("belief-width-limit", "bounded_search_refusal", "disable", 1, 2, 3, fields=("attacker_roles",), expected="unknown",
               mutate=lambda s, c, b: b["containment_timing"].update(max_belief_states=1))
