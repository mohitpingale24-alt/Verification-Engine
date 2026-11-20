"""Independent finite asynchronous recovery reference, using numeric states.

No application solver is imported. This closed fragment has an already
contained harmless attacker, one Enabled key, one EBS Backup alternative and
one directly available recovery principal. Job submission, environment-driven
completion and application validation can have bounded adversarial delays.
A reachable belief graph is built and tabulated by decreasing absolute tick.
Generated inputs are validation facts, never application seed data. This
reference excludes role acquisition, key repairs, retries and live AWS calls.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, replace
from math import isfinite
from time import monotonic

from .reference import _Reference, _generated_fixture, _require, UnsupportedFragment

RECOVERY_REFERENCE_VERSION = "1.0.0"
RECOVERY_FRAGMENT = "contained/single-EBS-Backup/Enabled-key/asynchronous-job/observed-validation"
PHYSICAL_FIELDS = ("keys", "deleted", "unlocked", "denied_roles", "denied_keys",
                   "attacker_roles", "changed_trust", "removed_boundaries")
RECOVERY_FIELDS = (*PHYSICAL_FIELDS, "restore_jobs", "application_validation")
OPERATIONS = ("sts:AssumeRole", "kms:CancelKeyDeletion", "kms:EnableKey",
              "backup:StartRestoreJob", "backup:WaitForRestoreCompletion", "application:Validate")
START, COMPLETE, VALIDATE = 1, 2, 3
# Jobs: not started, running, completed, failed, aborted. Validation: absent,
# running, passed, failed. Pending metadata is never included in observations.


@dataclass(frozen=True)
class Pending:
    kind: int
    earliest: int
    latest: int


@dataclass(frozen=True)
class World:
    job: int
    validation: int
    pending: Pending | None
    history: tuple[tuple[int, tuple[int, int]], ...]


class _RecoveryReference:
    def __init__(self, snapshot, contract, bounds):
        self.physical = _Reference(snapshot, contract, bounds)
        _require(self.physical.initial[0] == 0, "Only an initially Enabled key is supported")
        _require(not self.physical.attacks(self.physical.initial), "The initial attacker must already have no executable operation")
        _require(not contract.get("required_operations"), "Additional preservation operations are excluded")
        timing = bounds.get("containment_timing")
        timing_fields = {"tick_seconds", "horizon_ticks", "operation_delays", "observation_lag_ticks",
                         "observation_fields", "initial_attacker_role_arns", "sessions_complete",
                         "assumptions_reference", "max_belief_states", "recovery"}
        _require(isinstance(timing, dict) and set(timing) == timing_fields, "Explicit complete containment/recovery profile required")
        _require(type(timing["tick_seconds"]) in {int, float} and isfinite(timing["tick_seconds"])
                 and 0 < timing["tick_seconds"] <= 86400, "Finite positive tick duration required")
        _require(type(timing["horizon_ticks"]) is int and 1 <= timing["horizon_ticks"] <= 32, "Containment horizon outside range")
        _require(timing["sessions_complete"] is True, "Complete attacker session coverage is required")
        _require(timing["initial_attacker_role_arns"] == [self.physical.roles[0]], "Only the initially collected compromised role is supported")
        _require(isinstance(timing["assumptions_reference"], str) and timing["assumptions_reference"].strip(), "Containment assumptions reference required")
        self.lag = timing["observation_lag_ticks"]
        self.belief_limit = timing["max_belief_states"]
        _require(type(self.lag) is int and 0 <= self.lag <= 4, "Observation lag outside reference range")
        _require(type(self.belief_limit) is int and 1 <= self.belief_limit <= 10000, "Positive bounded belief limit required")
        self._fields(timing["observation_fields"], PHYSICAL_FIELDS)
        self._delays(timing["operation_delays"], ("iam:PutRolePolicy", "kms:EnableKey", "kms:CancelKeyDeletion"))
        profile = timing["recovery"]
        required = {"deadline_ticks", "sessions_valid_through_tick", "operation_delays", "observation_fields",
                    "restore_outcomes", "validation_outcomes", "assumptions_reference"}
        _require(isinstance(profile, dict) and set(profile) == required, "Explicit complete recovery profile required")
        self.deadline = profile["deadline_ticks"]
        self.sessions_valid = profile["sessions_valid_through_tick"]
        _require(type(self.deadline) is int and 1 <= self.deadline <= 64, "Absolute recovery deadline outside range")
        _require(type(self.sessions_valid) is int and 0 <= self.sessions_valid <= 64, "Session validity tick outside range")
        self.fields = self._fields(profile["observation_fields"], RECOVERY_FIELDS)
        self.delays = self._delays(profile["operation_delays"], OPERATIONS)
        self.restore_outcomes = self._outcomes(profile["restore_outcomes"], ("COMPLETED", "FAILED", "ABORTED"))
        self.validation_outcomes = self._outcomes(profile["validation_outcomes"], ("passed", "failed"))
        _require(isinstance(profile["assumptions_reference"], str) and profile["assumptions_reference"].strip(), "Recovery assumptions reference required")
        self.missing_observations = not {"restore_jobs", "application_validation"} <= set(self.fields)
        self.can_poll = self.physical.allowed(self.physical.initial, 1, "backup:DescribeRestoreJob", "*")
        self.examined = self.beliefs = self.transition_branches = self.observation_branches = 0
        self.max_belief_width = 1
        self.graph = {}
        # No fresh recovery observation is granted at the containment leaf.
        self.root = (0, self.physical.recovery_depth, frozenset({World(0, 0, None, ((0, (0, 0)),))}), None)

    @staticmethod
    def _fields(values, allowed):
        _require(isinstance(values, list) and values and len(values) == len(set(values))
                 and all(value in allowed for value in values), "Known unique nonempty observation fields required")
        return tuple(sorted(values))

    @staticmethod
    def _outcomes(values, allowed):
        _require(isinstance(values, list) and values and len(values) == len(set(values))
                 and all(value in allowed for value in values), "Known unique nonempty event outcomes required")
        return tuple(values)

    @staticmethod
    def _delays(values, allowed):
        _require(isinstance(values, dict) and set(values) <= set(allowed), "Unknown delay operation")
        result = {}
        for operation, interval in values.items():
            _require(isinstance(interval, dict) and set(interval) == {"min_ticks", "max_ticks"}, "Explicit min/max delay required")
            lo, hi = interval["min_ticks"], interval["max_ticks"]
            _require(type(lo) is int and type(hi) is int and 0 <= lo <= hi <= 32, "Bounded ordered integer delays required")
            result[operation] = (lo, hi)
        return result

    def check(self):
        self.examined += 1
        if self.examined + self.physical.examined > self.physical.limit or monotonic() > self.physical.deadline:
            raise TimeoutError("Independent recovery state/time limit reached")

    def projection(self, state):
        job, validation = state
        physical = self.physical.initial
        values = {"keys": ((self.physical.key, "Enabled"),), "deleted": (),
                  "unlocked": (self.physical.vault,) if physical[2] else (), "denied_roles": (),
                  "denied_keys": (), "attacker_roles": (self.physical.roles[0],),
                  "changed_trust": (), "removed_boundaries": (),
                  "restore_jobs": job, "application_validation": validation}
        return tuple((field, values[field]) for field in self.fields)

    def terminal(self, belief, observation):
        if observation is None or not all(world.job == 2 and world.validation == 2 and world.pending is None for world in belief):
            return False
        visible = dict(observation[1])
        return visible.get("restore_jobs") == 2 and visible.get("application_validation") == 2

    def actions(self, elapsed, responses, belief):
        actions = [None]
        if not responses or any(world.pending for world in belief):
            return actions
        if all(world.job == 0 for world in belief):
            actions.append(START)
        elif all(world.job == 2 and world.validation == 0 for world in belief):
            actions.append(VALIDATE)
        return actions

    def event(self, world, pending, tick):
        """Apply one event; a started job creates its autonomous completion."""
        self.check()
        self.transition_branches += 1
        world = replace(world, pending=None)
        if pending.kind == START:
            lo, hi = self.delays["backup:WaitForRestoreCompletion"]
            started = replace(world, job=1, pending=Pending(COMPLETE, tick + lo, tick + hi))
            return self.arrivals(started, tick)
        if pending.kind == COMPLETE:
            states = {"COMPLETED": 2, "FAILED": 3, "ABORTED": 4}
            return {replace(world, job=states[outcome]) for outcome in self.restore_outcomes}
        return {replace(world, validation=2 if outcome == "passed" else 3)
                for outcome in self.validation_outcomes}

    def arrivals(self, world, tick):
        pending = world.pending
        if pending is None:
            return {world}
        result = set()
        if tick < pending.latest:
            result.add(world)
        if tick >= pending.earliest:
            result.update(self.event(world, pending, tick))
        return result

    def issue(self, world, action, elapsed):
        if action is None:
            return {world}
        operation = "backup:StartRestoreJob" if action == START else "application:Validate"
        lo, hi = self.delays[operation]
        submitted = replace(world, validation=1 if action == VALIDATE else world.validation,
                            pending=Pending(action, elapsed + lo, elapsed + hi))
        return self.arrivals(submitted, elapsed)

    def successors(self, elapsed, responses, belief, action):
        operation = "backup:StartRestoreJob" if action == START else "application:Validate"
        if action is not None and (elapsed > self.sessions_valid or operation not in self.delays
                                   or (action == START and "backup:WaitForRestoreCompletion" not in self.delays)):
            return None, frozenset()
        possible = set()
        bad = uncertain = False
        for world in belief:
            for issued in self.issue(world, action, elapsed):
                for child in self.arrivals(issued, elapsed + 1):
                    self.check()
                    if child.job in (3, 4) or child.validation == 3:
                        bad = True
                        continue
                    if child.job != 0 and (not self.can_poll or elapsed + 1 > self.sessions_valid):
                        uncertain = True
                        continue
                    tick = elapsed + 1
                    frame = (child.job, child.validation)
                    history = tuple((t, value) for t, value in (*child.history, (tick, frame)) if t >= tick - self.lag)
                    possible.add(replace(child, history=history))
        groups = {}
        for world in possible:
            for timestamp, physical in world.history:
                observation = (timestamp, self.projection(physical))
                groups.setdefault(observation, set()).add(world)
        children = set()
        for observation, worlds in groups.items():
            self.observation_branches += 1
            if len(worlds) > self.belief_limit:
                raise TimeoutError("Independent recovery belief-width limit reached")
            self.max_belief_width = max(self.max_belief_width, len(worlds))
            children.add((elapsed + 1, responses - int(action is not None), frozenset(worlds), observation))
        return True if bad else None if uncertain else False, frozenset(children)

    def solve(self):
        if self.missing_observations:
            return "unknown"
        # Keep the pre-existing three-step pointwise recovery obligation.
        if not self.physical.recover(self.physical.initial)[0]:
            return "no_winning_strategy"
        queue, scheduled = deque([self.root]), {self.root}
        terminals = {}
        while queue:
            token = queue.popleft()
            self.check()
            self.beliefs += 1
            elapsed, responses, belief, observation = token
            if self.terminal(belief, observation):
                terminals[token] = True
            elif elapsed >= self.deadline:
                terminals[token] = False
            else:
                edges = []
                for action in self.actions(elapsed, responses, belief):
                    bad, children = self.successors(elapsed, responses, belief, action)
                    edges.append((action, bad, children))
                    for child in children:
                        if child not in scheduled:
                            scheduled.add(child)
                            queue.append(child)
                self.graph[token] = edges
        results = dict(terminals)
        for token in sorted(self.graph, key=lambda value: value[0], reverse=True):
            win = uncertain = False
            for _, bad, children in self.graph[token]:
                # A known adversarial losing branch defeats this entire choice,
                # even when another branch is unknown.
                if bad is True or any(results[child] is False for child in children):
                    continue
                if bad is False and children and all(results[child] is True for child in children):
                    win = True
                elif bad is None or any(results[child] is None for child in children):
                    uncertain = True
            results[token] = True if win else None if uncertain else False
        return {True: "winning_within_model", False: "no_winning_strategy", None: "unknown"}[results[self.root]]


def recovery_reference_analyze(snapshot: dict, contract: dict, bounds: dict | None = None) -> dict:
    """Compute a conclusion independently or refuse facts outside this fragment."""
    started = monotonic()
    result = {"reference_version": RECOVERY_REFERENCE_VERSION, "fragment": RECOVERY_FRAGMENT,
              "supported": False, "complete": False, "model_status": "unknown",
              "provider_conformance_verified": False, "live_cloud_verified": False,
              "recovery_strategy_verified": False, "overall_restore_deadline_verified": False,
              "model_recovery_strategy_verified": False, "model_overall_restore_deadline_verified": False}
    model = None
    try:
        model = _RecoveryReference(snapshot, contract, bounds or {})
        result["supported"] = True
        result["model_status"] = model.solve()
        result["complete"] = True
        won = result["model_status"] == "winning_within_model"
        result.update(model_recovery_strategy_verified=won, model_overall_restore_deadline_verified=won)
    except (UnsupportedFragment, TimeoutError) as exc:
        result["reason"] = str(exc)
    if model:
        result.update(examined_states=model.examined + model.physical.examined, belief_states=model.beliefs,
                      maximum_belief_width=model.max_belief_width, transition_branches=model.transition_branches,
                      observation_branches=model.observation_branches)
    result["duration_seconds"] = round(monotonic() - started, 6)
    return result


def _recovery_fixture(start=(0, 0), completion=(0, 0), validation=(0, 0), deadline=4, lag=0):
    snapshot, contract, bounds = _generated_fixture()
    snapshot["principals"][1]["identity_policies"][0]["Statement"].append(
        {"Effect": "Allow", "Action": "backup:DescribeRestoreJob", "Resource": "*"})
    bounds.update(max_states=200000, timeout_seconds=20)
    bounds["containment_timing"] = {
        "tick_seconds": 1.0, "horizon_ticks": 1, "operation_delays": {},
        "observation_lag_ticks": lag, "observation_fields": ["attacker_roles"],
        "initial_attacker_role_arns": [contract["compromised_principal_arn"]], "sessions_complete": True,
        "assumptions_reference": "Generated finite-model containment assumptions; no AWS measurement",
        "max_belief_states": 10000,
        "recovery": {"deadline_ticks": deadline, "sessions_valid_through_tick": 64,
                     "operation_delays": {operation: {"min_ticks": interval[0], "max_ticks": interval[1]}
                                          for operation, interval in (("backup:StartRestoreJob", start),
                                                                      ("backup:WaitForRestoreCompletion", completion),
                                                                      ("application:Validate", validation))},
                     "observation_fields": ["restore_jobs", "application_validation"],
                     "restore_outcomes": ["COMPLETED"], "validation_outcomes": ["passed"],
                     "assumptions_reference": "Generated asynchronous recovery assumptions; no AWS latency guarantee"},
    }
    return snapshot, contract, bounds


def generated_recovery_cases():
    """Deterministic generated inputs with independently hand-derived labels."""
    def case(identity, family, start=(0, 0), completion=(0, 0), validation=(0, 0), deadline=4, lag=0,
             expected="winning_within_model", mutate=None):
        snapshot, contract, bounds = _recovery_fixture(start, completion, validation, deadline, lag)
        if mutate:
            mutate(snapshot, contract, bounds)
        return {"id": identity, "family": family, "input_kind": "generated_model_test",
                "snapshot": snapshot, "contract": contract, "bounds": bounds,
                "hand_checked_model_status": expected}

    # Submission creates a completion event automatically; it never consumes
    # a responder action for the asynchronous WaitForRestoreCompletion label.
    for start, completion, validation in (((0, 0), (0, 0), (0, 0)), ((0, 1), (0, 0), (0, 0)),
                                          ((1, 1), (0, 0), (0, 0)), ((0, 0), (1, 1), (0, 0)),
                                          ((0, 1), (1, 2), (0, 1)), ((1, 2), (0, 2), (1, 2)),
                                          ((0, 2), (0, 2), (0, 2)), ((2, 2), (2, 2), (2, 2))):
        required = max(1, start[1] + completion[1]) + max(1, validation[1])
        label = "-".join(f"{a}-{b}" for a, b in (start, completion, validation))
        for deadline in (required - 1, required, required + 1):
            yield case(f"intervals-{label}-deadline-{deadline}", "asynchronous_delay_and_deadline", start, completion,
                       validation, deadline, expected="winning_within_model" if deadline >= required else "no_winning_strategy")
    for lag in (1, 2, 3, 4):
        for deadline in (lag + 1, lag + 2, lag + 3):
            yield case(f"zero-delay-lag-{lag}-deadline-{deadline}", "observed_validation_deadline", deadline=deadline, lag=lag,
                       expected="winning_within_model" if deadline >= lag + 2 else "no_winning_strategy")
    for restore in (("FAILED",), ("ABORTED",), ("COMPLETED", "FAILED"), ("COMPLETED", "ABORTED"), ("COMPLETED", "FAILED", "ABORTED")):
        yield case("restore-outcome-" + "-".join(restore).lower(), "adversarial_restore_outcomes",
                   expected="no_winning_strategy", mutate=lambda s, c, b, values=restore: b["containment_timing"]["recovery"].update(restore_outcomes=list(values)))
    for outcomes in (("failed",), ("passed", "failed")):
        yield case("validation-outcome-" + "-".join(outcomes), "adversarial_validation_outcomes",
                   expected="no_winning_strategy", mutate=lambda s, c, b, values=outcomes: b["containment_timing"]["recovery"].update(validation_outcomes=list(values)))
    for operation in ("backup:StartRestoreJob", "backup:WaitForRestoreCompletion", "application:Validate"):
        yield case("missing-delay-" + operation.replace(":", "-").lower(), "needed_delay_refusal", expected="unknown",
                   mutate=lambda s, c, b, operation=operation: b["containment_timing"]["recovery"]["operation_delays"].pop(operation))
    for field in ("restore_jobs", "application_validation"):
        yield case("missing-observation-" + field, "necessary_observation_refusal", expected="unknown",
                   mutate=lambda s, c, b, field=field: b["containment_timing"]["recovery"]["observation_fields"].remove(field))
    yield case("poll-permission-absent", "observation_authorization_refusal", expected="unknown",
               mutate=lambda s, c, b: s["principals"][1]["identity_policies"][0]["Statement"].pop())
    for expiry in (0, 1, 2, 3):
        yield case(f"session-valid-through-{expiry}", "session_validity_boundary",
                   expected="unknown" if expiry < 2 else "winning_within_model",
                   mutate=lambda s, c, b, expiry=expiry: b["containment_timing"]["recovery"].update(sessions_valid_through_tick=expiry))
    for depth in (1, 2, 3):
        yield case(f"pointwise-and-response-bound-{depth}", "shared_recovery_action_budget",
                   expected="no_winning_strategy" if depth < 3 else "winning_within_model",
                   mutate=lambda s, c, b, depth=depth: b.update(recovery_depth=depth))
    yield case("known-failure-defeats-unknown-validation-delay", "universal_branch_precedence",
               expected="no_winning_strategy", mutate=lambda s, c, b: (
                   b["containment_timing"]["recovery"].update(restore_outcomes=["COMPLETED", "FAILED"]),
                   b["containment_timing"]["recovery"]["operation_delays"].pop("application:Validate")))
    yield case("known-failure-defeats-missing-poll-authority", "universal_branch_precedence",
               expected="no_winning_strategy", mutate=lambda s, c, b: (
                   b["containment_timing"]["recovery"].update(restore_outcomes=["COMPLETED", "FAILED"]),
                   s["principals"][1]["identity_policies"][0]["Statement"].pop()))
    yield case("all-physical-observations", "closed_fragment_projection", mutate=lambda s, c, b:
               b["containment_timing"]["recovery"].update(observation_fields=list(RECOVERY_FIELDS)))
    yield case("sessions-coverage-incomplete", "explicit_coverage_refusal", expected="unknown",
               mutate=lambda s, c, b: b["containment_timing"].update(sessions_complete=False))
