"""A finite observation-compatible recovery game after effective containment.

Requests are serialized; accepted restores complete asynchronously. Intervals,
outcomes and credential lifetimes are supplied assumptions, never AWS evidence.
"""
from collections import OrderedDict, deque
from dataclasses import dataclass, replace
from hashlib import sha256
from itertools import product
import json

from .containment import recovery_containment_status, state_evidence


class UnsafeRecoveryEffect(Exception):
    """A possible actual recovery prefix re-enables modeled attacker authority."""


@dataclass(frozen=True)
class Event:
    actor: str
    operation: str
    resource: str
    earliest: int
    latest: int
    expected: str | None = None


@dataclass(frozen=True)
class Frame:
    state: object
    job: tuple = ("", "NOT_STARTED")
    validation: str = "not_started"


@dataclass(frozen=True)
class RecoveryWorld:
    frame: Frame
    actors: frozenset
    pending: tuple
    history: tuple


def projection(frame, fields):
    return tuple((field, frame.job if field == "restore_jobs" else (frame.validation,)
                  if field == "application_validation" else tuple(sorted(getattr(frame.state, field))))
                 for field in fields)


def observation_record(observation):
    tick, fields = observation
    return {"observed_tick": tick, "fields": {field: list(value) for field, value in fields}}


def world_record(world, history=False):
    result = {"state": state_evidence(world.frame.state), "available_recovery_actors": sorted(world.actors),
              "restore_job": {"backup_id": world.frame.job[0], "status": world.frame.job[1]},
              "application_validation": world.frame.validation,
              "pending_effects": [{"actor": event.actor, "action": event.operation, "resource_id": event.resource,
                                   "earliest_effect_tick": event.earliest, "latest_effect_tick": event.latest,
                                   "expected_key_state": event.expected} for event in world.pending]}
    if history:
        result["history"] = [{"state": state_evidence(f.state), "job": f.job, "validation": f.validation}
                             for f in world.history]
    return result


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def world_order(world):
    return encode(world_record(world, True))


def node_id(token):
    elapsed, actions, belief, observation = token
    record = {"tick": elapsed, "actions": actions, "observation": observation_record(observation),
              "worlds": sorted((world_record(w, True) for w in belief), key=encode)}
    return "recovery-" + sha256(encode(record).encode()).hexdigest()[:20]


class RecoveryGame:
    def __init__(self, model, timing):
        self.model = model
        self.timing = timing
        self.profile = timing["recovery"]
        self.fields = tuple(sorted(self.profile["observation_fields"]))
        self.delays = self.profile["operation_delays"]
        self.backups = {backup_id: model.inventory.get(backup_id) for backup_id in model.backups
                        if model.inventory.get(backup_id)}
        self.memo, self.choices, self.diagnostics = {}, {}, {}
        self.reasons = set()
        self.counts = {"evaluated_belief_states": 0, "evaluated_actions": 0, "maximum_belief_size": 1}
        self.strategy_specific = timing.get("recovery_containment", "conservative") == "strategy_specific"
        self.safety_cache = OrderedDict()
        self.safety_counts = {"evaluated_checks": 0, "rejected_effects": 0, "unknown_checks": 0}

    def containment(self, state):
        if not self.strategy_specific:
            return "winning"
        self.safety_counts["evaluated_checks"] += 1
        cached = self.safety_cache.get(state)
        if cached is None:
            cached = recovery_containment_status(self.model, state)
            self.model._remember(self.safety_cache, state, cached)
        else:
            self.safety_cache.move_to_end(state)
        status, reasons = cached
        if status == "unknown":
            self.safety_counts["unknown_checks"] += 1
        self.reasons.update(reasons)
        return status

    def enter(self, containment_token):
        elapsed, actions, belief, observation = containment_token
        worlds = frozenset(RecoveryWorld(Frame(w.state), self.model.trusted, (),
                                        tuple(Frame(state) for state in w.history)) for w in belief)
        # Keep the last actual observation. A phase transition supplies no new
        # facts about hidden keys, job status, or validation results.
        token = elapsed, actions, worlds, observation
        return self.solve(token), token

    def check(self):
        self.model.check_limit()
        self.model.visited += 1

    def delay(self, operation):
        interval = self.delays.get(operation)
        if interval is None:
            self.reasons.add(f"No declared recovery effect-delay interval for {operation}")
        return interval

    def dependencies_available(self, world):
        """Only the declared Backup execution role has service credentials."""
        available = world.actors - world.frame.state.denied_roles
        return all((requirement.get("principal_arn") or self.model.restore_role) == self.model.restore_role
                   or requirement.get("principal_arn") in available
                   for requirement in self.model.contract.get("validation", {}).get("required_actions", []))

    def enqueue(self, world, actor, operation, resource, tick, expected=None):
        interval = self.delay(operation)
        if interval is None:
            return [], True
        event = Event(actor, operation, resource, tick + interval["min_ticks"], tick + interval["max_ticks"], expected)
        branches, uncertain = [], False
        if interval["min_ticks"] == 0:
            immediate, uncertain = self.effect(world, event, tick)
            branches.extend(immediate)
        if interval["max_ticks"] > 0:
            branches.append(replace(world, pending=world.pending + (event,)))
        return branches, uncertain

    def effect(self, world, event, tick):
        # Check each actual intermediate effect, including zero-delay cascades.
        # An unsafe branch refutes the action's universal guarantee; it cannot
        # be removed while retaining a different safe timing/outcome branch.
        before = self.containment(world.frame.state)
        if before == "losing":
            self.safety_counts["rejected_effects"] += 1
            raise UnsafeRecoveryEffect()
        if before == "unknown":
            return [], True
        successors, uncertain = self._effect(world, event, tick)
        retained = []
        for successor in successors:
            status = self.containment(successor.frame.state)
            if status == "losing":
                self.safety_counts["rejected_effects"] += 1
                raise UnsafeRecoveryEffect()
            if status == "unknown":
                uncertain = True
            else:
                retained.append(successor)
        return retained, uncertain

    def _effect(self, world, event, tick):
        self.check()
        frame = world.frame
        if event.operation == "sts:AssumeRole":
            return [replace(world, actors=world.actors | {event.resource})], False
        if event.operation.startswith("kms:"):
            state = frame.state
            if state.key(event.resource) == event.expected:
                state = state.key_update(event.resource, "Disabled" if event.operation == "kms:CancelKeyDeletion" else "Enabled")
            return [replace(world, frame=replace(frame, state=state))], False
        if event.operation == "backup:StartRestoreJob":
            running = replace(world, frame=replace(frame, job=(event.resource, "RUNNING")))
            # Completion runs independently of a responder's polling request.
            return self.enqueue(running, self.model.restore_role, "backup:WaitForRestoreCompletion", event.resource, tick)
        if event.operation == "backup:WaitForRestoreCompletion":
            backup = self.backups[event.resource]
            status, reasons, _ = self.model.runtime_restore_checks(frame.state, backup)
            if status == "unknown":
                self.reasons.update(reasons)
                return [], True
            outcomes = self.profile["restore_outcomes"] if status == "holds" and self.dependencies_available(world) else ["FAILED"]
            return [replace(world, frame=replace(frame, job=(event.resource, result))) for result in outcomes], False
        return [replace(world, frame=replace(frame, validation=result))
                for result in self.profile["validation_outcomes"]], False

    def deliver(self, world, tick):
        options = [([False] if tick < e.earliest else [False, True] if tick < e.latest else [True])
                   for e in world.pending]
        branches, uncertain = [], False
        for selected in product(*options):
            self.check()
            arrivals = tuple(e for e, chosen in zip(world.pending, selected) if chosen)
            retained = tuple(e for e, chosen in zip(world.pending, selected) if not chosen)
            current = [replace(world, pending=retained)]
            # The fragment permits one pending recovery event. New automatic
            # completion events can cascade at the same tick through enqueue.
            for event in arrivals:
                successors = []
                for branch in current:
                    effects, unknown = self.effect(branch, event, tick)
                    uncertain |= unknown
                    successors.extend(effects)
                current = successors
            branches.extend(current)
        return branches, uncertain

    def common_actors(self, belief):
        return set.intersection(*(set(w.actors) - set(w.frame.state.denied_roles) for w in belief))

    def allowed(self, belief, actor, operation, resource):
        uncertain = False
        for world in belief:
            decision = (self.model.assume(world.frame.state, actor, resource) if operation == "sts:AssumeRole"
                        else self.model.authorize(world.frame.state, actor, operation, resource))
            if decision.value == "unknown":
                self.reasons.update(decision.reasons)
                uncertain = True
            if not decision.allowed:
                return False, uncertain
        return True, uncertain

    def candidates(self, belief):
        if any(w.pending for w in belief):
            return [], False
        available, uncertain = [], False
        actors = sorted(self.common_actors(belief))
        for actor in actors:
            for role in sorted(self.model.roles):
                if all(role in w.actors for w in belief) or any(role in w.frame.state.attacker_roles for w in belief):
                    continue
                permitted, unknown = self.allowed(belief, actor, "sts:AssumeRole", role)
                uncertain |= unknown
                if permitted:
                    available.append({"actor": actor, "action": "sts:AssumeRole", "resource_id": role})
            for key in sorted(self.model.key_ids):
                states = {w.frame.state.key(key) for w in belief}
                operation = "kms:CancelKeyDeletion" if states == {"PendingDeletion"} else "kms:EnableKey" if states == {"Disabled"} else None
                if operation:
                    permitted, unknown = self.allowed(belief, actor, operation, key)
                    uncertain |= unknown
                    if permitted:
                        available.append({"actor": actor, "action": operation, "resource_id": key})
            if all(w.frame.job[1] == "NOT_STARTED" for w in belief):
                for backup_id, backup in sorted(self.backups.items()):
                    if any(backup_id in w.frame.state.deleted for w in belief) or self.model.freshness(backup)["status"] != "meets":
                        continue
                    permitted = True
                    for world in belief:
                        if not self.dependencies_available(world):
                            permitted = False
                            break
                        status, reasons, _ = self.model.restore_checks(world.frame.state, backup, frozenset({actor}))
                        if status == "unknown":
                            uncertain = True
                            self.reasons.update(reasons)
                        if status != "holds":
                            permitted = False
                            break
                    if permitted:
                        available.append({"actor": actor, "action": "backup:StartRestoreJob", "resource_id": backup_id})
            if all(w.frame.job[1] == "COMPLETED" and w.frame.validation == "not_started" and self.dependencies_available(w) for w in belief):
                available.append({"actor": actor, "action": "application:Validate", "resource_id": self.model.contract["workload_id"]})
        return available, uncertain

    def poll(self, belief):
        if not any(w.frame.job[1] != "NOT_STARTED" for w in belief):
            return True, False
        uncertain = False
        for actor in sorted(self.common_actors(belief)):
            allowed, unknown = self.allowed(belief, actor, "backup:DescribeRestoreJob", "*")
            uncertain |= unknown
            if allowed:
                return True, False
        self.reasons.add("No common available actor can observe restore-job status with backup:DescribeRestoreJob")
        # Alternative observation routes are outside this fragment. Missing
        # coverage of this read cannot prove general recovery impossibility.
        return False, True

    def transition(self, token, action):
        try:
            return self._transition(token, action)
        except UnsafeRecoveryEffect:
            return {}, False, True

    def _transition(self, token, action):
        from .analysis import LimitReached
        elapsed, actions, belief, _ = token
        successors, uncertain = set(), False
        if action and (self.delay(action["action"]) is None or
                       action["action"] == "backup:StartRestoreJob" and self.delay("backup:WaitForRestoreCompletion") is None):
            return {}, True, False
        for world in sorted(belief, key=world_order):
            safety = self.containment(world.frame.state)
            if safety == "losing":
                return {}, False, True
            if safety == "unknown":
                uncertain = True
                continue
            if action:
                issued, unknown = self.enqueue(world, action["actor"], action["action"], action["resource_id"], elapsed,
                                               world.frame.state.key(action["resource_id"]) if action["action"].startswith("kms:") else None)
            else:
                issued, unknown = [world], False
            uncertain |= unknown
            for branch in issued:
                delivered, unknown = self.deliver(branch, elapsed + 1)
                uncertain |= unknown
                successors.update(delivered)
        if not successors:
            return {}, uncertain, False
        if any(w.frame.job[1] in {"FAILED", "ABORTED"} or w.frame.validation == "failed" for w in successors):
            # A known physical losing branch refutes a universal guarantee
            # even if another branch cannot be observed or has missing facts.
            return {}, uncertain, True
        # Reads have a separate permission check. Accepted job execution does
        # not depend on retaining the submitter's StartRestoreJob/PassRole.
        if elapsed + 1 > self.profile["sessions_valid_through_tick"]:
            self.reasons.add("Recovery observation exceeds the declared credential-validity interval")
            return {}, True, False
        permitted, unknown = self.poll(successors)
        if not permitted:
            return {}, uncertain or unknown, False
        groups = {}
        lag = self.timing["observation_lag_ticks"]
        for world in sorted(successors, key=world_order):
            history = (world.history + (world.frame,))[-(lag + 1):]
            world = replace(world, history=history)
            for offset, frame in enumerate(reversed(history)):
                observation = elapsed + 1 - offset, projection(frame, self.fields)
                groups.setdefault(observation, set()).add(world)
                if len(groups[observation]) > self.timing["max_belief_states"]:
                    raise LimitReached("Common recovery exceeded max_belief_states")
        return {obs: (elapsed + 1, actions - bool(action), frozenset(worlds), obs)
                for obs, worlds in groups.items()}, uncertain, False

    def solve(self, token):
        from .analysis import LimitReached
        if token in self.memo:
            return self.memo[token]
        self.check()
        elapsed, actions, belief, observation = token
        self.counts["evaluated_belief_states"] += 1
        self.counts["maximum_belief_size"] = max(self.counts["maximum_belief_size"], len(belief))
        if len(belief) > self.timing["max_belief_states"]:
            raise LimitReached("Common recovery exceeded max_belief_states")
        safety = {self.containment(world.frame.state) for world in belief}
        if "losing" in safety:
            return self.record(token, "losing", "A possible recovery state reopens a supported attacker action")
        if "unknown" in safety:
            return self.record(token, "unknown", "Containment during recovery cannot be established from the supplied evidence")
        visible = dict(observation[1])
        finished = all(w.frame.job[1] == "COMPLETED" and w.frame.validation == "passed" and not w.pending for w in belief)
        observed_job = visible.get("restore_jobs", ("", ""))
        observed = (visible.get("application_validation") == ("passed",) and observed_job[1] == "COMPLETED"
                    and all(w.frame.job == observed_job for w in belief))
        if finished and observed and elapsed <= self.profile["deadline_ticks"]:
            return self.record(token, "winning", "Restoration completed and application validation passed in every possible world and observation", terminal=True)
        if any(w.frame.job[1] in {"FAILED", "ABORTED"} or w.frame.validation == "failed" for w in belief):
            return self.record(token, "losing", "A declared restore or validation outcome defeats this finite recovery workflow")
        if not {"restore_jobs", "application_validation"} <= set(self.fields):
            self.reasons.add("Recovery observations must include restore_jobs and application_validation")
            return self.record(token, "unknown", "Completed restoration and passed validation cannot be observed")
        if elapsed > self.profile["sessions_valid_through_tick"]:
            self.reasons.add("Recovery exceeds the declared credential-validity interval; renewal is not modeled")
            return self.record(token, "unknown", "Recovery session lifetime is not established")
        if elapsed >= self.profile["deadline_ticks"]:
            return self.record(token, "losing", "Absolute deadline reached before observed validated restoration")
        candidates, uncertain = self.candidates(belief) if actions > 0 else ([], False)
        rejected = []
        for action in [*candidates, None]:
            self.check()
            self.counts["evaluated_actions"] += 1
            children, unknown, bad = self.transition(token, action)
            if bad:
                rejected.append({"action": action or {"action": "wait"}, "reason": "A possible unsafe recovery effect or declared failure defeats this workflow" if self.strategy_specific else "A possible restore or validation failure defeats this workflow"})
                continue
            defeated = False
            for obs in sorted(children):
                child = children[obs]
                outcome = self.solve(child)
                if outcome == "losing":
                    defeated = True
                    rejected.append({"action": action or {"action": "wait"}, "target": node_id(child),
                                     "observation": observation_record(obs), "reason": self.diagnostics[child]["reason"]})
                    break
                unknown |= outcome == "unknown"
            if defeated:
                continue
            if unknown:
                uncertain = True
                continue
            if not children:
                rejected.append({"action": action or {"action": "wait"}, "reason": "No authorized observable successor"})
                continue
            self.memo[token] = "winning"
            self.choices[token] = {"action": action or {"action": "wait"}, "children": children}
            return "winning"
        return self.record(token, "unknown" if uncertain else "losing", "No common observation-compatible recovery action succeeds",
                           rejected_choices=rejected[:12], rejected_choice_count=len(rejected))

    def record(self, token, outcome, reason, **extra):
        self.memo[token] = outcome
        self.diagnostics[token] = {"reason": reason, **extra}
        return outcome

    def export(self, roots, max_nodes=250, max_edges=1500):
        queue, scheduled = deque(roots), set(roots)
        nodes, edges = [], []
        omitted_worlds = omitted_edges = 0
        while queue and len(nodes) < max_nodes:
            token = queue.popleft()
            elapsed, actions, belief, observation = token
            worlds = sorted(belief, key=world_order)
            omitted_worlds += max(0, len(worlds) - 16)
            node = {"id": node_id(token), "elapsed_ticks": elapsed, "response_actions_remaining": actions,
                    "observation": observation_record(observation), "belief_size": len(belief),
                    "possible_worlds": [world_record(w) for w in worlds[:16]], "omitted_world_count": max(0, len(worlds) - 16),
                    "outcome": self.memo.get(token, "unknown"), **self.diagnostics.get(token, {})}
            choice = self.choices.get(token)
            if choice:
                node["defender_action"] = {**choice["action"], "delay_ticks": self.delays.get(choice["action"]["action"])}
                for obs, child in sorted(choice["children"].items()):
                    if len(edges) >= max_edges:
                        omitted_edges += 1
                        continue
                    edges.append({"source": node["id"], "target": node_id(child), "observation": observation_record(obs)})
                    if child not in scheduled:
                        scheduled.add(child)
                        queue.append(child)
            nodes.append(node)
        missing = {edge["target"] for edge in edges} - {node["id"] for node in nodes}
        return {"enabled": True, "root_node_ids": [node_id(root) for root in roots], "policy": {"nodes": nodes, "edges": edges},
                "graph_complete": not queue and not missing and not omitted_edges, "world_evidence_complete": not omitted_worlds,
                "omitted_world_count": omitted_worlds, "omitted_target_count": len(missing), "omitted_edge_count": omitted_edges,
                **self.counts, "unknown_reasons": sorted(self.reasons), "profile": self.profile,
                **({"containment_safety": {"mode": self.timing.get("recovery_containment", "conservative"),
                    "enabled": self.strategy_specific,
                    "criterion": "No supported attacker action at entry and every actual recovery effect prefix" if self.strategy_specific else "Conservative all-repairable-keys handoff condition",
                    **self.safety_counts}} if "recovery_containment" in self.timing else {}),
                "scope": "One restore job per branch; serialized requests; automatic environment completion; no retry, session renewal or new attacker operation after effective containment",
                "validation_execution_assumption": "An available authenticated common actor can execute the reviewed application check; named nonservice required-action actors must have available credentials. application:Validate is a contract abstraction, not an IAM action."}
