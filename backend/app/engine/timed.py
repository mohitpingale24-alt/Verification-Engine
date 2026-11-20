"""Bounded belief-game containment with declared delayed effects.

The environment chooses propagation times and stale observations. A responder
chooses one action for an entire belief, never using a hidden actual state.
This is a local abstraction, not a provider latency or recovery guarantee.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, replace
from hashlib import sha256
from itertools import product
import json
from time import monotonic

from .containment import _coverage_complete, defender_candidates, state_evidence


@dataclass(frozen=True)
class Pending:
    actor: str
    operation: str
    resource: str
    issued_at: int
    earliest: int
    latest: int
    expected: str | None = None


@dataclass(frozen=True)
class World:
    state: object
    pending: tuple[Pending, ...]
    attacks_remaining: int
    history: tuple


def _projection(state, fields):
    return tuple((field, tuple(sorted(getattr(state, field)))) for field in fields)


def _observation_record(observation):
    tick, values = observation
    return {"observed_tick": tick, "fields": {field: list(value) for field, value in values}}


def _pending_record(pending):
    return {"actor": pending.actor, "action": pending.operation, "resource_id": pending.resource,
            "issued_at_tick": pending.issued_at, "earliest_effect_tick": pending.earliest,
            "latest_effect_tick": pending.latest, "expected_key_state": pending.expected}


def _world_record(world, *, history=False):
    result = {"state": state_evidence(world.state), "pending_effects": [_pending_record(p) for p in world.pending],
              "attacker_actions_remaining": world.attacks_remaining}
    if history:
        result["history"] = [state_evidence(state) for state in world.history]
    return result


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _world_order(world):
    return _encode(_world_record(world, history=True))


def _node_id(token):
    elapsed, responses, belief, observation = token
    record = {"tick": elapsed, "responses": responses, "observation": _observation_record(observation),
              "worlds": sorted((_world_record(w, history=True) for w in belief), key=_encode)}
    return "belief-" + sha256(_encode(record).encode()).hexdigest()[:20]


def unconfigured_timing():
    return {"status": "not_configured", "model_status": "unknown", "model_winning": False,
            "synthesis_complete": False, "actual_aws_mode_b_verified": False,
            "recovery_strategy_verified": False, "overall_restore_deadline_verified": False,
            "goal": "containment", "model_recovery_strategy_verified": False,
            "model_overall_restore_deadline_verified": False, "model_rto_verified": False,
            "recovery_workflow": {"enabled": False},
            "unknown_reasons": ["Supply an explicit timing, session-coverage and observation profile"],
            "policy": {"nodes": [], "edges": []}}


def synthesize_timed_containment(model) -> dict:
    from ..schemas import ContainmentTiming
    from .analysis import LimitReached

    raw_profile = model.bounds.get("containment_timing")
    if raw_profile is None:
        return unconfigured_timing()
    started = monotonic()
    try:
        profile = ContainmentTiming.model_validate(raw_profile).model_dump(exclude_none=True)
    except ValueError:
        return {**unconfigured_timing(), "status": "conditional_unverified",
                "unknown_reasons": ["The supplied containment timing profile is invalid"]}

    fields = tuple(sorted(profile["observation_fields"]))
    horizon = profile["horizon_ticks"]
    lag = profile["observation_lag_ticks"]
    response_bound = model.bounds["recovery_depth"]
    delays = profile["operation_delays"]
    initial_roles = frozenset(profile["initial_attacker_role_arns"]) | model.initial.attacker_roles
    initial = replace(model.initial, attacker_roles=initial_roles)
    root_world = World(initial, (), model.bounds["attack_depth"], (initial,))
    root = (0, response_bound, frozenset({root_world}), (0, _projection(initial, fields)))
    memo, choices, diagnostics = {}, {}, {}
    reasons = set()
    counts = {"evaluated_belief_states": 0, "evaluated_defender_actions": 0,
              "evaluated_world_transitions": 0, "maximum_belief_size": 1}
    completed = False
    limitation = None
    recovery = None
    recovery_roots = {}
    evaluated_recovery_roots = []
    strategy_specific = profile.get("recovery_containment", "conservative") == "strategy_specific"
    if profile.get("recovery"):
        from .common_recovery import RecoveryGame
        recovery = RecoveryGame(model, profile)

    def guard(state):
        if state.attacker_roles & model.protected:
            reasons.add("Attacker authority overlaps a declared trusted recovery or restore identity")
            return "unknown"
        status, plans = model.plan_recovery(state, complete=False)
        if status == "unknown":
            reasons.update(reason for plan in plans for reason in plan.get("unmet", []))
        return {"holds": "winning", "violation": "losing", "unknown": "unknown"}[status]

    def effect(state, pending):
        # Already authorized requests remain queued even when their issuer
        # later loses authority. A key operation cannot resurrect a deleted
        # key or overwrite a now-incompatible service state.
        if pending.operation == "iam:PutRolePolicy":
            return replace(state, denied_roles=state.denied_roles | {pending.resource})
        if state.key(pending.resource) != pending.expected:
            return state
        value = "Disabled" if pending.operation == "kms:CancelKeyDeletion" else "Enabled"
        return state.key_update(pending.resource, value)

    def deliver(world, tick):
        """Enumerate every permitted effect arrival, checking each prefix."""
        options = []
        for pending in world.pending:
            allowed = []
            if tick < pending.latest:
                allowed.append(False)
            if tick >= pending.earliest:
                allowed.append(True)
            options.append(allowed)
        branches = []
        bad = False
        uncertain = False

        def arrive(state, remaining, events, retained, seen):
            nonlocal bad, uncertain
            token = (state, remaining)
            if token in seen:
                return
            seen.add(token)
            if not remaining:
                branches.append((replace(world, state=state, pending=retained), events))
                return
            # Distinct resource effects may arrive in either order. Preserve
            # the invariant between arrivals, even if final states coincide.
            for index, pending in enumerate(remaining):
                model.check_limit()
                model.visited += 1
                after = effect(state, pending)
                outcome = guard(after)
                if outcome == "losing":
                    bad = True
                    return
                if outcome == "unknown":
                    uncertain = True
                    continue
                arrive(after, remaining[:index] + remaining[index + 1:],
                       events + [{**_pending_record(pending), "effective_at_tick": tick,
                                  "changed_state": after != state}], retained, seen)
                if bad:
                    return

        for selected in product(*options):
            model.check_limit()
            model.visited += 1
            arrivals = tuple(p for p, commit in zip(world.pending, selected) if commit)
            retained = tuple(p for p, commit in zip(world.pending, selected) if not commit)
            arrive(world.state, arrivals, [], retained, set())
            if bad:
                break
        return branches, bad, uncertain

    def candidates(belief):
        proposed = {}
        possible_unknown = False
        for world in sorted(belief, key=_world_order):
            available, unknown = defender_candidates(model, world.state)
            possible_unknown |= bool(unknown)
            reasons.update(unknown)
            proposed.update({(a["actor"], a["action"], a["resource_id"]): a for a, _ in available})
        common = []
        # Propose from the union, then check actual executability uniformly.
        # A role may be acquired in only one hidden world; restricting it in
        # every world is still permitted, including worlds already contained.
        for token, action in sorted(proposed.items()):
            actor, operation, resource = token
            permitted = True
            for world in belief:
                if any(p.resource == resource for p in world.pending):
                    permitted = False
                    break
                if operation.startswith("kms:"):
                    expected = "Disabled" if operation == "kms:EnableKey" else "PendingDeletion"
                    if world.state.key(resource) != expected:
                        permitted = False
                        break
                decision = model.authorize(world.state, actor, operation, resource)
                if decision.value == "unknown":
                    possible_unknown = True
                    reasons.update(decision.reasons)
                if not decision.allowed:
                    permitted = False
                    break
            if permitted:
                common.append({**action, "effect": "Request an operation whose effectiveness is delayed within the supplied interval",
                               "delay_ticks": delays.get(operation),
                               "guards": [guard for guard in action.get("guards", []) if guard["type"] != "effectiveness"]})
        return common, possible_unknown

    def issue(world, action, tick):
        if action is None:
            return [world], False
        delay = delays.get(action["action"])
        if delay is None:
            reasons.add(f"No declared effect-delay interval for {action['action']}")
            return [], True
        pending = Pending(action["actor"], action["action"], action["resource_id"], tick,
                          tick + delay["min_ticks"], tick + delay["max_ticks"],
                          world.state.key(action["resource_id"]) if action["action"].startswith("kms:") else None)
        branches = []
        if delay["min_ticks"] == 0:
            branches.append(replace(world, state=effect(world.state, pending)))
        if delay["max_ticks"] > 0:
            branches.append(replace(world, pending=world.pending + (pending,)))
        return branches, False

    def transition(token, action):
        elapsed, responses, belief, _ = token
        groups = {}
        traces = {}
        losing_witness = None
        uncertain = False
        for world in sorted(belief, key=_world_order):
            issued, missing = issue(world, action, elapsed)
            uncertain |= missing
            for after_issue in issued:
                state_guard = guard(after_issue.state)
                if state_guard == "losing":
                    return {}, {}, {"reason": "Requested defender effect destroys recovery capability",
                                    "world": _world_record(after_issue)}, uncertain
                if state_guard == "unknown":
                    uncertain = True
                    continue
                attacks = [(None, after_issue.state)]
                if after_issue.attacks_remaining > 0:
                    attacks.extend(model.attacks(after_issue.state))
                    if model.last_attack_unknown:
                        uncertain = True
                        reasons.update(model.last_attack_unknown)
                for attack, attacked in attacks:
                    model.check_limit()
                    counts["evaluated_world_transitions"] += 1
                    model.visited += 1
                    state_guard = guard(attacked)
                    if state_guard == "losing":
                        return {}, {}, {"reason": "Attacker acts before a delayed effect preserves containment",
                                        "attacker_action": attack or {"action": "wait"},
                                        "world": _world_record(replace(after_issue, state=attacked)),
                                        "at_tick": elapsed + 1}, uncertain
                    if state_guard == "unknown":
                        uncertain = True
                        continue
                    after_attack = replace(after_issue, state=attacked,
                                           attacks_remaining=after_issue.attacks_remaining - bool(attack))
                    delivered, bad, unknown = deliver(after_attack, elapsed + 1)
                    uncertain |= unknown
                    if bad:
                        losing_witness = {"reason": "A pending effect destroys recovery capability",
                                          "attacker_action": attack or {"action": "wait"},
                                          "world": _world_record(after_attack), "at_tick": elapsed + 1}
                        return {}, {}, losing_witness, uncertain
                    for successor, events in delivered:
                        history = (successor.history + (successor.state,))[-(lag + 1):]
                        successor = replace(successor, history=history)
                        for offset, historical in enumerate(reversed(history)):
                            observation = (elapsed + 1 - offset, _projection(historical, fields))
                            groups.setdefault(observation, set()).add(successor)
                            if len(groups[observation]) > profile["max_belief_states"]:
                                raise LimitReached("Timed containment exceeded max_belief_states")
                            trace = {"attacker_action": attack or {"action": "wait"}, "completed_effects": events}
                            bucket = traces.setdefault(observation, [])
                            if len(bucket) < 12 and trace not in bucket:
                                bucket.append(trace)
        next_responses = responses - bool(action)
        children = {observation: (elapsed + 1, next_responses, frozenset(worlds), observation)
                    for observation, worlds in groups.items()}
        return children, traces, losing_witness, uncertain

    def solve(token):
        if token in memo:
            return memo[token]
        model.check_limit()
        elapsed, responses, belief, _ = token
        if len(belief) > profile["max_belief_states"]:
            raise LimitReached("Timed containment exceeded max_belief_states")
        counts["maximum_belief_size"] = max(counts["maximum_belief_size"], len(belief))
        counts["evaluated_belief_states"] += 1
        model.visited += 1
        possible_unknown = False
        terminal = True
        for world in sorted(belief, key=_world_order):
            status = guard(world.state)
            if status == "losing":
                memo[token] = "losing"
                diagnostics[token] = {"reason": "A possible hidden state lacks declared recovery capability",
                                      "witness": _world_record(world)}
                return "losing"
            possible_unknown |= status == "unknown"
            contained = world.state.attacker_roles <= world.state.denied_roles
            if not contained:
                moves = model.attacks(world.state)
                covered = all(_coverage_complete(model, role) for role in world.state.attacker_roles)
                contained = not moves and not model.last_attack_unknown and covered
                if not moves and (model.last_attack_unknown or not covered):
                    possible_unknown = True
                    reasons.update(model.last_attack_unknown or {"Attacker policy coverage is incomplete"})
                if (contained and recovery and not strategy_specific
                        and any(value not in {"Enabled", "Disabled", "PendingDeletion", "Deleted"}
                                for _, value in world.state.keys)):
                    # The all-enabled projection covers only known repair
                    # states. An unknown unused key can hide an executable
                    # attack even when another backup supplies recovery.
                    contained = False
                    possible_unknown = True
                    reasons.add("A modeled key state is unknown during conservative recovery containment checking")
                if contained and recovery and not strategy_specific:
                    # Current key-state quiescence can disappear during repair.
                    # Before entering a phase with no further attacker moves,
                    # conservatively test all modeled repairable keys Enabled.
                    # Recovery leaves role/trust/boundary/backup policy state
                    # unchanged; Deleted and unknown keys are not resurrected.
                    repaired = world.state
                    for key, value in world.state.keys:
                        if value in {"Disabled", "PendingDeletion"}:
                            repaired = repaired.key_update(key, "Enabled")
                    if repaired != world.state:
                        resumed_moves = model.attacks(repaired)
                        contained = not resumed_moves and not model.last_attack_unknown
                        if model.last_attack_unknown:
                            possible_unknown = True
                            reasons.update(model.last_attack_unknown)
            terminal &= contained and not world.pending
        if terminal and not possible_unknown:
            if recovery:
                outcome, recovery_token = recovery.enter(token)
                evaluated_recovery_roots.append(recovery_token)
                from .common_recovery import node_id as recovery_node_id
                handoff = {"containment_complete": True, "recovery_root_node_id": recovery_node_id(recovery_token),
                           "reason": ("Every actual recovery prefix preserves containment; common recovery workflow " if strategy_specific else
                                      "Authority remains contained across modeled key repairs and effects are drained; common recovery workflow ") + outcome}
                if outcome == "winning" or not strategy_specific:
                    memo[token] = outcome
                    recovery_roots[token] = recovery_token
                    diagnostics[token] = handoff
                    return outcome
                # Current quiescence can still need a deny before a safe repair
                # strategy exists. A failed/unknown handoff is one rejected
                # choice, not a reason to skip all remaining response actions.
                possible_unknown |= outcome == "unknown"
            else:
                memo[token] = "winning"
                diagnostics[token] = {"terminal": True, "reason": "All possible authorities contained, effects drained and pointwise recovery capability preserved"}
                return "winning"
        if elapsed >= horizon:
            memo[token] = "unknown" if possible_unknown else "losing"
            diagnostics[token] = {"reason": "Containment deadline reached with unresolved hidden authority or pending effects",
                                  "elapsed_ticks": elapsed}
            return memo[token]
        available, candidate_unknown = candidates(belief) if responses > 0 else ([], False)
        possible_unknown |= candidate_unknown
        rejected = []
        for action in [*available, None]:
            model.check_limit()
            counts["evaluated_defender_actions"] += 1
            children, traces, witness, branch_unknown = transition(token, action)
            if witness:
                rejected.append({"action": action or {"action": "wait"}, **witness})
                continue
            defeated = False
            for observation in sorted(children):
                child = children[observation]
                child_outcome = solve(child)
                if child_outcome == "losing":
                    rejected.append({"action": action or {"action": "wait"},
                                     "reason": "An indistinguishable observation branch defeats this common choice",
                                     "observation": _observation_record(observation), "target": _node_id(child),
                                     "child_reason": diagnostics.get(child, {}).get("reason", "Child belief is losing")})
                    defeated = True
                    break
                branch_unknown |= child_outcome == "unknown"
            if defeated:
                continue
            if branch_unknown or not children:
                possible_unknown = True
                continue
            memo[token] = "winning"
            choices[token] = {"defender_action": action or {"action": "wait", "effect": "Advance time without issuing an operation"},
                              "children": children, "traces": traces}
            return "winning"
        memo[token] = "unknown" if possible_unknown else "losing"
        diagnostics[token] = {"reason": "No common observation-compatible bounded containment action succeeds",
                              "rejected_choices": rejected[:12], "rejected_choice_count": len(rejected),
                              "omitted_rejected_choice_count": max(0, len(rejected) - 12)}
        return memo[token]

    structural = model.structural_gaps()
    if not profile["sessions_complete"]:
        structural.append("Complete attacker role-session coverage was not declared")
    for role in initial_roles:
        if role not in model.inventory.principals:
            structural.append(f"Declared initial attacker role was not collected: {role}")
        elif not _coverage_complete(model, role):
            structural.append(f"Initial attacker policy coverage is incomplete: {role}")
    if initial_roles & model.protected:
        structural.append("Initial attacker authority overlaps a declared trusted recovery or restore identity")
    for gap in model.inventory.gaps:
        if not isinstance(gap, dict) or not gap.get("resource_id") or gap.get("resource_id") in model.key_ids | set(model.backups) | model.protected | set(initial_roles):
            structural.append("Relevant inventory collection gaps block the timed containment model")
    try:
        if structural:
            reasons.update(structural)
            outcome = "unknown"
            memo[root] = outcome
            diagnostics[root] = {"reason": "Required session/inventory assumptions are missing"}
        else:
            outcome = solve(root)
        completed = True
    except LimitReached as exc:
        outcome = "unknown"
        limitation = str(exc)
        reasons.add(limitation)

    nodes, edges = [], []
    queue, scheduled = deque([root]), {root}
    omitted_worlds = 0
    omitted_edges = 0
    exported_recovery_roots = []
    while queue and len(nodes) < 250:
        token = queue.popleft()
        elapsed, responses, belief, observation = token
        worlds = sorted(belief, key=_world_order)
        omitted_worlds += max(0, len(worlds) - 16)
        node = {"id": _node_id(token), "elapsed_ticks": elapsed,
                "elapsed_seconds": elapsed * profile["tick_seconds"], "response_actions_remaining": responses,
                "observation": _observation_record(observation), "belief_size": len(belief),
                "possible_worlds": [_world_record(w) for w in worlds[:16]],
                "omitted_world_count": max(0, len(worlds) - 16), "outcome": memo.get(token, "unknown"),
                **diagnostics.get(token, {})}
        choice = choices.get(token)
        if token in recovery_roots:
            exported_recovery_roots.append(recovery_roots[token])
        if choice:
            node["defender_action"] = choice["defender_action"]
            node["guards"] = [{"type": "uniform_authorization", "details": "The same operation is permitted in every possible actual state"},
                              {"type": "pointwise_recovery", "details": "Recovery capability checked after every issue, attacker move and effect arrival"}]
            for observation, child in sorted(choice["children"].items()):
                if len(edges) >= 1500:
                    omitted_edges += 1
                    continue
                edges.append({"source": node["id"], "target": _node_id(child),
                              "observation": _observation_record(observation),
                              "example_environment_outcomes": choice["traces"][observation]})
                if child not in scheduled:
                    scheduled.add(child)
                    queue.append(child)
        nodes.append(node)
    missing_targets = {edge["target"] for edge in edges} - {node["id"] for node in nodes}
    recovery_candidates = list(dict.fromkeys(exported_recovery_roots or recovery_roots.values() or evaluated_recovery_roots))
    recovery_evidence = recovery.export(recovery_candidates[:16]) if recovery else {"enabled": False}
    if recovery:
        reasons.update(recovery.reasons)
        recovery_evidence["root_selection"] = "Selected containment policy leaves" if exported_recovery_roots else "Evaluated recovery leaves for rejected or unresolved containment choices"
        recovery_evidence["omitted_root_count"] = max(0, len(recovery_candidates) - 16)
        recovery_evidence["graph_complete"] &= len(recovery_candidates) <= 16
        recovery_evidence["model_status"] = {"winning": "winning_within_model", "losing": "no_winning_strategy", "unknown": "unknown"}[outcome]
        recovery_evidence["synthesis_complete"] = completed
    model_recovery_verified = bool(recovery and completed and outcome == "winning")
    rto_comparison = {"status": "not_requested"}
    if recovery and model.contract.get("rto_minutes") is not None:
        from .analysis import timestamp
        incident = timestamp(model.contract.get("incident_at"))
        origin = model.inventory.collected_at
        if incident is None or origin is None or origin < incident:
            rto_comparison = {"status": "unknown", "reason": "The incident-to-snapshot time origin is not established"}
        else:
            precontainment = (origin - incident).total_seconds()
            total = precontainment + profile["recovery"]["deadline_ticks"] * profile["tick_seconds"]
            rto_comparison = {"status": "meets" if total <= model.contract["rto_minutes"] * 60 else "exceeds",
                              "precontainment_seconds": precontainment, "declared_incident_to_validation_seconds": total,
                              "rto_seconds": model.contract["rto_minutes"] * 60,
                              "scope": "Supplied model deadline comparison, separate from measured restore evidence"}
    certificate = {}
    if model.bounds.get("strategy_certificate") is True:
        from .certificates import capture_strategy
        certificate["strategy_certificate"] = capture_strategy(
            model, root, choices, recovery_roots, recovery, outcome=outcome, completed=completed,
            node_id=_node_id, observation_record=_observation_record)
    return {"status": "conditional_unverified", "mode": "B", "model_status": {
                "winning": "winning_within_model", "losing": "no_winning_strategy", "unknown": "unknown"}[outcome],
            "model_winning": outcome == "winning", "synthesis_complete": completed,
            "actual_aws_mode_b_verified": False, "automatically_executable": False,
            "recovery_strategy_verified": False, "overall_restore_deadline_verified": False,
            "goal": "containment_and_validated_recovery" if recovery else "containment",
            "model_recovery_strategy_verified": model_recovery_verified,
            "model_overall_restore_deadline_verified": model_recovery_verified,
            "model_rto_verified": bool(model_recovery_verified and rto_comparison["status"] == "meets"),
            "handoff_durability": {
                "enabled": bool(recovery),
                **({"mode": profile.get("recovery_containment", "conservative"),
                "checks_all_repairable_keys": bool(recovery and not strategy_specific),
                "recovery_prefix_containment_checked": bool(recovery and strategy_specific and recovery.safety_counts["evaluated_checks"])} if "recovery_containment" in profile else {}),
                "criterion": "Effective attacker-role denies or no supported attack at handoff and every actual recovery effect prefix" if strategy_specific else "Effective attacker-role denies or no supported attack in current and all-repairable-keys-Enabled states",
                "scope": "Strategy-specific safety over every actual selected recovery effect and declared timing/outcome branch; unused keys are not hypothetically enabled; finite-action model only" if strategy_specific else "Conservative sufficient condition across all modeled keys, including unused backup alternatives; no_winning_strategy concerns this strengthened objective, not every strategy-specific repair path",
                "deleted_or_unknown_keys_resurrected": False,
            },
            "contract_rto_comparison": rto_comparison,
            "time_origin": {"tick_zero": "inventory.collected_at", "timestamp": model.inventory.collected_at.isoformat() if model.inventory.collected_at else None},
            "recovery_workflow": recovery_evidence,
            **certificate,
            "horizon_ticks": horizon, "tick_seconds": profile["tick_seconds"], "profile": profile,
            **counts, "root_node_id": _node_id(root), "policy": {"nodes": nodes, "edges": edges},
            "graph_complete": not queue and not missing_targets and not omitted_edges,
            "world_evidence_complete": omitted_worlds == 0, "omitted_world_count": omitted_worlds,
            "omitted_target_count": len(missing_targets), "omitted_edge_count": omitted_edges,
            "bounds": {"response_actions": response_bound, "attacker_actions": model.bounds["attack_depth"],
                       "shared_total_state_limit": model.bounds["max_states"], "shared_timeout_seconds": model.bounds["timeout_seconds"]},
            "scheduler": "One common defender request or wait; all zero-time and delayed effect choices; one atomic attacker action or wait per tick; remaining effects delivered adversarially; timestamped observation with bounded lag",
            "quantifiers": "One defender choice per belief must preserve pointwise recovery capability for every modeled attacker, propagation and observation branch"
                           + (" and achieve observed completed restoration and passed validation against every declared recovery outcome before the absolute deadline" if recovery else ""),
            "timing_scope": ("Containment preserved through every actual recovery effect under the strategy-specific criterion; common observed recovery before a declared absolute deadline; conditional local model only" if strategy_specific else "Durable containment under the conservative handoff criterion followed by a common asynchronous recovery workflow within a declared absolute deadline; conditional local model only") if recovery else "Declared discrete containment deadline; no asynchronous restore, common hidden-state recovery strategy or overall restore deadline is established",
            "assumptions": ["Initial snapshot is the exact state at tick zero", "Declared initial attacker role sessions are complete; future modeled role acquisitions remain possible",
                            "Accepted defender writes can finish after issuer authority is revoked", "Attacker operations are atomic and complete once per tick at most",
                            "No initial in-flight operation, physical key destruction or other unmodeled service timer is included",
                            "Recovery credential availability is assumed through the declared tick; expiry or renewal outside that interval is unsupported" if recovery else "Session expiration is not modeled",
                            "Pending key operations fail without effect if their expected service state changed", "Defender effects targeting the same pending resource cannot overlap",
                            "Observations report the selected fields at a known timestamp within the supplied lag", "Timing intervals are supplied model assumptions, not AWS guarantees"]
                           + (["Recovery starts only after containment of every possible world and drainage of pending effects",
                               "Every actual recovery state/effect prefix must keep every held attacker role denied or without a supported executable attack, independent of remaining attack budget; unknown key/authority facts cannot establish this predicate" if strategy_specific else "Joint handoff requires denied attacker roles or no supported attack across the conservative all-repairable-keys-Enabled state; temporary key-state quiescence is insufficient",
                               "Recovery requests are serialized; one restore job per branch, with no retries or new attacker operations after effective containment",
                               "WaitForRestoreCompletion represents an autonomous environment event, not an AWS API",
                               "Job observations require a common actor authorized for backup:DescribeRestoreJob; application outcomes follow the supplied validation contract"] if recovery else []),
            "unknown_reasons": sorted(reasons), "limit_reached": limitation,
            "duration_seconds": round(monotonic() - started, 4)}
