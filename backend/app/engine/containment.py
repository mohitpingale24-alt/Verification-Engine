"""Finite adversarial containment synthesis over observed cloud resources.

The scheduler is fully observable, defender-first, alternating, and atomic.
Policy writes in this model are *completed effective* writes. AWS observation,
session enumeration, and propagation conformance remain separate obligations.
"""
from __future__ import annotations

from collections import deque
from dataclasses import replace
import hashlib
import json
from time import monotonic

from .inventory import arn


def state_evidence(state) -> dict:
    return {"key_states": [{"resource_id": identity, "state": value} for identity, value in state.keys],
            "deleted_resources": sorted(state.deleted), "removed_vault_locks": sorted(state.unlocked),
            "effective_denied_roles": sorted(state.denied_roles), "key_policy_recovery_denies": sorted(state.denied_keys),
            "attacker_roles": sorted(state.attacker_roles), "modified_role_trust": sorted(state.changed_trust),
            "removed_permissions_boundaries": sorted(state.removed_boundaries)}


def node_id(token) -> str:
    state, response_remaining, attack_remaining = token
    encoded = json.dumps({"state": state_evidence(state), "response_remaining": response_remaining,
                          "attack_remaining": attack_remaining}, sort_keys=True, separators=(",", ":"))
    return "state-" + hashlib.sha256(encoded.encode()).hexdigest()[:20]


def _coverage_complete(model, principal: str) -> bool:
    coverage = model.inventory.principals.get(principal, {}).get("coverage", {})
    return (coverage.get("identity_policies_complete") is True and coverage.get("boundary_complete") is True
            and all(coverage.get(k) in {"absent", "not_applicable"} for k in ("scp", "rcp"))
            and coverage.get("session_policies") in {"absent", "not_applicable", "complete"})


def recovery_containment_status(model, state) -> tuple[str, tuple[str, ...]]:
    """Current finite-action quiescence, independent of attack search budget.

    The recovery strategy must preserve this predicate at every effect prefix.
    Missing physical service states cannot establish unavailable attacks.
    This says nothing about attacker operations outside the finite library.
    """
    if state.attacker_roles & model.protected:
        return "unknown", ("Attacker authority overlaps a declared trusted recovery or restore identity",)
    if state.attacker_roles <= state.denied_roles:
        return "winning", ()
    moves = model.attacks(state)
    if moves:
        return "losing", ("Recovery state enables a supported attacker action: " + moves[0][0]["action"],)
    missing = set(model.last_attack_unknown)
    if any(not _coverage_complete(model, role) for role in state.attacker_roles):
        missing.add("Attacker policy coverage is incomplete during recovery")
    if any(value not in {"Enabled", "Disabled", "PendingDeletion", "Deleted"} for _, value in state.keys):
        missing.add("A modeled key state is unknown during recovery containment checking")
    return ("unknown", tuple(sorted(missing))) if missing else ("winning", ())


def defender_candidates(model, state) -> tuple[list[tuple[dict, object]], list[str]]:
    candidates = []
    unknown = []
    for actor in sorted(model.trusted):
        for target in sorted(state.attacker_roles - state.denied_roles):
            model.check_limit()
            if ":role/" not in target:
                unknown.append(f"Containment supports IAM roles; target principal is unsupported: {target}")
                continue
            if actor == target:
                continue
            decision = model.authorize(state, actor, "iam:PutRolePolicy", target)
            if decision.value == "unknown":
                unknown.extend(f"Responder {actor} restricting {target}: {r}" for r in decision.reasons)
            if decision.allowed:
                action = {"actor": actor, "action": "iam:PutRolePolicy", "resource_id": target,
                          "resource_arn": target, "effect": "Completed effective explicit deny of all operations for this role",
                          "policy_document": {"Version": "2012-10-17", "Statement": [{"Sid": "ContainmentDeny", "Effect": "Deny", "Action": "*", "Resource": "*"}]},
                          "guards": [{"type": "authorization", "principal_arn": actor, "action": "iam:PutRolePolicy", "resource_arn": target, "decision": "allow", "context": model.context(actor)},
                                     {"type": "actor_retention", "details": "Target differs from the acting recovery identity"},
                                     {"type": "effectiveness", "details": "Atomic model requires the deny to be effective before the attacker turn; AWS needs separate observation evidence"}]}
                candidates.append((action, replace(state, denied_roles=state.denied_roles | {target})))
        for key_id in sorted(model.key_ids):
            model.check_limit()
            value = state.key(key_id)
            operation = "kms:CancelKeyDeletion" if value == "PendingDeletion" else "kms:EnableKey" if value == "Disabled" else None
            if not operation:
                continue
            decision = model.authorize(state, actor, operation, key_id)
            if decision.value == "unknown":
                unknown.extend(f"Responder {actor} repairing {key_id}: {r}" for r in decision.reasons)
            if decision.allowed:
                next_value = "Disabled" if operation == "kms:CancelKeyDeletion" else "Enabled"
                resource = model.inventory.get(key_id)
                action = {"actor": actor, "action": operation, "resource_id": key_id,
                          "resource_arn": arn(resource) if resource else key_id, "effect": f"Key becomes {next_value}",
                          "guards": [{"type": "authorization", "principal_arn": actor, "action": operation, "resource_arn": arn(resource) if resource else key_id,
                                      "decision": "allow", "context": model.context(actor)},
                                     {"type": "service_state", "resource_id": key_id, "expected": value}]}
                candidates.append((action, state.key_update(key_id, next_value)))
    return candidates, sorted(set(unknown))


def synthesize_containment(model) -> dict:
    """Compute existential defender choices against every modeled attacker move.

    An attacker can always wait, consuming a response round but no attack action.
    Every initial and intermediate state must satisfy the repair-aware oracle.
    """
    # Import lazily to avoid coupling the analysis module import to this module.
    from .analysis import LimitReached

    started = monotonic()
    response_bound = model.bounds["recovery_depth"]
    attack_bound = model.bounds["attack_depth"]
    root_token = (model.initial, response_bound, attack_bound)
    memo = {}
    choices = {}
    diagnostics = {}
    unknown_reasons = set()
    examined = 0
    defender_action_count = 0
    attacker_branch_count = 0
    completed = False
    limitation = None
    structural_gaps = model.structural_gaps()

    def solve(token):
        nonlocal examined, defender_action_count, attacker_branch_count
        if token in memo:
            return memo[token]
        model.check_limit()
        state, responses, attacks = token
        model.visited += 1
        examined += 1
        invariant, recovery_plans = model.plan_recovery(state, complete=False)
        if invariant != "holds":
            if invariant == "unknown":
                unknown_reasons.update(reason for plan in recovery_plans for reason in plan.get("unmet", []))
            outcome = "unknown" if invariant == "unknown" else "losing"
            memo[token] = outcome
            diagnostics[token] = {"reason": "Repair-and-restore capability is unknown" if outcome == "unknown" else "Repair-and-restore capability is not preserved", "recovery_status": invariant}
            return outcome
        if state.attacker_roles <= state.denied_roles:
            memo[token] = "winning"
            diagnostics[token] = {"terminal": True, "reason": "Every acquired attacker role has an effective deny; recovery remains executable"}
            return "winning"
        # No effective deny is needed for an identity with provably no move in
        # the finite operation library. Missing policy layers cannot establish
        # this terminal predicate.
        moves = model.attacks(state)
        attacker_unknown = set(model.last_attack_unknown)
        attacker_coverage_complete = all(_coverage_complete(model, role) for role in state.attacker_roles)
        initial_containment_unknown = not moves and (bool(attacker_unknown) or not attacker_coverage_complete)
        if not moves and not attacker_unknown and attacker_coverage_complete:
            memo[token] = "winning"
            diagnostics[token] = {"terminal": True, "reason": "All attacker roles provably lack an operation in the finite action library; recovery remains executable"}
            return "winning"
        if responses <= 0:
            memo[token] = "unknown" if initial_containment_unknown else "losing"
            if initial_containment_unknown:
                unknown_reasons.update(attacker_unknown or {"Attacker coverage is incomplete; existing containment cannot be established"})
            diagnostics[token] = {"reason": "Response action bound exhausted with unverified existing containment" if initial_containment_unknown else "Response action bound exhausted before containment"}
            return memo[token]
        candidates, defender_unknown = defender_candidates(model, state)
        possible_unknown = bool(defender_unknown) or initial_containment_unknown
        unknown_reasons.update(defender_unknown)
        if initial_containment_unknown:
            unknown_reasons.update(attacker_unknown or {"Attacker coverage is incomplete; existing containment cannot be established"})
        rejected = []
        for action, after_defender in candidates:
            model.check_limit()
            defender_action_count += 1
            # This guard establishes the invariant immediately after the
            # defender operation, before any attacker response is hidden.
            preserved, plans = model.plan_recovery(after_defender, complete=False)
            if preserved == "violation":
                rejected.append({"action": action, "reason": "Defender operation destroys declared recovery capability"})
                continue
            if preserved == "unknown":
                possible_unknown = True
                unknown_reasons.update(reason for plan in plans for reason in plan.get("unmet", []))
                continue
            action = {**action, "guards": action["guards"] + [{"type": "recovery_invariant", "status": "holds", "details": "Complete repair-and-restore oracle after this action"}]}
            if after_defender.attacker_roles <= after_defender.denied_roles:
                child = (after_defender, responses - 1, attacks)
                if solve(child) == "winning":
                    choices[token] = {"defender_action": action, "after_defender": state_evidence(after_defender),
                                      "branches": [{"attacker_action": {"action": "wait", "effect": "No remaining acquired attacker role can act"}, "target": child}]}
                    memo[token] = "winning"
                    return "winning"
            responses_to_check = [(None, after_defender)]
            branch_unknown = set()
            if attacks > 0:
                successors = model.attacks(after_defender)
                branch_unknown = set(model.last_attack_unknown)
                responses_to_check.extend(successors)
            branches = []
            defeated = False
            unknown_branch = bool(branch_unknown)
            for attacker_action, successor in responses_to_check:
                model.check_limit()
                attacker_branch_count += 1
                child = (successor, responses - 1, attacks - (1 if attacker_action else 0))
                child_outcome = solve(child)
                branches.append({"attacker_action": attacker_action or {"action": "wait", "effect": "Attacker waits through this response round"}, "target": child})
                if child_outcome == "losing":
                    defeated = True
                    rejected.append({"action": action, "attacker_response": attacker_action or {"action": "wait"}, "reason": "This attacker branch defeats the defender choice", "target": node_id(child)})
                    break
                if child_outcome == "unknown":
                    unknown_branch = True
            if defeated:
                continue
            if unknown_branch:
                possible_unknown = True
                unknown_reasons.update(branch_unknown)
                continue
            choices[token] = {"defender_action": action, "after_defender": state_evidence(after_defender), "branches": branches}
            memo[token] = "winning"
            return "winning"
        memo[token] = "unknown" if possible_unknown else "losing"
        diagnostics[token] = {"reason": "Unverified authority or attacker branches prevent a conclusion" if possible_unknown else "Every permitted defender choice is defeated or unavailable", "rejected_choices": rejected[:16]}
        return memo[token]

    try:
        if structural_gaps:
            outcome = "unknown"
            unknown_reasons.update(structural_gaps)
            memo[root_token] = "unknown"
            diagnostics[root_token] = {"reason": "Required incident/inventory structural facts are missing", "structural_gaps": structural_gaps}
        else:
            outcome = solve(root_token)
        completed = True
    except LimitReached as exc:
        outcome = "unknown"
        limitation = str(exc)
        unknown_reasons.add(limitation)
    status = {"winning": "winning_within_model", "losing": "no_winning_strategy", "unknown": "unknown"}[outcome]
    nodes = []
    edges = []
    queue = deque([root_token])
    scheduled = {root_token}
    exported = set()
    omitted_edges = 0
    while queue and len(nodes) < 500:
        token = queue.popleft()
        if token in exported:
            continue
        exported.add(token)
        state, responses, attacks = token
        choice = choices.get(token)
        node = {"id": node_id(token), "state": state_evidence(state), "response_actions_remaining": responses,
                "attacker_actions_remaining": attacks, "outcome": memo.get(token, "unknown"),
                **diagnostics.get(token, {})}
        if choice:
            node["defender_action"] = choice["defender_action"]
            node["after_defender_state"] = choice["after_defender"]
            for branch in choice["branches"]:
                target = branch["target"]
                if len(edges) >= 5000:
                    omitted_edges += 1
                    continue
                edges.append({"source": node["id"], "target": node_id(target), "attacker_action": branch["attacker_action"]})
                if target not in scheduled:
                    scheduled.add(target)
                    queue.append(target)
        nodes.append(node)
    omitted_targets = sorted({edge["target"] for edge in edges} - {node["id"] for node in nodes})
    roles = sorted({step["actor"] for node in nodes if (step := node.get("defender_action"))})
    return {"status": "conditional_unverified", "mode": "B", "winning": False,
            "atomic_model_status": status, "atomic_model_winning": outcome == "winning",
            "synthesis_complete": completed, "root_node_id": node_id(root_token), "policy": {"nodes": nodes, "edges": edges},
            "graph_complete": not queue and not omitted_targets and not omitted_edges, "graph_node_limit": 500,
            "graph_edge_limit": 5000, "omitted_edge_count": omitted_edges,
            "omitted_target_ids": omitted_targets[:100], "omitted_target_count": len(omitted_targets), "evaluated_game_states": examined,
            "evaluated_defender_actions": defender_action_count, "evaluated_attacker_branches": attacker_branch_count,
            "acting_recovery_principals": roles, "initial_attacker_roles": sorted(model.initial.attacker_roles),
            "initial_recovery_principals": sorted(model.trusted), "bounds": {"response_actions": response_bound, "attacker_actions": attack_bound,
                                                                          "shared_total_state_limit": model.bounds["max_states"], "shared_timeout_seconds": model.bounds["timeout_seconds"]},
            "scheduler": "Fully observable, defender first, alternating atomic completed operations; attacker may wait or perform each modeled move",
            "timing_mode": "Untimed action bounds; observed restore duration does not establish a total containment-time guarantee",
            "quantifiers": "A defender action is selected only when every modeled attacker response preserves recovery and permits bounded containment",
            "actual_aws_mode_b_verified": False, "automatically_executable": False,
            "required_live_guards": ["Authenticated independent recovery sessions and every acquired attacker session are enumerated",
                                     "Installed role denies are observed effective for existing and future sessions before the modeled next attacker turn",
                                     "Resource state and supported request context observations are sufficiently fresh",
                                     "Restore completion and application validation are observed with timing evidence"],
            "reason": "The computed conditional policy is verified only in the exported finite atomic model; AWS session, propagation and observation semantics remain unverified",
            "unknown_reasons": sorted(unknown_reasons), "limit_reached": limitation,
            "duration_seconds": round(monotonic() - started, 4)}
