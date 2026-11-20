"""Finite weighted MaxSMT/CEGIS control selection with full re-verification.

Controls are reviewable proposed permissions-boundary changes. The engine never
installs them. Optimality is conditional on the enumerated control set and model.
"""
from __future__ import annotations

from copy import deepcopy
from itertools import combinations
from time import monotonic
import math

from .analysis import Model, analyze_inventory
from .inventory import Inventory, arn
from .policy import document

try:
    import z3
except ImportError:  # The packaged project installs z3-solver; safe fallback for imports.
    z3 = None


def candidate_controls(snapshot: dict, contract: dict) -> list[dict]:
    inventory = Inventory(snapshot)
    actor = contract.get("compromised_principal_arn", "")
    controls = []

    def add(identity, title, actions, resources, cost):
        controls.append({"id": identity, "title": title, "cost": cost, "principal_arn": actor,
                         "actions": actions, "resource_arns": sorted(set(resources)),
                         "kind": "permissions_boundary_deny",
                         "deployment_guard": "An independently authorized administrator must merge the restriction into the existing boundary; review complete effective policies and propagation before use"})

    keys = set(contract.get("required_key_ids", []))
    for backup_id in contract.get("backup_ids", []):
        keys.update(inventory.backup_keys(backup_id, []))
        backup = inventory.get(backup_id)
        if not backup:
            continue
        if backup.get("type") == "recovery_point":
            add(f"protect-backup:{backup_id}", f"Deny recovery-point deletion: {backup.get('name') or backup_id}",
                ["backup:DeleteRecoveryPoint"], [arn(backup)], 3)
            vault = inventory.vault(backup_id)
            if vault and not any(c["id"] == f"preserve-vault-lock:{vault['id']}" for c in controls):
                add(f"preserve-vault-lock:{vault['id']}", f"Deny vault-lock removal: {vault.get('name') or vault['id']}",
                    ["backup:DeleteBackupVaultLockConfiguration"], [arn(vault)], 2)
        elif backup.get("type") == "ebs_snapshot":
            add(f"protect-snapshot:{backup_id}", "Deny direct snapshot deletion", ["ec2:DeleteSnapshot"], [arn(backup)], 3)
    for key_id in sorted(keys):
        key = inventory.get(key_id)
        if key:
            add(f"protect-key:{key['id']}", f"Deny destructive key administration: {key.get('name') or key['id']}",
                ["kms:DisableKey", "kms:ScheduleKeyDeletion", "kms:PutKeyPolicy"], [arn(key)], 4)
    targets = [p for p in (contract.get("recovery_principal_arn"), contract.get("independent_recovery_principal_arn"),
                          contract.get("destination", {}).get("restore_role_arn")) if p]
    if targets:
        add("preserve-recovery-authority", "Deny changes to recovery and restore role authority",
            ["iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy", "iam:DeleteRolePermissionsBoundary", "iam:PutRolePermissionsBoundary"], targets, 5)
    if any(p != actor for p in inventory.principals):
        add("restrict-role-assumption", "Deny role assumption by the compromised role", ["sts:AssumeRole"], ["*"], 6)
    return controls


def apply_controls(snapshot: dict, selected: list[dict]) -> dict:
    copied = deepcopy(snapshot)
    payload = copied.get("payload", copied)
    principals = {p["arn"]: p for p in payload.get("principals", [])}
    for control in selected:
        principal = principals.get(control["principal_arn"])
        if not principal:
            continue
        boundary = document(principal.get("permissions_boundary"))
        if not isinstance(boundary, dict):
            boundary = {"Version": "2012-10-17", "Statement": [{"Sid": "BoundaryMaximum", "Effect": "Allow", "Action": "*", "Resource": "*"}]}
        else:
            boundary = deepcopy(boundary)
        statements = boundary.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        statements += [
            {"Sid": "CloudSentinelProposedRestriction", "Effect": "Deny", "Action": control["actions"], "Resource": control["resource_arns"]},
            {"Sid": "CloudSentinelBoundarySelfProtection", "Effect": "Deny", "Action": ["iam:DeleteRolePermissionsBoundary", "iam:PutRolePermissionsBoundary"], "Resource": control["principal_arn"]}]
        boundary["Statement"] = statements
        principal["permissions_boundary"] = boundary
        # The proposed boundary is an exact document, but installing it never
        # fills missing identity/session/Organizations evidence.
        principal.setdefault("coverage", {})["boundary_complete"] = True
    return copied


def operational_checks(snapshot: dict, contract: dict) -> tuple[str, list[dict]]:
    model = Model(snapshot, contract, {})
    checks = []
    for requirement in contract.get("required_operations", []):
        if not isinstance(requirement, dict):
            checks.append({"status": "unknown", "reason": "Malformed required operation"})
            continue
        principal = requirement.get("principal_arn", "")
        resource_arn = requirement.get("resource_arn", "")
        # Use the same resource-aware request route as attack/recovery checks.
        # In particular, a Backup point is governed by its vault access policy.
        decision = model.authorize(model.initial, principal, requirement.get("action", ""),
                                   resource_arn, requirement.get("context", {}))
        checks.append({**requirement, "status": decision.value, "reasons": list(decision.reasons)})
    return ("violation" if any(c["status"] == "deny" for c in checks) else "unknown" if any(c["status"] == "unknown" for c in checks) else "holds"), checks


def synthesize_hardening(snapshot: dict, contract: dict, bounds: dict | None = None,
                         controls: list[str] | None = None, weights: dict | None = None) -> dict:
    started = monotonic()
    bounds = bounds or {}
    timeout = max(.01, min(float(bounds.get("timeout_seconds", 60)), 300))
    deadline = started + timeout
    available = candidate_controls(snapshot, contract)
    allowed_ids = set(controls) if controls is not None else {c["id"] for c in available}
    invalid_ids = allowed_ids - {c["id"] for c in available}
    choices = [c for c in available if c["id"] in allowed_ids]
    if len(choices) > 24:
        choices = choices[:24]
        invalid_ids.add("Candidate limit exceeded (24); reduce selected recovery alternatives")
    for c in choices:
        cost = (weights or {}).get(c["id"], c["cost"])
        if not isinstance(cost, (int, float)) or not math.isfinite(cost) or cost <= 0:
            invalid_ids.add(f"Invalid positive finite weight for {c['id']}")
        else:
            c["cost"] = float(cost)
    initial_bounds = {**bounds, "timeout_seconds": max(.01, deadline - monotonic())}
    baseline = analyze_inventory(snapshot, contract, initial_bounds)
    baseline_status = baseline["status"]
    if invalid_ids:
        baseline["status"] = "unknown"
        baseline["hardening"] = {"status": "unknown", "reason": "Unknown control IDs or invalid weights", "details": sorted(invalid_ids), "available_controls": available, "selected_controls": [], "applied_to_aws": False}
        return baseline
    history = []
    verification_count = 0
    selected_ids = []
    best = None
    operational = []
    optimizer = None
    variables = []
    if z3 is not None:
        optimizer = z3.Optimize()
        variables = [z3.Bool(f"control_{i}") for i in range(len(choices))]
        optimizer.minimize(z3.Sum([z3.If(v, z3.RealVal(str(c["cost"])), 0) for v, c in zip(variables, choices)]))
    fallback_candidates = None
    if optimizer is None:
        if len(choices) > 16:
            baseline["hardening"] = {"status": "unknown", "reason": "Z3 is unavailable and exhaustive candidate set is too large", "available_controls": available, "selected_controls": [], "applied_to_aws": False}
            baseline["status"] = "unknown"
            return baseline
        fallback_candidates = sorted([tuple(group) for n in range(len(choices) + 1) for group in combinations(range(len(choices)), n)], key=lambda group: (sum(choices[i]["cost"] for i in group), len(group), group))
    reason = "No candidate preserving required operations satisfies the selected bounded property"
    iteration_limit = min(4096, max(16, int(bounds.get("max_hardening_iterations", 512))))
    counterexamples = []
    for iteration in range(iteration_limit):
        remaining = deadline - monotonic()
        if remaining <= .005:
            reason = "Hardening exceeded the shared verification timeout"
            break
        if optimizer is not None:
            optimizer.set(timeout=max(1, int(remaining * 1000)))
            answer = optimizer.check()
            if answer == z3.unsat:
                break
            if answer != z3.sat:
                reason = f"MaxSMT did not complete: {optimizer.reason_unknown()}"
                break
            solution = optimizer.model()
            group = tuple(i for i, variable in enumerate(variables) if z3.is_true(solution.eval(variable, model_completion=True)))
        else:
            if not fallback_candidates:
                break
            group = fallback_candidates.pop(0)
        selection = [choices[i] for i in group]
        proposed = apply_controls(snapshot, selection)
        operation_status, operational = operational_checks(proposed, contract)
        if operation_status == "violation":
            result = None
            outcome = "required_operations_violated"
        else:
            result = analyze_inventory(proposed, contract, {**bounds, "timeout_seconds": max(.01, deadline - monotonic())})
            verification_count += 1
            outcome = result["status"] if operation_status == "holds" else "required_operations_unknown"
        history.append({"iteration": iteration + 1, "selected_control_ids": [c["id"] for c in selection], "cost": sum(c["cost"] for c in selection), "verification": outcome,
                        "attack_states": result["summary"]["attack_states"] if result else 0})
        if result and outcome == "holds_within_bounds":
            best = result
            selected_ids = [c["id"] for c in selection]
            break
        if result:
            counterexamples.extend(result["attack_sequences"][:4])
        if optimizer is not None:
            # Exact exclusion is a sound CEGIS refinement even when controls
            # interact or kill legitimate workflows. Do not assume a fix for
            # the first witness eliminates every other attack.
            optimizer.add(z3.Or([z3.Not(v) if i in group else v for i, v in enumerate(variables)]))
        if result and result["status"] == "unknown":
            reason = "Incomplete semantics or evidence prevent complete re-verification"
            # Unknown candidates cannot be used in the optimality proof: one
            # could be a cheaper successful configuration. Do not skip them
            # and subsequently claim a verified minimum.
            break
        if operation_status == "unknown":
            reason = "Required legitimate operation permissions are unverified"
            break
    result = best or baseline
    selected = [c for c in choices if c["id"] in selected_ids]
    result["hardening"] = {"status": "verified_candidate" if best else "unknown" if "timeout" in reason.lower() or "incomplete" in reason.lower() or "unverified" in reason.lower() else "no_feasible_candidate",
                           "reason": "Minimum cost in the enumerated control set after complete bounded re-verification" if best else reason,
                           "baseline_status": baseline_status, "available_controls": available, "candidate_controls": choices,
                           "selected_controls": selected, "total_cost": sum(c["cost"] for c in selected) if best else None,
                           "objective": "Positive weighted cost subject to bounded Mode A and required operation preservation",
                           "optimizer": "Z3 weighted MaxSMT with CEGIS exact candidate exclusions" if optimizer is not None else "Exhaustive finite weighted candidate enumeration with re-verification",
                           "iterations": history, "verification_count": verification_count,
                           "required_operation_checks": operational, "counterexamples_retained": counterexamples[:12],
                           "optimal_within_candidates": bool(best), "global_cloud_optimum": False,
                           "applied_to_aws": False, "duration_seconds": round(monotonic() - started, 4),
                           "proposed_boundary_changes": [{"principal_arn": c["principal_arn"], "deny_actions": c["actions"], "resource_arns": c["resource_arns"], "self_protection": ["iam:DeleteRolePermissionsBoundary", "iam:PutRolePermissionsBoundary"]} for c in selected]}
    if not best:
        result["status"] = "unknown"
        result["summary"]["label"] = "No completely verified hardening configuration returned"
    result["summary"]["hardening_control_count"] = len(selected)
    return result
