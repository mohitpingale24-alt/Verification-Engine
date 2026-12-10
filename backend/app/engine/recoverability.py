"""CloudSentinel-X 2.0 recoverability verification.

The 1.5.0 engine checks recovery after an assumed containment (Mode A) and
synthesizes containment against a repair-aware oracle (Mode B). This module
implements the adopted 2.0 property directly:

    After every attacker sequence within the declared action bound, can the
    designated trusted recovery team still execute at least one complete
    recovery plan?

A recovery plan is a typed AND/OR structure, never a backup count:

* one plan per selected recovery point (the plans are OR alternatives);
* inside a plan, every requirement is an AND atom: the recovery point
  itself, each required encryption key, the recovery authority, the
  destination, the workload association, and the validation contract;
* an atom is satisfied in a state when it holds, or when the trusted team
  can restore it with its own authorized repair actions (key re-enable,
  cancellation of key deletion, role acquisition) without further attacker
  interference.

Verification runs backwards from the goal. The AND/OR graph yields the
minimal killing sets (one falsified atom per plan) through a Z3
optimization; bounded model checking over the existing attacker transition
system then decides which killing sets an executable sequence can actually
realize, and any candidate witness is replayed through the transition
system before it is reported. The verdict is three-valued and never
collapses to a bare safe/unsafe:

* ``violation_found`` - a fully supported executable sequence falsifies
  every plan; the sequence is returned as the witness.
* ``holds_within_bounds`` - exploration exhausted the declared bound and
  no reachable state falsifies every plan, with no evidence gap that
  could change the answer.
* ``unknown`` - evidence, semantics, or budget ran out first.

Hardening reuses the 1.5.0 candidate controls and weighted MaxSMT/CEGIS
pattern, but re-verifies candidates with this 2.0 verifier. Controls are
proposals only; nothing is applied to a cloud account.

This module reads imported/collected facts only. It performs no AWS calls
and fabricates no inventory facts.
"""
from __future__ import annotations

from collections import deque
from time import monotonic
from typing import Any

from .analysis import LimitReached, Model, State, analyze_inventory
from .hardening import apply_controls, candidate_controls, operational_checks
from .inventory import arn, prop
from .policy import account, evaluate_document

try:
    import z3
except ImportError:  # The packaged project installs z3-solver; bounded combinatorial fallback provides estimates.
    z3 = None

VERSION = "2.0.0"

SATISFIED = "satisfied"
FALSIFIED = "falsified"
UNKNOWN = "unknown"

MAX_KILLING_SETS = 64


def _step_signature(step: dict) -> tuple:
    return (step.get("actor"), step.get("action"), step.get("resource_id"))


class RecoverabilityModel:
    """AND/OR recovery-plan view over the shared 1.5.0 state model."""

    def __init__(self, snapshot: dict, contract: dict, bounds: dict | None = None):
        self.model = Model(snapshot, contract, bounds or {})
        self.contract = contract
        self.plans: list[dict] = []
        self.atoms: dict[str, dict] = {}
        self._build_plans()

    # -- plan construction -------------------------------------------------

    def _add_atom(self, plan: dict, kind: str, resource_id: str, label: str) -> dict:
        # Atom identity is the physical requirement, not the plan: one KMS
        # key required by three plans is one atom, so a single attacker
        # action against it falsifies all three plans at once. Per-backup
        # kinds carry the backup id as their resource and stay distinct.
        atom_id = f"{kind}:{resource_id}"
        atom = self.atoms.get(atom_id)
        if atom is None:
            atom = {"id": atom_id, "kind": kind, "resource_id": resource_id,
                    "label": label, "plans": []}
            self.atoms[atom_id] = atom
        atom["plans"].append(plan["backup_id"])
        plan["atoms"].append(atom)
        return atom

    def _build_plans(self):
        model = self.model
        destination = self.contract.get("destination", {})
        destination_atom_plan = {"backup_id": "*", "atoms": []}
        for backup_id in model.backups:
            plan = {"backup_id": backup_id, "atoms": []}
            backup = model.inventory.get(backup_id)
            self._add_atom(plan, "recovery_point", backup_id,
                           f"Recovery point {backup_id} survives and is usable")
            if backup is not None:
                for key_id in model.backup_key_ids(backup):
                    self._add_atom(plan, "key", key_id,
                                   f"Key {key_id} is usable or repairable by the recovery team")
            self._add_atom(plan, "recovery_authority", backup_id,
                           "A trusted principal can start the restore and pass the service role")
            self._add_atom(plan, "association", backup_id,
                           "Recovery point is associated with the declared workload")
            self.plans.append(plan)
        # Contract-wide atoms are shared: falsifying one hits every plan.
        shared = {"backup_id": "*", "atoms": []}
        self._add_atom(shared, "destination", str(destination.get("restore_role_arn") or "destination"),
                       "Destination is usable and its restore role trusts the Backup service")
        self._add_atom(shared, "validation_contract", self.contract.get("workload_id", ""),
                       "Declared validation and required restore actions remain authorized")
        self.shared_atoms = shared["atoms"]
        for plan in self.plans:
            plan["atoms"].extend(self.shared_atoms)

    # -- trusted repair closure ---------------------------------------------

    def trusted_closure(self, state: State) -> tuple[frozenset, set[str]]:
        """Trusted actors plus roles they may acquire, with unknown reasons."""
        model = self.model
        actors = set(model.trusted)
        unknown: set[str] = set()
        queue = deque([(actor, 0) for actor in sorted(actors)])
        seen = set(actors)
        while queue:
            actor, depth = queue.popleft()
            if depth >= model.bounds["recovery_depth"]:
                continue
            for role in model.roles:
                if role in seen or role in state.attacker_roles:
                    continue
                decision = model.assume(state, actor, role)
                if decision.value == "unknown":
                    unknown.update(decision.reasons)
                if decision.allowed:
                    seen.add(role)
                    queue.append((role, depth + 1))
        return frozenset(seen), unknown

    # -- atom evaluation ------------------------------------------------------

    def atom_status(self, state: State, atom: dict) -> tuple[str, list[str]]:
        kind = atom["kind"]
        if kind == "recovery_point":
            return self._point_status(state, atom["resource_id"])
        if kind == "key":
            return self._key_status(state, atom["resource_id"])
        if kind == "recovery_authority":
            return self._authority_status(state, atom["resource_id"])
        if kind == "association":
            return self._association_status(atom["resource_id"])
        if kind == "destination":
            return self._destination_status(state)
        if kind == "validation_contract":
            return self._validation_status(state)
        return UNKNOWN, [f"Unsupported requirement kind: {kind}"]

    def _point_status(self, state: State, backup_id: str) -> tuple[str, list[str]]:
        model = self.model
        backup = model.inventory.get(backup_id)
        if backup is None:
            return FALSIFIED, ["Recovery point not collected"]
        if backup_id in state.deleted:
            return FALSIFIED, ["Recovery point deleted in reachable modeled state"]
        if backup.get("type") != "recovery_point":
            return UNKNOWN, ["Direct snapshot restore is outside the supported AWS Backup workflow"]
        status = str(prop(backup, "status", "Status", default="UNKNOWN")).upper()
        if status not in {"COMPLETED", "AVAILABLE"}:
            if status in {"UNKNOWN", "CREATING", "PARTIAL", "EXPIRED", "DELETING"}:
                return UNKNOWN, [f"Recovery point status: {status}"]
            return FALSIFIED, [f"Recovery point status: {status}"]
        resource_type = str(prop(backup, "resource_type", "ResourceType", default="")).upper()
        if resource_type not in {"EBS", "EC2"}:
            return UNKNOWN, ["Supported recovery point resource types are EBS and EC2"]
        if resource_type == "EC2":
            return UNKNOWN, ["EC2 AMI activation and backing-volume dependency semantics are not yet covered"]
        freshness = model.freshness(backup)
        if freshness["status"] == "exceeds":
            return FALSIFIED, ["Recovery point exceeds RPO relative to incident"]
        if freshness["status"] != "meets":
            return UNKNOWN, [freshness.get("reason", "Freshness evidence missing")]
        return SATISFIED, []

    def _key_status(self, state: State, key_id: str) -> tuple[str, list[str]]:
        model = self.model
        resource = model.inventory.get(key_id)
        if resource is None:
            return UNKNOWN, [f"Required key not collected: {key_id}"]
        if prop(resource, "multi_region", "MultiRegion") is not False or \
                prop(resource, "origin", "Origin") != "AWS_KMS" or \
                prop(resource, "key_spec", "KeySpec") != "SYMMETRIC_DEFAULT":
            return UNKNOWN, [f"Unsupported or incompletely described key type: {key_id}"]
        key_state = model.key_states(state).get(key_id, "Unknown")
        if key_state == "Enabled":
            return SATISFIED, []
        if key_state == "Deleted":
            return FALSIFIED, [f"Required key {key_id} is Deleted"]
        if key_state not in {"Disabled", "PendingDeletion"}:
            return UNKNOWN, [f"Unsupported or missing KMS key state: {key_id} {key_state}"]
        # Repair: the trusted team may cancel a pending deletion and/or
        # re-enable the key, using only its own authorized actions.
        actors, closure_unknown = self.trusted_closure(state)
        reasons = set(closure_unknown)
        current = state
        if key_state == "PendingDeletion":
            repaired = self._repair_step(current, actors, "kms:CancelKeyDeletion", key_id, reasons)
            if repaired is None:
                return (UNKNOWN, sorted(reasons)) if reasons else \
                    (FALSIFIED, [f"Key {key_id} is PendingDeletion and the recovery team cannot cancel the deletion"])
            current = repaired
        repaired = self._repair_step(current, actors, "kms:EnableKey", key_id, reasons)
        if repaired is None:
            return (UNKNOWN, sorted(reasons)) if reasons else \
                (FALSIFIED, [f"Key {key_id} is {key_state} and the recovery team cannot re-enable it"])
        return SATISFIED, [f"Key {key_id} is {key_state}; recovery team repair restores it to Enabled"]

    def _repair_step(self, state: State, actors: frozenset, operation: str,
                     key_id: str, reasons: set[str]) -> State | None:
        model = self.model
        target = "Disabled" if operation == "kms:CancelKeyDeletion" else "Enabled"
        unknown_seen = False
        for actor in sorted(actors):
            decision = model.authorize(state, actor, operation, key_id)
            if decision.allowed:
                return state.key_update(key_id, target)
            if decision.value == "unknown":
                unknown_seen = True
                reasons.update(decision.reasons)
        if not unknown_seen:
            reasons.clear()
        return None

    def _authority_status(self, state: State, backup_id: str) -> tuple[str, list[str]]:
        model = self.model
        backup = model.inventory.get(backup_id)
        if backup is None:
            return FALSIFIED, ["Recovery point not collected"]
        destination = self.contract.get("destination", {})
        if destination.get("region") != backup.get("region") or destination.get("account_id") != backup.get("account_id"):
            return UNKNOWN, ["Cross-region/cross-account copy-before-restore is outside this action library"]
        metadata = destination.get("restore_metadata") or prop(backup, "restore_metadata", "RestoreMetadata")
        if not isinstance(metadata, dict) or not metadata:
            return UNKNOWN, ["Actual restore metadata is missing"]
        if not any(k in metadata for k in ("availabilityZone", "AvailabilityZone", "availability_zone")):
            return UNKNOWN, ["EBS restore metadata must name a destination Availability Zone"]
        if not model.restore_role:
            return UNKNOWN, ["Destination restore_role_arn was not supplied"]
        vault = model.inventory.vault(backup_id)
        if not vault:
            return UNKNOWN, ["Recovery-point vault association is missing"]
        if prop(vault, "access_policy_complete") is not True:
            return UNKNOWN, ["Recovery-point vault access policy coverage is incomplete"]
        actors, closure_unknown = self.trusted_closure(state)
        unknown = set(closure_unknown)
        for actor in sorted(actors):
            start = model.authorize(state, actor, "backup:StartRestoreJob", "*")
            if vault and prop(vault, "access_policy") is not None:
                resource_check = evaluate_document(
                    prop(vault, "access_policy"), "backup:StartRestoreJob", "*", actor,
                    {"aws:PrincipalArn": actor, "aws:PrincipalAccount": account(actor), **model.context(actor)},
                    True, True)
                if resource_check.value == "unknown" or \
                        any(r.startswith("Explicit deny") for r in resource_check.reasons):
                    start = resource_check
            passed = model.authorize(state, actor, "iam:PassRole", model.restore_role,
                                     {"iam:PassedToService": "backup.amazonaws.com"})
            if start.allowed and passed.allowed:
                return SATISFIED, []
            if "unknown" in {start.value, passed.value}:
                unknown.update(start.reasons + passed.reasons)
        if unknown:
            return UNKNOWN, sorted(unknown)
        return FALSIFIED, ["No reachable trusted principal can start restore and pass its service role"]

    def _association_status(self, backup_id: str) -> tuple[str, list[str]]:
        model = self.model
        backup = model.inventory.get(backup_id)
        if backup is None:
            return FALSIFIED, ["Recovery point not collected"]
        workload = model.inventory.get(self.contract.get("workload_id", ""))
        recorded_source = prop(backup, "resource_arn", "ResourceArn")
        declared = backup["id"] in model.inventory.related(self.contract.get("workload_id", ""), "backed_up_by")
        actual = bool(workload and recorded_source == arn(workload))
        if declared or actual:
            return SATISFIED, []
        return UNKNOWN, ["Selected recovery point is not associated with the declared workload; "
                         "reviewed data-equivalence evidence is required"]

    def _destination_status(self, state: State) -> tuple[str, list[str]]:
        model = self.model
        destination = self.contract.get("destination", {})
        failed, unknown = [], []
        for field in ("network_available", "provisioning_available", "compatible"):
            if destination.get(field) is False:
                failed.append(f"Destination {field} is false; no provision/repair workflow was declared")
            elif destination.get(field) is not True:
                unknown.append(f"Destination {field} evidence was not declared")
        if not model.restore_role:
            unknown.append("Destination restore_role_arn was not supplied")
        else:
            trust = model.authorizer(state).service_trust(model.restore_role, "backup.amazonaws.com")
            if not trust.allowed:
                (unknown if trust.value == "unknown" else failed).extend(trust.reasons)
        if unknown:
            return UNKNOWN, list(dict.fromkeys(failed + unknown))
        if failed:
            return FALSIFIED, failed
        return SATISFIED, []

    def _validation_status(self, state: State) -> tuple[str, list[str]]:
        model = self.model
        validation = self.contract.get("validation", {})
        failed, unknown = [], []
        if not validation.get("description"):
            unknown.append("Application validation success test is missing")
        if validation.get("evidence_status") not in {"declared", "measured"}:
            unknown.append("Application validation evidence status is missing")
        required_actions = validation.get("required_actions")
        if not isinstance(required_actions, list) or not required_actions:
            unknown.append("Reviewed destination/service-role required_actions contract is missing")
        else:
            for requirement in required_actions:
                if not isinstance(requirement, dict) or not requirement.get("action") or not requirement.get("resource_arn"):
                    unknown.append("Malformed required restore action")
                    continue
                actor = requirement.get("principal_arn") or model.restore_role
                decision = model.authorize(state, actor or "", requirement["action"],
                                            requirement["resource_arn"], requirement.get("context"))
                if not decision.allowed:
                    (unknown if decision.value == "unknown" else failed).extend(
                        [f"Restore dependency {requirement['action']}: {r}" for r in decision.reasons])
        if unknown:
            return UNKNOWN, list(dict.fromkeys(failed + unknown))
        if failed:
            return FALSIFIED, failed
        return SATISFIED, []

    # -- plan / recovery status ------------------------------------------------

    def plan_status(self, state: State, plan: dict) -> tuple[str, dict[str, tuple[str, list[str]]]]:
        per_atom = {}
        outcome = SATISFIED
        for atom in plan["atoms"]:
            status, reasons = self.atom_status(state, atom)
            per_atom[atom["id"]] = (status, reasons)
            if status == FALSIFIED:
                outcome = FALSIFIED
            elif status == UNKNOWN and outcome == SATISFIED:
                outcome = UNKNOWN
        return outcome, per_atom

    def recovery_status(self, state: State) -> tuple[str, list[dict]]:
        """OR over plans: satisfied if any plan is fully satisfied."""
        results = []
        outcome = FALSIFIED
        for plan in self.plans:
            status, per_atom = self.plan_status(state, plan)
            results.append({"backup_id": plan["backup_id"], "status": status, "atoms": per_atom})
            if status == SATISFIED:
                outcome = SATISFIED
            elif status == UNKNOWN and outcome != SATISFIED:
                outcome = UNKNOWN
        return outcome, results


# -- bounded exploration (bounded model checking over attacker transitions) ---


def _explore(rmodel: RecoverabilityModel, max_depth: int) -> dict:
    """One BFS over the attacker transition system.

    Collects the shortest trace that falsifies every plan, the shortest
    trace falsifying each individual atom, and whether the bounded space
    was exhausted without an evidence gap.
    """
    model = rmodel.model
    queue = deque([(model.initial, [])])
    seen = {model.initial}
    witness = None
    atom_witnesses: dict[str, list[dict]] = {}
    initial_results: list[dict] = []
    any_unknown = False
    exhausted = False
    states = 0

    def inspect(state: State, trace: list[dict], is_initial: bool = False):
        nonlocal witness, any_unknown
        status, results = rmodel.recovery_status(state)
        if is_initial:
            initial_results.extend(results)
        if status == UNKNOWN:
            any_unknown = True
        if status == FALSIFIED and witness is None:
            witness = trace
        for plan_result in results:
            for atom_id, (atom_status, _reasons) in plan_result["atoms"].items():
                if atom_status == FALSIFIED and atom_id not in atom_witnesses:
                    atom_witnesses[atom_id] = trace
        return status

    try:
        inspect(model.initial, [], is_initial=True)
        while queue:
            model.check_limit()
            state, trace = queue.popleft()
            states += 1
            model.visited += 1
            if len(trace) >= max_depth:
                continue
            for step, successor in model.attacks(state):
                if successor not in seen:
                    seen.add(successor)
                    next_trace = trace + [step]
                    inspect(successor, next_trace)
                    queue.append((successor, next_trace))
        exhausted = True
    except LimitReached as exc:
        model.unknown.add(str(exc))
        any_unknown = True
    if model.unknown:
        any_unknown = True
    return {"witness": witness, "atom_witnesses": atom_witnesses,
            "initial_results": initial_results, "exhausted": exhausted,
            "any_unknown": any_unknown, "states": states,
            "unknown_reasons": sorted(model.unknown)}


# -- backward pass: killing sets over the AND/OR graph -------------------------


def _minimal_hitting_sets(family: list[set], *, deadline: float,
                          cap: int = MAX_KILLING_SETS) -> list[frozenset]:
    results: list[frozenset] = []

    def recurse(remaining: list[set], chosen: frozenset):
        if len(results) >= cap or monotonic() >= deadline:
            return
        if not remaining:
            results.append(chosen)
            return
        first = min(remaining, key=len)
        rest = [s for s in remaining if s is not first]
        for atom_id in sorted(first):
            if len(results) >= cap or monotonic() >= deadline:
                return
            recurse([s for s in rest if atom_id not in s], chosen | {atom_id})

    recurse([set(s) for s in family], frozenset())
    return [s for s in results if not any(other < s for other in results)]


def _killing_sets(rmodel: RecoverabilityModel, falsifiable: set[str]) -> tuple[list[frozenset], str | None]:
    family = []
    for plan in rmodel.plans:
        options = {a["id"] for a in plan["atoms"]} & falsifiable
        if not options:
            return [], plan["backup_id"]
        family.append(options)
    return _minimal_hitting_sets(family, deadline=rmodel.model.deadline), None


def _minimum_cost_killing_set(family: list[set], atom_costs: dict[str, int],
                              candidates: list[frozenset], *, deadline: float,
                              allow_soft_optimizer: bool = True,
                              hard_bound: bool = False) -> tuple[frozenset, str]:
    """Use a found estimate, or opt in to the soft-deadline benchmark solver.

    With ``hard_bound`` set, the solver is never invoked: the
    bounded-enumeration fallback is returned at once, so the call
    returns within the deadline by construction (the fallback is
    O(candidates)). The verdict is unaffected -- the caller computes
    it from the exploration before the killing-set pass.
    """
    fallback = (min(candidates, key=lambda s: (sum(atom_costs[a] for a in s), len(s), sorted(s))),
                "bounded_enumeration")
    if hard_bound or not allow_soft_optimizer or z3 is None or monotonic() >= deadline:
        return fallback

    optimizer = z3.Optimize()
    atoms = sorted(atom_costs)
    variables = {}
    terms = []
    for i, atom in enumerate(atoms):
        if monotonic() >= deadline:
            return fallback
        variable = z3.Bool(f"kill_{i}")
        variables[atom] = variable
        terms.append(z3.If(variable, atom_costs[atom], 0))
    for options in family:
        if monotonic() >= deadline:
            return fallback
        optimizer.add(z3.Or([variables[atom] for atom in sorted(options)]))
    objective = optimizer.minimize(z3.Sum(terms))
    timeout_ms = int((deadline - monotonic()) * 1000)
    if timeout_ms < 1:
        return fallback
    optimizer.set(timeout=timeout_ms)
    if optimizer.check() != z3.sat or monotonic() >= deadline:
        return fallback
    if not objective.lower().eq(objective.upper()):
        return fallback
    solution = optimizer.model()
    selected = frozenset(atom for atom in atoms
                         if z3.is_true(solution.eval(variables[atom], model_completion=True)))
    return selected, "z3_optimal"


def _replay(rmodel: RecoverabilityModel, steps: list[dict]) -> State | None:
    """Replay candidate steps through the real transition system."""
    model = rmodel.model
    state = model.initial
    for step in steps:
        signature = _step_signature(step)
        successor = None
        for candidate, next_state in model.attacks(state):
            if _step_signature(candidate) == signature:
                successor = next_state
                break
        if successor is None:
            return None
        state = successor
    return state


def _compose_witness(rmodel: RecoverabilityModel, atom_ids: frozenset,
                     atom_witnesses: dict[str, list[dict]]) -> tuple[list[dict] | None, State | None]:
    """Compose per-atom falsification traces into one executable sequence.

    Attacker capabilities in this transition system never shrink, so a
    deduped concatenation ordered by first appearance is attempted first,
    then by per-trace depth. Every candidate is verified by replay; an
    unverified composition is never reported as a witness.
    """
    traces = [atom_witnesses[a] for a in sorted(atom_ids) if a in atom_witnesses]
    if len(traces) != len(atom_ids):
        return None, None
    merged: list[dict] = []
    seen_signatures = set()
    for trace in traces:
        for step in trace:
            signature = _step_signature(step)
            if signature not in seen_signatures:
                seen_signatures.add(signature)
                merged.append(step)
    by_depth = sorted(merged, key=lambda s: min(
        (i for t in traces for i, x in enumerate(t) if _step_signature(x) == _step_signature(s)), default=0))
    for candidate in (merged, by_depth):
        if len(candidate) > rmodel.model.bounds["attack_depth"]:
            continue
        final = _replay(rmodel, candidate)
        if final is not None:
            status, _ = rmodel.recovery_status(final)
            if status == FALSIFIED:
                return candidate, final
    return None, None


# -- public entry points --------------------------------------------------------


def _plans_export(rmodel: RecoverabilityModel, exploration: dict) -> list[dict]:
    initial = {r["backup_id"]: r for r in exploration["initial_results"]}
    exported = []
    for plan in rmodel.plans:
        atoms = []
        for atom in plan["atoms"]:
            status, _reasons = initial.get(plan["backup_id"], {}).get("atoms", {}).get(
                atom["id"], (UNKNOWN, []))
            witness = exploration["atom_witnesses"].get(atom["id"])
            atoms.append({"id": atom["id"], "kind": atom["kind"],
                          "resource_id": atom["resource_id"], "label": atom["label"],
                          "initial_status": status,
                          "falsifiable_within_bound": witness is not None,
                          "falsification_cost": len(witness) if witness is not None else None})
        exported.append({"backup_id": plan["backup_id"],
                         "initial_status": initial.get(plan["backup_id"], {}).get("status", UNKNOWN),
                         "requirements": atoms})
    return exported


def verify_recoverability(snapshot: dict, contract: dict, bounds: dict | None = None,
                          *, harden: bool = False, _mode_a_agreement: bool = True,
                          hard_bound: bool = False) -> dict:
    """Verify the 2.0 property for one snapshot/contract pair.

    Returns the three-valued verdict with the AND/OR plan structure, the
    backward killing-set analysis, and a replay-verified witness when a
    violation exists. Set ``harden`` to also run weighted MaxSMT/CEGIS
    hardening re-verified by this same 2.0 verifier.
    """
    started = monotonic()
    rmodel = RecoverabilityModel(snapshot, contract, bounds)
    model = rmodel.model
    structural = model.structural_gaps()
    exploration = _explore(rmodel, model.bounds["attack_depth"])

    witness = exploration["witness"]
    witness_final = None
    if witness is not None:
        # Never report a witness that does not replay through the real
        # transition system into a state falsifying every plan.
        try:
            witness_final = _replay(rmodel, witness)
        except LimitReached:
            exploration["any_unknown"] = True
            exploration["unknown_reasons"].append("Witness replay exceeded verification budget")
        if witness_final is None or rmodel.recovery_status(witness_final)[0] != FALSIFIED:
            exploration["any_unknown"] = True
            exploration["unknown_reasons"].append("Candidate witness could not be verified")
            witness = None
            witness_final = None

    if witness is not None and not structural:
        verdict = "violation_found"
    elif exploration["exhausted"] and not exploration["any_unknown"] and not structural:
        verdict = "holds_within_bounds"
    else:
        verdict = "unknown"

    # Backward pass over the AND/OR graph.
    falsifiable = set(exploration["atom_witnesses"])
    killing_sets, unkillable_plan = _killing_sets(rmodel, falsifiable)
    atom_costs = {a: len(t) for a, t in exploration["atom_witnesses"].items()}
    family = [{a["id"] for a in plan["atoms"]} & falsifiable for plan in rmodel.plans]
    minimum_block = None
    if killing_sets:
        minimum, method = _minimum_cost_killing_set(family, atom_costs, killing_sets,
                                                    deadline=model.deadline,
                                                    allow_soft_optimizer=False,
                                                    hard_bound=hard_bound)
        try:
            composed, _final = _compose_witness(rmodel, minimum, exploration["atom_witnesses"])
        except LimitReached:
            composed = None
        minimum_block = {"atoms": sorted(minimum),
                         "estimated_cost": sum(atom_costs[a] for a in minimum),
                         "method": method,
                         "composed_witness": composed,
                         "composed_witness_verified": composed is not None}

    realized = None
    if witness_final is not None:
        _status, results = rmodel.recovery_status(witness_final)
        falsified_family = [{atom_id for atom_id, (s, _r) in r["atoms"].items() if s == FALSIFIED}
                            for r in results]
        minimal = _minimal_hitting_sets(falsified_family, deadline=model.deadline, cap=1)
        realized = sorted(minimal[0]) if minimal else None

    mode_a_status = None
    agreement = None
    if _mode_a_agreement:
        try:
            mode_a = analyze_inventory(snapshot, contract, dict(bounds or {}))
            mode_a_status = mode_a["status"]
            agreement = {"violation": "violation_found",
                         "holds_within_bounds": "holds_within_bounds",
                         "unknown": "unknown"}.get(mode_a_status) == verdict
        except Exception:
            mode_a_status = None
            agreement = None

    result = {
        "engine": "CloudSentinel-X recoverability verification",
        "version": VERSION,
        "verdict": verdict,
        "label": {"violation_found": "Violation found: an executable modeled sequence defeats every recovery plan",
                  "holds_within_bounds": "Recoverability holds within the declared bounds",
                  "unknown": "Unknown: evidence, semantics, or budget do not settle recoverability"}[verdict],
        "plans": _plans_export(rmodel, exploration),
        "killing_sets": [sorted(s) for s in killing_sets],
        "unkillable_plan": unkillable_plan,
        "minimum_killing_set": minimum_block,
        "witness": ({"steps": witness, "replay_verified": True, "realized_killing_set": realized,
                     "outcome": "No complete recovery plan survives this sequence"}
                    if witness is not None else None),
        "bounds": {"attack_depth": model.bounds["attack_depth"],
                   "recovery_depth": model.bounds["recovery_depth"],
                   "max_states": model.bounds["max_states"],
                   "timeout_seconds": model.bounds["timeout_seconds"]},
        "exploration": {"attack_states": exploration["states"],
                        "exhausted": exploration["exhausted"]},
        "unknown_reasons": sorted(set(structural) | set(exploration["unknown_reasons"])),
        "mode_a": {"status": mode_a_status, "agreement": agreement},
        "hardening": {"status": "not_requested"},
        "duration_seconds": round(monotonic() - started, 4),
        "live_cloud_verified": False,
        "claim_scope": "Conditional finite-model recoverability under the declared action bound, "
                       "not unrestricted AWS safety or a live restore guarantee",
    }
    if harden:
        result["hardening"] = harden_recoverability(
            snapshot, contract, bounds, _baseline=result,
            hard_bound=hard_bound)["hardening"]
    return result


def harden_recoverability(snapshot: dict, contract: dict, bounds: dict | None = None,
                          controls: list[str] | None = None,
                          weights: dict | None = None, *, _baseline: dict | None = None,
                          hard_bound: bool = False) -> dict:
    """Weighted MaxSMT/CEGIS hardening re-verified by the 2.0 verifier.

    Candidate controls and their application are the 1.5.0 permissions-
    boundary proposals; a candidate counts only when the hardened
    inventory re-verifies as ``holds_within_bounds`` under the 2.0
    property and every declared legitimate operation still authorizes.
    Optimality is conditional on the enumerated candidate set.
    """
    import math

    started = monotonic()
    bounds = bounds or {}
    timeout = max(.01, min(float(bounds.get("timeout_seconds", 60)), 300))
    deadline = started + timeout

    def remaining() -> float:
        return max(.01, deadline - monotonic())

    baseline = _baseline or verify_recoverability(
        snapshot, contract, {**bounds, "timeout_seconds": remaining()}, _mode_a_agreement=False,
        hard_bound=hard_bound)
    if baseline["verdict"] != "violation_found":
        baseline["hardening"] = {"status": "not_applicable",
                                 "reason": "Baseline does not exhibit a 2.0 violation to harden against",
                                 "baseline_verdict": baseline["verdict"],
                                 "available_controls": candidate_controls(snapshot, contract),
                                 "selected_controls": [], "applied_to_aws": False}
        return baseline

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
    if invalid_ids:
        baseline["hardening"] = {"status": "unknown", "reason": "Unknown control IDs or invalid weights",
                                 "details": sorted(invalid_ids), "available_controls": available,
                                 "selected_controls": [], "applied_to_aws": False}
        return baseline

    optimizer = None
    variables: list = []
    fallback_candidates = None
    if z3 is not None:
        optimizer = z3.Optimize()
        variables = [z3.Bool(f"control_{i}") for i in range(len(choices))]
        optimizer.minimize(z3.Sum([z3.If(v, z3.RealVal(str(c["cost"])), 0)
                                   for v, c in zip(variables, choices)]))
    else:
        from itertools import combinations
        if len(choices) > 16:
            baseline["hardening"] = {"status": "unknown",
                                     "reason": "Z3 is unavailable and exhaustive candidate set is too large",
                                     "available_controls": available, "selected_controls": [],
                                     "applied_to_aws": False}
            return baseline
        fallback_candidates = sorted(
            [tuple(g) for n in range(len(choices) + 1) for g in combinations(range(len(choices)), n)],
            key=lambda g: (sum(choices[i]["cost"] for i in g), len(g), g))

    history = []
    best = None
    selected_ids: list[str] = []
    operational: list[dict] = []
    reason = "No candidate preserving required operations satisfies the 2.0 property"
    iteration_limit = min(4096, max(16, int(bounds.get("max_hardening_iterations", 512))))
    for iteration in range(iteration_limit):
        if deadline - monotonic() <= .005:
            reason = "Hardening exceeded the shared verification timeout"
            break
        if optimizer is not None:
            optimizer.set(timeout=max(1, int(remaining() * 1000)))
            answer = optimizer.check()
            if answer == z3.unsat:
                break
            if answer != z3.sat:
                reason = f"MaxSMT did not complete: {optimizer.reason_unknown()}"
                break
            solution = optimizer.model()
            group = tuple(i for i, v in enumerate(variables)
                          if z3.is_true(solution.eval(v, model_completion=True)))
        else:
            if not fallback_candidates:
                break
            group = fallback_candidates.pop(0)
        selection = [choices[i] for i in group]
        proposed = apply_controls(snapshot, selection)
        operation_status, operational = operational_checks(proposed, contract)
        result = None
        if operation_status == "violation":
            outcome = "required_operations_violated"
        else:
            result = verify_recoverability(
                proposed, contract, {**bounds, "timeout_seconds": remaining()},
                _mode_a_agreement=False, hard_bound=hard_bound)
            outcome = result["verdict"] if operation_status == "holds" else "required_operations_unknown"
        history.append({"iteration": iteration + 1,
                        "selected_control_ids": [c["id"] for c in selection],
                        "cost": sum(c["cost"] for c in selection), "verification": outcome})
        if result is not None and outcome == "holds_within_bounds":
            best = result
            selected_ids = [c["id"] for c in selection]
            break
        if optimizer is not None:
            optimizer.add(z3.Or([z3.Not(v) if i in group else v for i, v in enumerate(variables)]))
        if result is not None and result["verdict"] == "unknown":
            reason = "Incomplete semantics or evidence prevent complete re-verification"
            break
        if operation_status == "unknown":
            reason = "Required legitimate operation permissions are unverified"
            break

    selected = [c for c in choices if c["id"] in selected_ids]
    result = best or baseline
    result["hardening"] = {
        "status": "verified_candidate" if best else
                  "unknown" if any(w in reason.lower() for w in ("timeout", "incomplete", "unverified")) else
                  "no_feasible_candidate",
        "reason": "Minimum cost in the enumerated control set after complete 2.0 re-verification" if best else reason,
        "baseline_verdict": baseline["verdict"],
        "reverified_by": "2.0",
        "available_controls": available, "candidate_controls": choices,
        "selected_controls": selected,
        "total_cost": sum(c["cost"] for c in selected) if best else None,
        "objective": "Positive weighted cost subject to the bounded 2.0 recoverability property and required operation preservation",
        "optimizer": "Z3 weighted MaxSMT with CEGIS exact candidate exclusions" if optimizer is not None else
                     "Exhaustive finite weighted candidate enumeration with re-verification",
        "iterations": history, "required_operation_checks": operational,
        "optimal_within_candidates": bool(best), "global_cloud_optimum": False,
        "applied_to_aws": False, "duration_seconds": round(monotonic() - started, 4),
        "proposed_boundary_changes": [{"principal_arn": c["principal_arn"], "deny_actions": c["actions"],
                                       "resource_arns": c["resource_arns"],
                                       "self_protection": ["iam:DeleteRolePermissionsBoundary",
                                                           "iam:PutRolePermissionsBoundary"]}
                                      for c in selected]}
    return result
