"""Independent 2.0 reference checker (Standard A) for CloudSentinel-X 4.0, Gate 17.

Second implementation of the three oracle components in
``verify_recoverability``, written from the specification alone:

  * plan construction (AND of recovery point + key + authority + association
    + destination + validation; OR over alternative plans),
  * minimum-cost hitting-set computation by brute-force enumeration
    (NOT z3 -- independence requires a different method from the engine),
  * witness replay against the transition system, and verdict composition.

Spec sources (only): the engine module/function DOCSTRINGS, the P4 design
doc (p4-r2-r3-design.md sections A and B), the composition theorem doc
(section 8, R2 row), and black-box probing of the engine's behaviour on
mutated fixtures (see the verification note for the derived rules).

INDEPENDENCE BOUNDARY (hard rule)
  * This module reads docstrings, design docs and case files only.  It never
    imports ``app.engine.recoverability``, ``app.engine.containment`` or
    ``backend/validation/recovery_properties.py``, and it contains no copy of
    their code.
  * It DOES use the 1.5.0 ``Model`` (``app.engine.analysis``) as the shared
    transition oracle: the attacker transition system and the authorizer are
    shared ground truth, exactly as the explicit-vs-symbolic temporal
    checkers share the transition relation.  Independence is at the 2.0
    reasoning layer: different plan-construction code, different hitting-set
    method (brute force, not z3 Optimize), different replay code and
    different verdict composition.
  * Atom-evaluation semantics were derived by black-box probing (mutated
    fixtures + the engine's own plan_status used ONLY as a probe oracle
    while deriving the rules, never as an input to this checker).  Where a
    rule could not be determined, it is recorded as an open spec question
    in the note; the checker implements the determined rule and the harness
    reports any disagreement.

The verdict this checker computes is the ENGINE's verdict algorithm as
specified (killing set + verified composed witness), plus a second,
semantic verdict (a reachable state falsifying every plan).  The two can
differ when the engine's witness composition fails although a realizing
state exists; the harness reports both.

PROVISIONAL: comparisons in this directory are run against the VM engine
copy (``~/workspace/v4-work/p4-extend/r2-obligations-mac/mac-backend/``),
which predates Mac commit d905c69.  Counts are PROVISIONAL until the fresh
Mac files arrive and the harness is re-run on them.
"""

from __future__ import annotations

import itertools
from collections import deque
from time import monotonic

# ---------------------------------------------------------------------------
# Layer 1: temporal properties over a finite explicit transition system.
# Spec: p4-r2-r3-design.md section B.  States are 0..n-1; the transition
# system is a namespace with .initial, .successors (tuple indexed by state),
# .goal (frozenset) and .failure (frozenset).  Terminal states stutter.
# ---------------------------------------------------------------------------

MAX_STATES = 4096
MAX_TRANSITIONS = 32768


def _validate(transitions):
    """Refuse malformed systems loudly (never verdict on bad input).

    States are 0..n-1 (n > 0; the empty system is handled before this
    call and answers unknown/state-limit, as the engine does for I4).
    A transition target outside that range, or an initial/goal/failure
    label outside it, is outside the specified domain; both sides raise
    ValueError rather than answering.
    """
    n = len(transitions.successors)
    labels = [transitions.initial]
    labels += list(getattr(transitions, "goal", ()))
    labels += list(getattr(transitions, "failure", ()))
    if any(not (0 <= s < n) for s in labels):
        raise ValueError("Initial and labelled states must belong to the "
                         "transition system")
    for succs in transitions.successors:
        for nxt in succs:
            if not (0 <= nxt < n):
                raise ValueError("Transition points outside the state space")


def _successors(transitions, state):
    succ = transitions.successors
    if 0 <= state < len(succ):
        return tuple(succ[state])
    return ()


def _bfs(transitions, *, max_depth=None):
    """Breadth-first reachable set from the initial state.

    Returns (order, parent, depth) where order is the BFS visit order,
    parent maps each visited state to its BFS parent (None for the initial
    state) and depth maps each visited state to its BFS distance.
    Successors are explored in listed order; first visit wins.
    """
    initial = transitions.initial
    order = [initial]
    parent = {initial: None}
    depth = {initial: 0}
    queue = deque([initial])
    while queue:
        state = queue.popleft()
        if max_depth is not None and depth[state] >= max_depth:
            continue
        for nxt in _successors(transitions, state):
            if nxt not in parent:
                parent[nxt] = state
                depth[nxt] = depth[state] + 1
                order.append(nxt)
                queue.append(nxt)
    return order, parent, depth


def _path(parent, state):
    out = []
    cur = state
    while cur is not None:
        out.append(cur)
        cur = parent[cur]
    out.reverse()
    return out


def _total_counts(transitions):
    """Total states / transitions of the system (not only the reachable ones)."""
    succ = transitions.successors
    n_states = len(succ)
    n_transitions = sum(len(s) for s in succ)
    return n_states, n_transitions


def _deadline_passed(deadline):
    return deadline is not None and deadline <= monotonic()


def check_recovery_properties(transitions, *, deadline):
    """Independent EF/AF/AG check over an explicit finite transition system.

    Returns the same shape as the engine's ``check_recovery_properties``:
    ``{'status': 'complete'|'unknown', ...}`` with ``possible_recovery``,
    ``inevitable_recovery``, ``avoids_failure`` and ``non_goal_deadlocks``.
    """
    if _deadline_passed(deadline):
        return {"status": "unknown", "reason": "deadline"}
    if len(transitions.successors) == 0:
        # Empty system: the engine answers unknown/state-limit (case I4),
        # it does not raise.
        return {"status": "unknown", "reason": "state limit"}
    _validate(transitions)
    order, parent, depth = _bfs(transitions)
    reachable = set(order)
    n_transitions = sum(len(_successors(transitions, s)) for s in order)
    if len(order) > MAX_STATES:
        return {"status": "unknown", "reason": "state limit"}
    if n_transitions > MAX_TRANSITIONS:
        return {"status": "unknown", "reason": "transition limit"}
    goal = set(getattr(transitions, "goal", ()))
    failure = set(getattr(transitions, "failure", ()))

    # EF goal: BFS shortest path to a goal state.
    possible_witness = None
    for state in order:
        if state in goal:
            possible_witness = _path(parent, state)
            break
    possible = {"holds": possible_witness is not None,
                "witness": possible_witness}

    # AG not failure: BFS shortest path to a failure state.
    avoids_path = None
    for state in order:
        if state in failure:
            avoids_path = _path(parent, state)
            break
    avoids = {"holds": avoids_path is None, "counterexample": avoids_path}

    # AF goal: least fixed point of the winning set.  Goal states are
    # winning (goal is absorbing for AF).  A non-goal state is winning iff
    # it has at least one successor and every successor is winning.
    winning = {s for s in reachable if s in goal}
    changed = True
    while changed:
        changed = False
        for state in reachable:
            if state in winning or state in goal:
                continue
            succs = _successors(transitions, state)
            if succs and all(s in winning for s in succs):
                winning.add(state)
                changed = True
    initial = transitions.initial
    if initial in winning:
        inevitable = {"holds": True, "counterexample": None}
    else:
        inevitable = {"holds": False,
                      "counterexample": _greedy_lasso(transitions, winning)}
    deadlocks = sorted(s for s in reachable
                       if s not in goal and not _successors(transitions, s))
    return {"status": "complete",
            "reachable_states": len(order),
            "possible_recovery": possible,
            "inevitable_recovery": inevitable,
            "avoids_failure": avoids,
            "non_goal_deadlocks": deadlocks}


def _greedy_lasso(transitions, winning):
    """Greedy lasso through non-winning states, first-successor order.

    From the current state take the first successor (in listed order) that
    is not winning.  If that successor is already on the path, the lasso
    closes there (cycle_start is its index; the state is not repeated).
    If the current state has no successors it is a deadlock: the lasso
    ends there with cycle_start at its index (the terminal stutters).
    """
    initial = transitions.initial
    path = [initial]
    index = {initial: 0}
    cur = initial
    while True:
        succs = _successors(transitions, cur)
        if not succs:
            return {"states": list(path), "cycle_start": len(path) - 1}
        nxt = None
        for cand in succs:
            if cand not in winning:
                nxt = cand
                break
        if nxt is None:
            # Every successor is winning; a non-winning state cannot look
            # like this.  Treat the current state as the end of the lasso.
            return {"states": list(path), "cycle_start": len(path) - 1}
        if nxt in index:
            return {"states": list(path), "cycle_start": index[nxt]}
        index[nxt] = len(path)
        path.append(nxt)
        cur = nxt


def bounded_failure_check(transitions, *, steps, deadline):
    """Independent bounded failure check (explicit BFS, not symbolic).

    Returns ``{'status': 'counterexample'|'holds_within_bound'|'unknown',
    'max_steps': steps, ...}``.  The symbolic (z3) checker refuses systems
    whose unrolled encoding is too large; this checker reproduces that
    refusal only for the state limit and for the unrolled-transition count
    (steps x total transitions), which is the rule the observed cases
    support -- see the verification note.
    """
    if _deadline_passed(deadline):
        return {"status": "unknown", "reason": "deadline"}
    if len(transitions.successors) == 0:
        # Empty system mirrors the explicit check (extrapolated: no
        # bounded case covers it; flagged in the note).
        return {"status": "unknown", "reason": "state limit"}
    _validate(transitions)
    n_states, n_transitions = _total_counts(transitions)
    if n_states > MAX_STATES:
        return {"status": "unknown", "reason": "state limit"}
    if steps * n_transitions > MAX_TRANSITIONS:
        return {"status": "unknown", "reason": "symbolic transition limit"}
    order, parent, depth = _bfs(transitions, max_depth=steps)
    failure = set(getattr(transitions, "failure", ()))
    for state in order:
        if state in failure:
            return {"status": "counterexample", "max_steps": steps,
                    "states": _path(parent, state)}
    return {"status": "holds_within_bound", "max_steps": steps}


def replay_liveness_counterexample(transitions, certificate):
    """Independently verify a lasso that never reaches observed validation.

    Valid iff the states follow real transitions, the last state closes
    back to states[cycle_start] (or is a terminal stuttering at the end),
    and no state in the lasso is a goal state.
    """
    if not isinstance(certificate, dict):
        return False
    states = certificate.get("states")
    cycle_start = certificate.get("cycle_start")
    if not states or cycle_start is None:
        return False
    if not (0 <= cycle_start < len(states)):
        return False
    goal = set(getattr(transitions, "goal", ()))
    if any(s in goal for s in states):
        return False
    for a, b in zip(states, states[1:]):
        if b not in _successors(transitions, a):
            return False
    last = states[-1]
    closes = states[cycle_start] in _successors(transitions, last)
    stutters = (cycle_start == len(states) - 1
                and not _successors(transitions, last))
    return bool(closes or stutters)


def replay_failure(transitions, path):
    """Check a finite failure prefix against the transition relation.

    Valid iff the path is non-empty, follows real transitions, and ends
    at a failure state.
    """
    if not path:
        return False
    failure = set(getattr(transitions, "failure", ()))
    if path[-1] not in failure:
        return False
    for a, b in zip(path, path[1:]):
        if b not in _successors(transitions, a):
            return False
    return True


# ---------------------------------------------------------------------------
# Layer 2: the 2.0 recoverability oracle.
# The 1.5.0 Model (app.engine.analysis) is the shared transition oracle.
# ---------------------------------------------------------------------------

def _payload(snapshot):
    if isinstance(snapshot, dict) and "payload" in snapshot:
        return snapshot["payload"]
    return snapshot


def build_plans(payload, contract):
    """One plan per contract backup_id; AND of atoms, OR over plans.

    Atoms per plan: recovery_point, one key atom per key the plan needs
    (contract required_key_ids plus the recovery point's encryption keys
    from ``encrypted_by`` relationships, sorted), recovery_authority,
    association, and the two shared atoms (destination, validation
    contract).  Key atoms list every plan that needs the key, in contract
    order; shared atoms list ``['*']``.
    """
    payload = _payload(payload)
    resources = {r["id"]: r for r in payload.get("resources", [])}
    rels = payload.get("relationships", [])
    backup_ids = list(contract.get("backup_ids", []))
    required_keys = list(contract.get("required_key_ids", []))
    restore_role = (contract.get("destination") or {}).get("restore_role_arn")
    workload_id = contract.get("workload_id")

    def rp_keys(backup_id):
        # A plan whose recovery point was not collected carries no key
        # atoms at all -- not even the contract's required keys (probed:
        # trap-missing-rp, where the engine's rp-b plan has no key atoms).
        if backup_id not in resources:
            return []
        keys = set(required_keys)
        for rel in rels:
            if (rel.get("kind") == "encrypted_by"
                    and rel.get("source") == backup_id):
                keys.add(rel.get("target"))
        return sorted(keys)

    plans = []
    for backup_id in backup_ids:
        atoms = [{"id": f"recovery_point:{backup_id}",
                  "kind": "recovery_point", "resource_id": backup_id,
                  "label": f"Recovery point {backup_id} survives and is usable",
                  "plans": [backup_id]}]
        for key_id in rp_keys(backup_id):
            owners = [b for b in backup_ids if key_id in rp_keys(b)]
            atoms.append({"id": f"key:{key_id}", "kind": "key",
                          "resource_id": key_id,
                          "label": f"Key {key_id} is usable or repairable "
                                   "by the recovery team",
                          "plans": owners})
        atoms.append({"id": f"recovery_authority:{backup_id}",
                      "kind": "recovery_authority",
                      "resource_id": backup_id,
                      "label": "A trusted principal can start the restore "
                               "and pass the service role",
                      "plans": [backup_id]})
        atoms.append({"id": f"association:{backup_id}",
                      "kind": "association", "resource_id": backup_id,
                      "label": "Recovery point is associated with the "
                               "declared workload",
                      "plans": [backup_id]})
        atoms.append({"id": f"destination:{restore_role}",
                      "kind": "destination", "resource_id": restore_role,
                      "label": "Destination is usable and its restore role "
                               "trusts the Backup service",
                      "plans": ["*"]})
        atoms.append({"id": f"validation_contract:{workload_id}",
                      "kind": "validation_contract",
                      "resource_id": workload_id,
                      "label": "Declared validation and required restore "
                               "actions remain authorized",
                      "plans": ["*"]})
        plans.append({"backup_id": backup_id, "atoms": atoms})
    return plans


class _Ctx:
    """Per-case context: indexed snapshot/contract plus the Model oracle."""

    def __init__(self, model, payload, contract):
        self.model = model
        self.payload = _payload(payload)
        self.contract = contract
        self.resources = {r["id"]: r for r in self.payload.get("resources", [])}
        self.principals = {p["arn"]: p for p in self.payload.get("principals", [])}
        self.relationships = list(self.payload.get("relationships", []))
        self.recovery = contract.get("recovery_principal_arn")
        self.restore_role = (contract.get("destination") or {}).get("restore_role_arn")
        self.workload_id = contract.get("workload_id")

    def key_arn(self, key_id):
        res = self.resources.get(key_id)
        if res is None:
            return None
        # The ARN property when collected; otherwise the resource id
        # itself (O3-style fixtures use the full ARN as the id).
        return (res.get("properties") or {}).get("arn") or key_id

    def key_supported(self, key_id):
        """Supported KMS key type: SYMMETRIC_DEFAULT, AWS_KMS, not multi-region.

        The origin property is spelled ``origin`` in the completed demo
        fixtures and ``Origin`` in the O3 fixtures; the engine accepts
        either.
        """
        res = self.resources.get(key_id)
        if res is None:
            return False
        props = res.get("properties") or {}
        origin = props.get("origin", props.get("Origin"))
        return (props.get("key_spec") == "SYMMETRIC_DEFAULT"
                and origin == "AWS_KMS"
                and props.get("multi_region") is False)

    def rp_vault(self, backup_id):
        """The vault resource a recovery point is stored in, or None."""
        for rel in self.relationships:
            if rel.get("kind") == "stored_in" and rel.get("source") == backup_id:
                return self.resources.get(rel.get("target"))
        return None


def _auth(ctx, state, actor, action, resource):
    return ctx.model.authorize(state, actor, action, resource)


def eval_atom(ctx, state, atom, plan):
    """(status, reasons) for one atom in one state.

    status is 'satisfied' | 'falsified' | 'unknown'.  Rules derived by
    black-box probing; see the verification note for the evidence.
    """
    kind = atom["kind"]
    if kind == "recovery_point":
        backup_id = atom["resource_id"]
        rp = ctx.resources.get(backup_id)
        if rp is None:
            return ("falsified", ["Recovery point not collected"])
        if backup_id in state.deleted:
            return ("falsified",
                    ["Recovery point deleted in reachable modeled state"])
        props = rp.get("properties") or {}
        status = props.get("status")
        if status == "FAILED":
            return ("falsified", [f"Recovery point status: {status}"])
        if props.get("resource_type") not in ("EBS", "EC2"):
            return ("unknown",
                    ["Supported recovery point resource types are EBS and EC2"])
        if status == "COMPLETED":
            return ("satisfied", [])
        return ("unknown", [f"Recovery point status: {status}"])

    if kind == "key":
        key_id = atom["resource_id"]
        if key_id not in ctx.resources:
            return ("unknown", [f"Required key not collected: {key_id}"])
        if not ctx.key_supported(key_id):
            return ("unknown", ["Unsupported or incompletely described "
                                f"key type: {key_id}"])
        kstate = state.key(key_id)
        key_arn = ctx.key_arn(key_id)
        if kstate == "Enabled":
            return ("satisfied", [])
        if kstate == "Disabled":
            d = _auth(ctx, state, ctx.recovery, "kms:EnableKey", key_arn)
            if d.value == "allow":
                return ("satisfied", [f"Key {key_id} is Disabled; recovery "
                                      "team repair restores it to Enabled"])
            if d.value == "deny":
                return ("falsified", [f"Key {key_id} is Disabled and the "
                                      "recovery team cannot re-enable it"])
            # Repair-unknown reasons come back sorted (probed: the engine
            # reports the key-policy reason first, then the coverage
            # reasons in alphabetical order).
            return ("unknown", sorted(d.reasons))
        if kstate == "PendingDeletion":
            d = _auth(ctx, state, ctx.recovery, "kms:CancelKeyDeletion", key_arn)
            if d.value == "unknown":
                return ("unknown", sorted(d.reasons))
            if d.value == "deny":
                return ("falsified", [f"Key {key_id} is PendingDeletion and "
                                      "the recovery team cannot cancel the "
                                      "deletion"])
            d = _auth(ctx, state, ctx.recovery, "kms:EnableKey", key_arn)
            if d.value == "allow":
                return ("satisfied", [f"Key {key_id} is PendingDeletion; "
                                      "recovery team repair restores it to "
                                      "Enabled"])
            if d.value == "deny":
                return ("falsified", [f"Key {key_id} is PendingDeletion and "
                                      "the recovery team cannot re-enable it"])
            return ("unknown", sorted(d.reasons))
        return ("unknown",
                [f"Unsupported or missing KMS key state: {key_id} {kstate}"])

    if kind == "recovery_authority":
        backup_id = atom["resource_id"]
        # A missing recovery point falsifies authority outright: there is
        # nothing to start a restore on (probed: trap-missing-rp).
        if backup_id not in ctx.resources:
            return ("falsified", ["Recovery point not collected"])
        # The restore job runs against the point's vault; a missing vault
        # association, or incomplete vault access-policy coverage, makes
        # the StartRestoreJob authorization unverifiable (probed).
        vault = ctx.rp_vault(backup_id)
        if vault is None:
            return ("unknown",
                    ["Recovery-point vault association is missing"])
        if (vault.get("properties") or {}).get("access_policy_complete") is not True:
            return ("unknown", ["Recovery-point vault access policy "
                                "coverage is incomplete"])
        d = _auth(ctx, state, ctx.recovery, "backup:StartRestoreJob", "*")
        if d.value == "unknown":
            return ("unknown", list(d.reasons))
        if d.value == "deny":
            return ("falsified", ["No reachable trusted principal can start "
                                  "restore and pass its service role"])
        d = _auth(ctx, state, ctx.recovery, "iam:PassRole", ctx.restore_role)
        if d.value == "unknown":
            return ("unknown", list(d.reasons))
        if d.value == "deny":
            return ("falsified", ["No reachable trusted principal can start "
                                  "restore and pass its service role"])
        return ("satisfied", [])

    if kind == "association":
        backup_id = atom["resource_id"]
        if backup_id not in ctx.resources:
            return ("falsified", ["Recovery point not collected"])
        rels = [r for r in ctx.relationships
                if r.get("kind") == "backed_up_by"
                and r.get("target") == backup_id]
        if any(r.get("source") == ctx.workload_id for r in rels):
            return ("satisfied", [])
        # No association evidence at all is unknown, not satisfied: the
        # earlier probe reading ("no rels -> satisfied") was wrong --
        # the raw fixture and the rels-removed fixture both answer
        # unknown here.
        return ("unknown", ["Selected recovery point is not associated "
                            "with the declared workload; reviewed "
                            "data-equivalence evidence is required"])

    if kind == "destination":
        if ctx.restore_role not in ctx.principals:
            return ("unknown", ["Restore service role was not collected"])
        # Destination flags are checked, not ignored (the earlier probe
        # reading was wrong): each flag present-and-false falsifies with
        # its own reason, each flag absent makes the atom unknown with an
        # evidence reason.  Flag order is fixed: network_available,
        # provisioning_available, compatible.  Assembly order (probed):
        # false-flag reasons, then the trust reason when trust is denied,
        # then missing-flag reasons, then the trust reason when trust is
        # unknown.  Status: unknown dominates (missing flag or trust
        # unknown); otherwise falsified when a flag is false or trust
        # is denied.
        dest = ctx.contract.get("destination") or {}
        false_reasons, missing_reasons = [], []
        for flag in ("network_available", "provisioning_available",
                     "compatible"):
            if flag not in dest:
                missing_reasons.append(
                    f"Destination {flag} evidence was not declared")
            elif dest[flag] is False:
                false_reasons.append(
                    f"Destination {flag} is false; no provision/repair "
                    "workflow was declared")
        d = ctx.model.authorizer(state).service_trust(
            ctx.restore_role, "backup.amazonaws.com")
        reasons = list(false_reasons)
        if d.value == "deny":
            reasons += list(d.reasons)
        reasons += missing_reasons
        if d.value == "unknown":
            reasons += list(d.reasons)
        if missing_reasons or d.value == "unknown":
            return ("unknown", reasons)
        if false_reasons or d.value == "deny":
            return ("falsified", reasons)
        return ("satisfied", [])

    if kind == "validation_contract":
        req_actions = (ctx.contract.get("validation") or {}).get("required_actions")
        if not req_actions:
            return ("unknown", ["Reviewed destination/service-role "
                                "required_actions contract is missing"])
        reasons = []
        worst = "satisfied"
        for dep in req_actions:
            d = _auth(ctx, state, dep["principal_arn"], dep["action"],
                      dep["resource_arn"])
            if d.value == "deny":
                reasons += [f"Restore dependency {dep['action']}: {r}"
                            for r in d.reasons]
                if worst != "unknown":
                    worst = "falsified"
            elif d.value == "unknown":
                reasons += [f"Restore dependency {dep['action']}: {r}"
                            for r in d.reasons]
                worst = "unknown"
        if worst == "unknown":
            # Unknown dominates deny, and unknown-status reasons are
            # deduplicated (first-seen order) across actions (probed:
            # raw fixture reports 8 reasons, not 16; a deny+unknown mix
            # reports each reason once).  Falsified-status reasons are
            # concatenated per action, duplicates kept (probed: the
            # two-action blanket deny reports its reason twice).
            reasons = list(dict.fromkeys(reasons))
        return (worst, reasons)

    return ("unknown", [f"Unsupported atom kind: {kind}"])


def plan_status(ctx, state, plan):
    """(status, {atom_id: (status, reasons)}) for one plan in one state."""
    detail = {}
    worst = "satisfied"
    for atom in plan["atoms"]:
        status, reasons = eval_atom(ctx, state, atom, plan)
        detail[atom["id"]] = (status, reasons)
        if status == "falsified":
            worst = "falsified"
        elif status == "unknown" and worst != "falsified":
            worst = "unknown"
    return worst, detail


def structural_gaps(payload, contract):
    """Verify-level evidence gaps (the "not collected" reasons).

    These dominate the verdict: a structural gap makes the answer unknown
    even when a verified witness exists.
    """
    payload = _payload(payload)
    gaps = []
    if not payload.get("collected_at"):
        gaps.append("Inventory collection time missing")
    resources = {r["id"]: r for r in payload.get("resources", [])}
    principals = {p["arn"]: p for p in payload.get("principals", [])}
    if contract.get("workload_id") not in resources:
        gaps.append("Contract workload resource was not collected")
    comp = contract.get("compromised_principal_arn")
    if comp and comp not in principals:
        gaps.append(f"Required compromised principal not collected: {comp}")
    rec = contract.get("recovery_principal_arn")
    if rec and rec not in principals:
        gaps.append(f"Required recovery principal not collected: {rec}")
    rels = payload.get("relationships", [])
    needed_keys = set(contract.get("required_key_ids", []))
    for backup_id in contract.get("backup_ids", []):
        for rel in rels:
            if (rel.get("kind") == "encrypted_by"
                    and rel.get("source") == backup_id):
                needed_keys.add(rel.get("target"))
    for key_id in sorted(needed_keys):
        if key_id not in resources:
            gaps.append(f"Required key not collected: {key_id}")
    return gaps


def explore(ctx, bounds):
    """Pure BFS over the attacker transition system.

    Returns (states, exhausted) where states is a list of
    (state, depth, path) with path a list of step dicts from the initial
    state, and exhausted is False iff the state budget stopped the search
    while successors remained unexplored.  Attack-unknown decisions are
    collected by the Model itself (``last_attack_unknown``) during the
    enumeration, exactly as the engine's exploration collects them.
    """
    model = ctx.model
    attack_depth = bounds.get("attack_depth", 0)
    max_states = bounds.get("max_states", 20000)
    initial = model.initial
    # Dedupe by the state VALUE itself (State is value-hashable).  Never
    # by repr(): frozenset repr order depends on insertion order, so the
    # same logical state reached via different paths (delete rp-a then
    # rp-b vs rp-b then rp-a) has different reprs and would be explored
    # twice -- that inflated the shared-role count to 59/64 on some
    # hash seeds while the engine counts 58.
    seen = {initial}
    states = [(initial, 0, [])]
    queue = deque([(initial, 0, [])])
    capped = False
    while queue:
        state, depth, path = queue.popleft()
        if depth >= attack_depth:
            continue
        for step, nxt in model.attacks(state):
            if nxt in seen:
                continue
            if len(seen) >= max_states:
                capped = True
                continue
            seen.add(nxt)
            npath = path + [step]
            states.append((nxt, depth + 1, npath))
            queue.append((nxt, depth + 1, npath))
    exhausted = not capped
    return states, exhausted


def _minimal_hitting_sets(families):
    """All minimal (by inclusion) hitting sets over the given families.

    families is a list of sets of falsifiable atoms, one per plan.  The
    enumeration branches on the first uncovered family, in the plan's atom
    order, and the result is reversed (the order the engine's record
    shows).  Atoms inside each set are sorted.
    """
    if not families:
        return []
    if any(not f for f in families):
        return []
    found = []

    def rec(uncovered, chosen):
        if not uncovered:
            found.append(tuple(sorted(chosen)))
            return
        family = uncovered[0]
        rest = uncovered[1:]
        for atom in family:
            if atom in chosen:
                rec(rest, chosen)
                return
            new_uncovered = [f for f in rest if atom not in f]
            # A family already hit by a previously chosen atom is dropped
            # by the filter above only if it contains the atom; families
            # hit by *earlier* choices were removed when those choices
            # were made, so `rest` only holds still-uncovered families.
            rec(new_uncovered, chosen | {atom})

    # Families must be processed in plan order with atoms in plan order;
    # each family is given as an ordered tuple.
    ordered = [tuple(f) for f in families]
    rec(ordered, frozenset())
    # Deduplicate while keeping minimal sets only.
    unique = sorted(set(found))
    minimal = []
    for cand in unique:
        if not any(set(other) < set(cand) for other in unique):
            minimal.append(cand)
    minimal.reverse()
    return [list(s) for s in minimal]


def _compose_witness(ctx, bounds, plans, min_set, states):
    """Greedy incremental composition of a realizing witness.

    For each atom of the minimum killing set (sorted order), take the
    shortest path from the current state to a state falsifying that atom.
    Fails (None, False) when an atom is unreachable from the current
    state or the total length would exceed the attack bound.  The composed
    path is then replay-verified step by step through the transition
    system, and the final state must falsify every plan.
    """
    model = ctx.model
    attack_depth = bounds.get("attack_depth", 0)
    state_index = {}
    for state, depth, path in states:
        # State values as keys (see explore: never repr()).
        state_index.setdefault(state, (state, depth, path))

    def shortest_to_falsify(start_state, atom_id):
        """BFS from start_state to a state falsifying atom_id."""
        plan = next(p for p in plans
                    if any(a["id"] == atom_id for a in p["atoms"]))
        atom = next(a for a in plan["atoms"] if a["id"] == atom_id)
        seen = {start_state}
        queue = deque([(start_state, [])])
        while queue:
            cur, path = queue.popleft()
            status, _ = eval_atom(ctx, cur, atom, plan)
            if status == "falsified":
                return path, cur
            if len(path) >= attack_depth:
                continue
            for step, nxt in model.attacks(cur):
                if nxt in seen:
                    continue
                seen.add(nxt)
                queue.append((nxt, path + [step]))
        return None, None

    cur = model.initial
    steps = []
    for atom_id in sorted(min_set):
        path, cur = shortest_to_falsify(cur, atom_id)
        if path is None:
            return None, False
        steps += path
        if len(steps) > attack_depth:
            return None, False
    # Replay-verify through the transition system.
    state = model.initial
    for step in steps:
        nxt = None
        for cand_step, cand_state in model.attacks(state):
            if cand_step == step:
                nxt = cand_state
                break
        if nxt is None:
            return None, False
        state = nxt
    for plan in plans:
        status, _ = plan_status(ctx, state, plan)
        if status != "falsified":
            return None, False
    return steps, True


def verify(snapshot, contract, bounds=None):
    """Reference implementation of ``verify_recoverability`` (harden=False).

    Returns the compared fields in the engine's result shape.  ``mode_a``
    is not computed here (it is the engine's internal Mode-A cross-check,
    not part of the 2.0 oracle); the harness records the engine's value
    for reference only.
    """
    from app.engine.analysis import Model

    bounds = dict(bounds or {"attack_depth": 4, "recovery_depth": 8,
                             "max_states": 20000, "timeout_seconds": 120})
    payload = _payload(snapshot)
    model = Model(payload, contract, bounds)
    ctx = _Ctx(model, payload, contract)
    plans = build_plans(payload, contract)

    states, exhausted = explore(ctx, bounds)
    attack_unknowns = set(getattr(model, "last_attack_unknown", set()) or set())

    # Per-atom falsifiability over the explored states.
    falsifiable = {}   # atom_id -> min depth
    atom_paths = {}    # atom_id -> shortest falsifying path
    initial_status = {}
    for plan in plans:
        status, detail = plan_status(ctx, model.initial, plan)
        initial_status[plan["backup_id"]] = status
        for atom in plan["atoms"]:
            initial_status[atom["id"]] = detail[atom["id"]][0]
    for state, depth, path in states:
        for plan in plans:
            _, detail = plan_status(ctx, state, plan)
            for atom in plan["atoms"]:
                if detail[atom["id"]][0] == "falsified":
                    if (atom["id"] not in falsifiable
                            or depth < falsifiable[atom["id"]]):
                        falsifiable[atom["id"]] = depth
                        atom_paths[atom["id"]] = path

    # Plans export (the engine's ``plans`` shape).
    plans_out = []
    for plan in plans:
        reqs = []
        for atom in plan["atoms"]:
            reqs.append({"id": atom["id"], "kind": atom["kind"],
                         "resource_id": atom["resource_id"],
                         "label": atom["label"],
                         "initial_status": initial_status[atom["id"]],
                         "falsifiable_within_bound": atom["id"] in falsifiable,
                         "falsification_cost": falsifiable.get(atom["id"])})
        plans_out.append({"backup_id": plan["backup_id"],
                          "initial_status": initial_status[plan["backup_id"]],
                          "requirements": reqs})

    # Minimal hitting sets over the per-plan falsifiable atoms, in the
    # plans' atom order.
    families = []
    unkillable = None
    for plan in plans:
        fam = tuple(a["id"] for a in plan["atoms"]
                    if a["id"] in falsifiable)
        if not fam:
            if unkillable is None:
                unkillable = plan["backup_id"]
        families.append(fam)
    killing_sets = _minimal_hitting_sets(
        [f for f in families if f]) if all(families) else []

    minimum = None
    witness = None
    if killing_sets:
        def cost(s):
            return sum(falsifiable[a] for a in s)
        best_cost = min(cost(s) for s in killing_sets)
        candidates = [s for s in killing_sets if cost(s) == best_cost]
        best = candidates[0]
        steps, ok = _compose_witness(ctx, bounds, plans, best, states)
        minimum = {"atoms": sorted(best), "estimated_cost": best_cost,
                   "method": "brute_force",
                   "composed_witness": steps,
                   "composed_witness_verified": bool(ok)}
        if ok:
            witness = {"steps": steps, "replay_verified": True,
                       "realized_killing_set": sorted(best),
                       "outcome": "No complete recovery plan survives "
                                  "this sequence"}

    reasons = set(structural_gaps(payload, contract))
    reasons |= set(attack_unknowns)
    if not exhausted:
        reasons.add("Analysis exceeded max_states")
    unknown_reasons = sorted(reasons)

    if unknown_reasons and any(
            r.startswith(("Contract workload", "Inventory collection",
                          "Required compromised", "Required recovery",
                          "Required key"))
            for r in unknown_reasons):
        verdict = "unknown"
    elif witness is not None:
        verdict = "violation_found"
    elif not exhausted:
        verdict = "unknown"
    elif attack_unknowns:
        verdict = "unknown"
    # (e') no killing set AND no overall-satisfied plan -> unknown.  The
    # earlier reading ("no satisfied plan -> unknown") was wrong:
    # comp-2plan-depth1 has no satisfied plan, but killing sets exist
    # (just not composable within the depth), and the engine answers
    # holds_within_bounds.  Conversely trap-depth0 has no killing sets
    # but a satisfied plan, and answers holds.  Unknown needs BOTH.
    elif not killing_sets and not any(
            initial_status[p["backup_id"]] == "satisfied"
            and not any(a["id"] in falsifiable for a in p["atoms"])
            for p in plans):
        verdict = "unknown"
    else:
        verdict = "holds_within_bounds"

    return {"verdict": verdict,
            "plans": plans_out,
            "killing_sets": killing_sets,
            "minimum_killing_set": minimum,
            "witness": witness,
            "exploration": {"attack_states": len(states),
                            "exhausted": exhausted},
            "unknown_reasons": unknown_reasons,
            "unkillable_plan": unkillable}
