"""Independent finite experiment for containment preserved by chosen recovery.

This extends the prior independent numeric joint belief graph. It shares that
graph, its unconditional policy matcher and structural validation; it is not a
second independent reimplementation of those components. No production engine,
schema, policy evaluator or transition helper is imported. The extension adds a
separate numeric safety test at every recovery effect and a backward choice
between a safe recovery continuation and further containment.

The fragment has one or two distinct-key EBS Backup alternatives, a single
attacker and optional legitimate recovery helper. Attacker request executability
is checked independently of the remaining attack count. Durations, sessions,
outcomes and observations are finite supplied assumptions, never AWS evidence.
"""
from __future__ import annotations

from collections import deque
from copy import deepcopy
from dataclasses import replace
from itertools import product
from time import monotonic

from .joint_recovery import (
    _JointReference, _joint_fixture, JOINT_REFERENCE_VERSION, KEY_NAMES, LABELS,
    DENY, CANCEL, ENABLE, START, EVENT_OPERATIONS)
from .reference import _require, UnsupportedFragment

RECOVERY_CLOSURE_VERSION = "1.0.0"
RECOVERY_CLOSURE_FRAGMENT = "distinct-key-EBS/one-attacker/numeric-prefix-safe-joint-recovery"
OBJECTIVES = ("conservative", "strategy_specific", "current_attack_only")


class _RecoveryClosureReference(_JointReference):
    """Independent numeric safety extension of the prior joint graph."""

    def __init__(self, snapshot, contract, bounds, objective=None):
        _require(isinstance(bounds, dict) and isinstance(bounds.get("containment_timing"), dict),
                 "Explicit containment timing is required")
        supplied = bounds["containment_timing"].get("recovery_containment", "conservative")
        _require(isinstance(supplied, str) and supplied in OBJECTIVES[:2], "Unknown supplied recovery-containment objective")
        _require(objective is None or isinstance(objective, str) and objective in OBJECTIVES,
                 "Unknown reference comparison objective")
        projected_bounds = deepcopy(bounds)
        # This removes only the already validated selector. Every source
        # policy, coverage fact and physical state is checked by the base.
        projected_bounds["containment_timing"].pop("recovery_containment", None)
        super().__init__(snapshot, contract, projected_bounds)
        self.objective = objective or supplied
        self.safety_cache = {}
        self.safety_checks = self.rejected_unsafe_transitions = 0
        self.unsafe_witnesses = []
        self._unsafe_effect = False

    def safe(self, frame):
        # Job/validation fields do not change attacker request authority in
        # this fragment. No attacks_left value occurs in this cache key.
        physical = replace(frame, backup=-1, job=0, validation=0)
        if physical not in self.safety_cache:
            self.check()
            self.safety_checks += 1
            self.safety_cache[physical] = not self.attack_states(physical)
        return self.safety_cache[physical]

    def contained(self, belief):
        if self.objective == "conservative":
            return super().contained(belief)
        return all(not world.pending and self.safe(world.frame) for world in belief)

    def effect(self, world, event, tick, phase):
        children, uncertain = super().effect(world, event, tick, phase)
        if phase == 1 and self.objective == "strategy_specific":
            for child in children:
                if not self.safe(child.frame):
                    self._unsafe_effect = True
                    if len(self.unsafe_witnesses) < 12:
                        witness = {"tick": tick, "operation": EVENT_OPERATIONS[event.kind],
                                   "key_states": list(child.frame.keys), "denied_roles_bitmask": child.frame.denied,
                                   "attack_budget_remaining": child.attacks_left}
                        if witness not in self.unsafe_witnesses:
                            self.unsafe_witnesses.append(witness)
        return children, uncertain

    def transition(self, token, action):
        self._unsafe_effect = False
        guarded = token[2] == 1 and self.objective == "strategy_specific"
        if guarded and any(not self.safe(world.frame) for world in token[3]):
            self.rejected_unsafe_transitions += 1
            return True, frozenset()
        bad, children = super().transition(token, action)
        # A single unsafe intermediate effect refutes a universal guarantee,
        # even when later zero-delay effects happen to hide that prefix.
        if guarded and (self._unsafe_effect or any(not self.safe(world.frame) for child in children for world in child[3])):
            self.rejected_unsafe_transitions += 1
            return True, frozenset()
        return bad, children

    def solve(self):
        if self.objective == "conservative":
            return super().solve()
        queue = deque([self.root]); scheduled = {self.root}; terminals = {}
        while queue:
            token = queue.popleft(); self.check(); self.beliefs += 1
            elapsed, responses, phase, belief, observation = token
            if phase == 0 and not all(self.repairable(world.frame) for world in belief):
                terminals[token] = False; continue
            if phase == 1:
                if self.objective == "strategy_specific" and any(not self.safe(world.frame) for world in belief):
                    terminals[token] = False; continue
                if self.terminal_recovery(token):
                    terminals[token] = True; continue
                if any(world.frame.job in (3, 4) or world.frame.validation == 3 for world in belief):
                    terminals[token] = False; continue
                if not {"restore_jobs", "application_validation"} <= set(self.recovery_fields) or elapsed > self.sessions_valid:
                    terminals[token] = None; continue
            edges = []
            if phase == 0 and self.contained(belief):
                child = elapsed, responses, 1, belief, observation
                self.phase_entries.append((token, child))
                edges.append(("enter_recovery", False, frozenset({child})))
                if child not in scheduled:
                    scheduled.add(child); queue.append(child)
            deadline = self.horizon if phase == 0 else self.deadline
            if elapsed < deadline:
                for action in self.actions(phase, belief) if responses else [None]:
                    bad, children = self.transition(token, action)
                    edges.append((action, bad, children))
                    for child in children:
                        if child not in scheduled:
                            scheduled.add(child); queue.append(child)
            if edges:
                self.graph[token] = edges
            else:
                terminals[token] = False
        results = dict(terminals)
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


def recovery_closure_reference_analyze(snapshot, contract, bounds=None, *, objective=None):
    """Compute a finite label; comparisons can select an unsafe ablation."""
    started = monotonic()
    result = {"reference_version": RECOVERY_CLOSURE_VERSION, "base_joint_reference_version": JOINT_REFERENCE_VERSION,
              "fragment": RECOVERY_CLOSURE_FRAGMENT, "supported": False, "complete": False,
              "model_status": "unknown", "live_cloud_verified": False, "provider_conformance_verified": False,
              "recovery_strategy_verified": False, "overall_restore_deadline_verified": False,
              "model_recovery_strategy_verified": False, "model_overall_restore_deadline_verified": False}
    model = None
    try:
        model = _RecoveryClosureReference(snapshot, contract, bounds or {}, objective)
        result["supported"] = True
        result["objective"] = model.objective
        result["model_status"] = model.solve()
        result["complete"] = True
        won = result["model_status"] == "winning_within_model"
        result.update(model_recovery_strategy_verified=won, model_overall_restore_deadline_verified=won)
    except (UnsupportedFragment, TimeoutError) as exc:
        result["reason"] = str(exc)
    if model:
        result.update(examined_states=model.examined, belief_states=model.beliefs,
                      transition_branches=model.branches, maximum_belief_width=model.max_width,
                      phase_entry_ticks=sorted({before[0] for before, _ in model.phase_entries}),
                      winning_phase_entry_ticks=sorted({before[0] for before, after in model.phase_entries
                                                        if model.results.get(after) is True}),
                      phase_entries_preserve_tick_budget_belief_observation=all(
                          before[:2] == after[:2] and before[3:] == after[3:] for before, after in model.phase_entries),
                      safety_checks=model.safety_checks, rejected_unsafe_transitions=model.rejected_unsafe_transitions,
                      unsafe_prefix_witnesses=model.unsafe_witnesses)
    result["duration_seconds"] = round(monotonic() - started, 6)
    return result


def generated_recovery_closure_cases():
    """Retain elementary hand obligations across identical objective inputs."""
    win, lose, unknown = "winning_within_model", "no_winning_strategy", "unknown"

    def make(identity, family, mutate=None, *, conservative=lose, strategy=win, current=win, reason="", alternatives=2,
             comparable=True):
        snapshot, contract, bounds = _joint_fixture(alternatives)
        bounds["max_states"] = 200000
        bounds["containment_timing"]["recovery_containment"] = "strategy_specific"
        if mutate:
            mutate(snapshot, contract, bounds)
        return {"id": identity, "family": family, "input_kind": "generated_model_test",
                "snapshot": snapshot, "contract": contract, "bounds": bounds, "comparable": comparable,
                "hand_checked_statuses": {"conservative": conservative, "strategy_specific": strategy, "current_attack_only": current},
                "hand_checked_reason": reason}

    def keys(snapshot):
        return [resource for resource in snapshot["resources"] if resource["type"] == "kms_key"]

    def attacker(snapshot, operation, target):
        snapshot["principals"][0]["identity_policies"] = [{"Statement": [
            {"Effect": "Allow", "Action": operation, "Resource": target}]}]

    def denial(snapshot, enabled):
        statements = snapshot["principals"][1]["identity_policies"][0]["Statement"]
        if not enabled:
            statements[:] = [statement for statement in statements if statement["Action"] != "iam:PutRolePolicy"]

    dormant_attacks = (("Disabled", "kms:DisableKey"), ("PendingDeletion", "kms:DisableKey"),
                       ("PendingDeletion", "kms:ScheduleKeyDeletion"))
    for (dangerous_state, operation), safe_state, allow_deny in product(dormant_attacks, KEY_NAMES[:3], (False, True)):
        repairs = KEY_NAMES.index(safe_state)
        def mutate(s, c, b, dangerous_state=dangerous_state, operation=operation, safe_state=safe_state, allow_deny=allow_deny):
            ks = keys(s); ks[0]["properties"]["state"] = safe_state; ks[1]["properties"]["state"] = dangerous_state
            attacker(s, operation, ks[1]["id"]); denial(s, allow_deny)
        yield make(f"unused-{dangerous_state.lower()}-{operation.split(':')[1].lower()}-safe{safe_state.lower()}-deny{int(allow_deny)}",
                   "unused_dangerous_alternative", mutate, conservative=win if allow_deny else lose,
                   reason=f"Only the unused second key carries dormant attacker authority. Recover the first key with {repairs} repairs and leave that second key unchanged. Conservative projection requires a deny; the chosen safe continuation does not.")

    for (state, operation), allow_deny, deny_delay, attacks_left in product(dormant_attacks, (False, True), (0, 1, 2), (0, 1)):
        def mutate(s, c, b, state=state, operation=operation, allow_deny=allow_deny, deny_delay=deny_delay, attacks_left=attacks_left):
            ks = keys(s); ks[0]["properties"]["state"] = state
            attacker(s, operation, ks[0]["id"]); denial(s, allow_deny)
            b["attack_depth"] = attacks_left
            b["containment_timing"]["operation_delays"]["iam:PutRolePolicy"] = {"min_ticks": deny_delay, "max_ticks": deny_delay}
        expected = win if allow_deny else lose
        yield make(f"chosen-{state.lower()}-{operation.split(':')[1].lower()}-deny{int(allow_deny)}-delay{deny_delay}-budget{attacks_left}",
                   "chosen_repair_requires_further_containment", mutate, conservative=expected, strategy=expected,
                   reason="There is one recoverable alternative. Repair reopens attacker authority regardless of remaining attack budget. A further effective deny makes repair safe; recovery-at-first-quiescence must backtrack to that deny.", alternatives=1)

    for lo, hi in ((0, 0), (0, 1), (1, 2), (2, 3)):
        needed = max(1, hi) + 2
        for deadline in (needed - 1, needed):
            def mutate(s, c, b, lo=lo, hi=hi, deadline=deadline):
                ks = keys(s)
                ks[0]["properties"]["state"] = "Disabled"; ks[1]["properties"]["state"] = "PendingDeletion"
                attacker(s, "kms:ScheduleKeyDeletion", ks[1]["id"]); denial(s, False)
                r = b["containment_timing"]["recovery"]
                r["operation_delays"]["kms:EnableKey"] = {"min_ticks": lo, "max_ticks": hi}
                b["containment_timing"]["operation_delays"]["kms:EnableKey"] = {"min_ticks": lo, "max_ticks": hi}
                r["deadline_ticks"] = deadline
            expected = win if deadline >= needed else lose
            yield make(f"safe-repair-interval{lo}-{hi}-deadline{deadline}", "safe_delayed_repair_deadline", mutate,
                       strategy=expected, current=expected,
                       reason=f"Safe selected key enable may arrive at tick {hi}; serialization requires at least one request tick. Start and validation add two ticks, so the universal completion boundary is {needed}.")

    for stage, outcomes in (("restore", ["COMPLETED", "FAILED"]), ("restore", ["ABORTED"]),
                            ("validation", ["passed", "failed"])):
        def mutate(s, c, b, stage=stage, outcomes=outcomes):
            ks = keys(s); ks[1]["properties"]["state"] = "Disabled"
            attacker(s, "kms:DisableKey", ks[1]["id"]); denial(s, False)
            b["containment_timing"]["recovery"][stage + "_outcomes"] = outcomes
        yield make("universal-" + stage + "-" + "-".join(outcomes).lower(), "universal_job_and_validation_outcomes", mutate,
                   strategy=lose, current=lose, reason="One supplied restore or application-validation outcome fails. A universal strategy cannot select only the successful outcome.")

    for visible, deadline in product((False, True), (3, 4)):
        def mutate(s, c, b, visible=visible, deadline=deadline):
            attacker(s, "kms:DisableKey", "*")
            b["containment_timing"]["operation_delays"]["iam:PutRolePolicy"] = {"min_ticks": 1, "max_ticks": 1}
            b["containment_timing"]["observation_fields"] = ["denied_roles"]
            r = b["containment_timing"]["recovery"]
            r["observation_fields"] = ["denied_roles", "restore_jobs", "application_validation"] + (["keys"] if visible else [])
            r["deadline_ticks"] = deadline
        expected = win if visible and deadline >= 4 else lose
        yield make(f"hidden-keys-visible{int(visible)}-deadline{deadline}", "uniform_hidden_world_choice", mutate,
                   conservative=expected, strategy=expected, current=expected,
                   reason="One attacker disable may precede effective denial at tick one. Every world has a usable key, but no common backup is known. A recovery wait reveals keys at tick two only when selected, then start/validation finish by tick four.")

    for allow_deny, attacks_left in product((False, True), (0, 1)):
        def mutate(s, c, b, allow_deny=allow_deny, attacks_left=attacks_left):
            attacker(s, "kms:DisableKey", keys(s)[0]["id"]); denial(s, allow_deny); b["attack_depth"] = attacks_left
        expected = win if allow_deny else lose
        yield make(f"enabled-authority-deny{int(allow_deny)}-budget{attacks_left}", "exhausted_budget_is_not_containment", mutate,
                   conservative=expected, strategy=expected, current=expected,
                   reason="Enabled attacker requests remain executable even with zero remaining modeled attack moves. Effective denial is necessary for containment.", alternatives=1)

    def deleted_unused(s, c, b):
        ks = keys(s); ks[1]["properties"]["state"] = "Deleted"
        attacker(s, "kms:DisableKey", ks[1]["id"]); denial(s, False)
    yield make("deleted-unused-is-not-resurrected", "irreversible_deleted_key", deleted_unused, conservative=win,
               reason="Deleted key is never projected or repaired to Enabled. All objectives can restore the other alternative safely.")

    refusals = (
        ("condition", lambda s, c, b: s["principals"][0]["identity_policies"][0]["Statement"][0].update(Condition={"StringEquals": {"x": "y"}})),
        ("incomplete-coverage", lambda s, c, b: s["principals"][0]["coverage"].update(identity_policies_complete=False)),
        ("unmodeled-mutation", lambda s, c, b: s["principals"][0]["identity_policies"][0]["Statement"][0].update(Action="iam:UpdateAssumeRolePolicy", Resource=c["destination"]["restore_role_arn"])),
        ("unknown-objective", lambda s, c, b: b["containment_timing"].update(recovery_containment="unsafe_unrestricted")),
    )
    for identity, mutate in refusals:
        yield make("refuse-" + identity, "explicit_reference_refusal", mutate, conservative=unknown, strategy=unknown,
                   current=unknown, comparable=False,
                   reason="A source fact is outside the explicitly validated independent fragment. Reference refusal is reported separately from supported comparison results.")
