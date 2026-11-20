"""Independent joint reference extension for acquired attacker-role sessions.

This extension reuses the *independent* joint oracle's event/observation graph,
backwards table and atomic structural validator. It imports no application
code. Its new authority state is a numeric held-role mask, not the application's
set state. Every original principal/policy/trust fact is validated before a
policy-free three-role structural projection is built. Structural projection
does not decide authority. No credential/provider calls or database writes occur.

Closed fragment: one/two distinct-key EBS alternatives; three required roles
and zero/two auxiliary attacker roles; exact unconditional role caller/trust
permissions; atomic attacker acquisition; delayed defender denials/repairs;
the prior serialized asynchronous recovery fragment. Trusted/service overlap
is explicitly unknown. Existing sessions survive denial of their source role.
"""
from __future__ import annotations

from collections import deque
from copy import deepcopy
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
from itertools import permutations, product
from time import monotonic

from .joint_recovery import (_JointReference, Frame, World, Event, DENY, CANCEL,
                             ENABLE, START, COMPLETE, VALIDATE, EVENT_OPERATIONS,
                             LABELS, _joint_fixture)
from .reference import _decision, _require, _statements, UnsupportedFragment

AUTHORITY_REFERENCE_VERSION = "1.0.0"
AUTHORITY_FRAGMENT = "joint-distinct-key-EBS/exact-unconditional-caller-trust/one-to-three-held-attacker-roles"
IDENTITY_ACTIONS = frozenset({"ec2:describevolumes", "ec2:createvolume", "kms:decrypt",
    "kms:disablekey", "kms:schedulekeydeletion", "kms:cancelkeydeletion", "kms:enablekey",
    "backup:deleterecoverypoint", "backup:startrestorejob", "backup:describerestorejob",
    "iam:putrolepolicy", "iam:passrole", "sts:assumerole"})


@dataclass(frozen=True)
class AuthorityFrame(Frame):
    held: int = 1


class _AuthorityReference(_JointReference):
    """Independent inherited graph with a separately encoded attacker mask."""

    def __init__(self, snapshot, contract, bounds):
        _require(isinstance(snapshot, dict) and isinstance(contract, dict) and isinstance(bounds, dict), "Mappings required")
        _require(isinstance(contract.get("destination"), dict), "Destination mapping required")
        original = snapshot.get("principals")
        _require(isinstance(original, list) and 3 <= len(original) <= 5 and all(isinstance(p, dict) for p in original),
                 "Three required roles and at most two auxiliary attacker roles required")
        _require(all(isinstance(p.get("arn"), str) for p in original), "Explicit role ARNs required")
        by_arn = {p["arn"]: p for p in original}
        _require(len(by_arn) == len(original), "Unique collected principal ARNs required")
        primary = [contract.get("compromised_principal_arn"), contract.get("recovery_principal_arn"),
                   contract["destination"].get("restore_role_arn")]
        _require(all(isinstance(r, str) and r in by_arn for r in primary) and len(set(primary)) == 3,
                 "Distinct required collected roles required")
        roles = primary + sorted(set(by_arn) - set(primary))
        account = snapshot.get("account_id")
        _require(isinstance(account, str) and len(account) == 12 and account.isdigit(), "Single account required")
        _require(all(r.startswith(f"arn:aws:iam::{account}:role/") for r in roles), "Same-account IAM roles required")
        policies, trusts = [], []
        for role in roles:
            p = by_arn[role]
            _require(p.get("account_id") == account and not any(str(k).startswith("_") for k in p), "Canonical principal required")
            coverage = p.get("coverage")
            _require(isinstance(coverage, dict) and all(coverage.get(k) is True for k in
                ("identity_policies_complete", "boundary_complete", "trust_complete")), "Complete original principal coverage required")
            _require(all(coverage.get(k) in {"absent", "not_applicable"} for k in ("session_policies", "scp", "rcp"))
                     and not p.get("session_policies") and p.get("permissions_boundary") is None and not p.get("request_context"),
                     "Session/organization policies, boundaries and request contexts excluded")
            docs = p.get("identity_policies")
            _require(isinstance(docs, list), "Explicit identity documents required")
            for doc in docs:
                for statement in _statements(doc):
                    actions = statement["Action"] if isinstance(statement["Action"], list) else [statement["Action"]]
                    _require(all(action.lower() in IDENTITY_ACTIONS for action in actions), "Identity action outside exact modeled fragment")
            trust = _statements(p.get("trust_policy"), principals=True)
            for statement in trust:
                _require(statement["Action"] == "sts:AssumeRole" and statement.get("Resource", "*") in {"*", role},
                         "Exact unconditional AssumeRole trust required")
                principal = statement["Principal"]
                if principal == {"Service": "backup.amazonaws.com"}:
                    _require(role == roles[2], "Only the Backup execution role may trust the Backup service")
                else:
                    _require(set(principal) == {"AWS"}, "Only direct collected role trust is supported")
                    identities = principal["AWS"] if isinstance(principal["AWS"], list) else [principal["AWS"]]
                    _require(identities and all(isinstance(identity, str) and identity in roles for identity in identities)
                             and len(set(identities)) == len(identities), "Exact known collected role trust required")
            policies.append(docs); trusts.append(trust)
        service = [s for s in trusts[2] if s["Principal"] == {"Service": "backup.amazonaws.com"}]
        _require(len(service) == 1, "One explicit Backup service trust statement required")
        attack_indices = (0, *range(3, len(roles)))
        for actor, docs in enumerate(policies):
            for target, role in enumerate(roles):
                allowed_assumption = actor in attack_indices and target != 0
                _require(allowed_assumption or not _decision(docs, "sts:AssumeRole", role), "Responder/service/original-role acquisition excluded")
                allowed_deny = target in (1, 2) if actor in attack_indices else target in attack_indices if actor == 1 else False
                _require(allowed_deny or not _decision(docs, "iam:PutRolePolicy", role), "Role-policy target outside exact fragment")
        profile = bounds.get("containment_timing")
        _require(isinstance(profile, dict), "Explicit containment timing profile required")
        initially = profile.get("initial_attacker_role_arns")
        _require(isinstance(initially, list) and initially and all(isinstance(r, str) and r in by_arn for r in initially)
                 and len(set(initially)) == len(initially) and profile.get("sessions_complete") is True,
                 "Complete unique collected initially held attacker roles required")
        # Every original identity/trust document and role layer has been
        # validated. The inherited projection now validates resource facts;
        # authority is restored from originals immediately after construction.
        projected = deepcopy(snapshot)
        projected["principals"] = [deepcopy(by_arn[r]) for r in primary]
        for p in projected["principals"]:
            p["identity_policies"] = [{"Statement": []}]
            p["trust_policy"] = {"Statement": []}
        projected["principals"][2]["trust_policy"] = {"Statement": deepcopy(service)}
        projected_bounds = deepcopy(bounds)
        projected_bounds["containment_timing"]["initial_attacker_role_arns"] = [roles[0]]
        super().__init__(projected, contract, projected_bounds)
        self.roles, self.policies, self.trusts = roles, policies, trusts
        self.helper_trusted = False
        self.protected_mask = (1 << 1) | (1 << 2)
        self.attack_indices = attack_indices
        held = 1 | sum(1 << roles.index(r) for r in initially)
        initial = AuthorityFrame(self.initial_keys, held=held)
        root_world = World(initial, self.attack_limit, 1 << 1, (), ((0, initial),))
        self.root = (0, self.response_limit, 0, frozenset({root_world}), (0, self.projection(initial, self.containment_fields)))

    def can_assume(self, frame, actor):
        return False  # Recovery-only helper acquisition is outside this extension.

    def attacker_can_assume(self, frame, actor, target):
        # A role-wide identity denial on the target does not rewrite trust.
        # Acquiring that session is still possible; its operations remain denied.
        if not self.allowed(frame, actor, "sts:AssumeRole", self.roles[target]):
            return False
        granted = False
        for statement in self.trusts[target]:
            principal = statement["Principal"]
            values = principal.get("AWS", [])
            values = values if isinstance(values, list) else [values]
            if self.roles[actor] in values:
                if statement["Effect"] == "Deny":
                    return False
                granted = True
        return granted

    def unknown_acquisition(self, frame):
        """Direct role trust without caller Allow is outside exact semantics.

        Definite caller/target denial remains decisive. This is a declared
        unsupported policy route, not an assertion that AWS rejects it.
        """
        for actor in self.attack_indices:
            if not frame.held & (1 << actor) or frame.denied & (1 << actor):
                continue
            for target in range(1, len(self.roles)):
                if frame.held & (1 << target):
                    continue
                if _decision(self.policies[actor], "sts:AssumeRole", self.roles[target]):
                    continue
                explicit_deny = any(statement["Effect"] == "Deny"
                    and any(fnmatchcase("sts:assumerole", a.lower()) for a in
                        (statement["Action"] if isinstance(statement["Action"], list) else [statement["Action"]]))
                    and any(fnmatchcase(self.roles[target], r) for r in
                        (statement["Resource"] if isinstance(statement["Resource"], list) else [statement["Resource"]]))
                    for doc in self.policies[actor] for statement in _statements(doc))
                if explicit_deny:
                    continue
                trust_allow = trust_deny = False
                for statement in self.trusts[target]:
                    values = statement["Principal"].get("AWS", [])
                    values = values if isinstance(values, list) else [values]
                    if self.roles[actor] in values:
                        if statement["Effect"] == "Deny": trust_deny = True
                        else: trust_allow = True
                if trust_allow and not trust_deny:
                    return True
        return False

    def attack_states(self, frame):
        result = set()
        for actor in self.attack_indices:
            if not frame.held & (1 << actor):
                continue
            for key, value in enumerate(frame.keys):
                for operation, target in (("kms:DisableKey", 1), ("kms:ScheduleKeyDeletion", 2)):
                    executable = value == 0 if target == 1 else value in (0, 1)
                    if executable and self.allowed(frame, actor, operation, self.keys[key]):
                        keys = list(frame.keys); keys[key] = target
                        result.add(replace(frame, keys=tuple(keys)))
                if (not frame.deleted & (1 << key) and self.unlocked[key]
                        and self.allowed(frame, actor, "backup:DeleteRecoveryPoint", self.backup_arns[key])):
                    result.add(replace(frame, deleted=frame.deleted | (1 << key)))
            for target in (1, 2):
                if not frame.denied & (1 << target) and self.allowed(frame, actor, "iam:PutRolePolicy", self.roles[target]):
                    result.add(replace(frame, denied=frame.denied | (1 << target)))
            for target in range(1, len(self.roles)):
                if not frame.held & (1 << target) and self.attacker_can_assume(frame, actor, target):
                    result.add(replace(frame, held=frame.held | (1 << target)))
        return result

    def durable_containment(self, frame):
        physical = replace(frame, backup=-1, job=0, validation=0)
        if physical not in self.containment_cache:
            self.check()
            projected = replace(physical, keys=tuple(0 if key in (1, 2) else key for key in physical.keys))
            self.containment_cache[physical] = (not self.unknown_acquisition(physical)
                and not self.unknown_acquisition(projected)
                and not self.attack_states(physical) and not self.attack_states(projected))
        return self.containment_cache[physical]

    def projection(self, frame, fields):
        result = dict(super().projection(frame, fields))
        if "attacker_roles" in result:
            result["attacker_roles"] = tuple(sorted(role for index, role in enumerate(self.roles) if getattr(frame, "held", 1) & (1 << index)))
        return tuple((field, result[field]) for field in fields)

    def actions(self, phase, belief):
        if phase:
            return super().actions(phase, belief)
        proposed = set()
        for world in belief:
            frame = world.frame
            for target in self.attack_indices:
                if frame.held & (1 << target) and not frame.denied & (1 << target) and self.allowed(frame, 1, "iam:PutRolePolicy", self.roles[target]):
                    proposed.add((1, DENY, target))
            for key, value in enumerate(frame.keys):
                kind = CANCEL if value == 2 else ENABLE if value == 1 else None
                if kind and self.allowed(frame, 1, EVENT_OPERATIONS[kind], self.keys[key]):
                    proposed.add((1, kind, key))
        return [None, *sorted(a for a in proposed if all(self.uniform(w, a, phase) for w in belief))]

    def uniform(self, world, action, phase):
        actor, kind, target = action
        resource = self.roles[target] if kind == DENY else self.keys[target]
        blocked = any((e.kind == DENY) == (kind == DENY) and e.target == target for e in world.pending)
        expected = 2 if kind == CANCEL else 1 if kind == ENABLE else None
        return not blocked and (expected is None or world.frame.keys[target] == expected) and self.allowed(world.frame, actor, EVENT_OPERATIONS[kind], resource)

    def effect(self, world, event, tick, phase):
        if event.kind == DENY:
            self.check(); self.branches += 1
            return {replace(world, frame=replace(world.frame, denied=world.frame.denied | (1 << event.target)))}, False
        return super().effect(world, event, tick, phase)

    def guard_status(self, frame):
        if frame.held & self.protected_mask:
            return None
        return self.repairable(frame)

    def deliver(self, world, tick, phase):
        result = set(); bad = unknown = False
        choices = [tuple(choice for choice, allowed in ((False, tick < e.latest), (True, tick >= e.earliest)) if allowed) for e in world.pending]
        for selected in product(*choices):
            arrived = tuple(e for e, yes in zip(world.pending, selected) if yes)
            kept = tuple(e for e, yes in zip(world.pending, selected) if not yes)
            for order in permutations(arrived):
                current = {replace(world, pending=kept)}
                for event in order:
                    following = set()
                    for branch in current:
                        children, uncertain = self.effect(branch, event, tick, phase)
                        unknown |= uncertain
                        for child in children:
                            guard = self.guard_status(child.frame) if phase == 0 else True
                            if guard is False: bad = True
                            elif guard is None: unknown = True
                            else: following.add(child)
                    current = following
                result.update(current)
        return result, bad, unknown

    def transition(self, token, action):
        # Joint reference transition copied with an explicit third-valued
        # overlap guard. No application transition helper is used.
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
                event = Event(kind, target, elapsed + lo, elapsed + hi, world.frame.keys[target] if kind in (CANCEL, ENABLE) else -1)
                submitted = replace(world, frame=replace(world.frame, validation=1)) if kind == VALIDATE else world
                issued, uncertain = self.enqueue(submitted, event, elapsed, phase)
                unknown |= uncertain
            for accepted in issued:
                guard = self.guard_status(accepted.frame) if phase == 0 else True
                if guard is False: bad = True; continue
                if guard is None: unknown = True; continue
                attacked = {accepted}
                if phase == 0 and accepted.attacks_left:
                    unknown |= self.unknown_acquisition(accepted.frame)
                    attacked.update(replace(accepted, frame=f, attacks_left=accepted.attacks_left - 1) for f in self.attack_states(accepted.frame))
                for branch in attacked:
                    guard = self.guard_status(branch.frame) if phase == 0 else True
                    if guard is False: bad = True; continue
                    if guard is None: unknown = True; continue
                    delivered, lost, uncertain = self.deliver(branch, elapsed + 1, phase)
                    bad |= lost; unknown |= uncertain; possible.update(delivered)
        if phase == 1:
            if any(w.frame.job in (3, 4) or w.frame.validation == 3 for w in possible): bad = True
            if bad: return True, frozenset()
            if elapsed + 1 > self.sessions_valid: return None, frozenset()
            if any(w.frame.job != 0 for w in possible):
                common = (1 << len(self.roles)) - 1
                for world in possible: common &= world.actors & ~world.frame.denied
                if not any(common & (1 << actor) and all(self.allowed(w.frame, actor, "backup:DescribeRestoreJob", "*") for w in possible) for actor in (1,)):
                    return None, frozenset()
        groups = {}
        fields = self.containment_fields if phase == 0 else self.recovery_fields
        for world in possible:
            tick = elapsed + 1
            history = tuple((t, f) for t, f in (*world.history, (tick, world.frame)) if t >= tick - self.lag)
            world = replace(world, history=history)
            for timestamp, frame in history:
                groups.setdefault((timestamp, self.projection(frame, fields)), set()).add(world)
        children = set()
        for observation, worlds in groups.items():
            self.observation_branches += 1
            if len(worlds) > self.belief_limit: raise TimeoutError("Independent authority belief-width limit reached")
            self.max_width = max(self.max_width, len(worlds))
            children.add((elapsed + 1, responses - int(action is not None), phase, frozenset(worlds), observation))
        return True if bad else None if unknown else False, frozenset(children)

    def solve(self):
        queue = deque([self.root]); scheduled = {self.root}; terminals = {}
        while queue:
            token = queue.popleft(); self.check(); self.beliefs += 1
            elapsed, responses, phase, belief, observation = token
            if phase == 0:
                guards = [self.guard_status(w.frame) for w in belief]
                if False in guards: terminals[token] = False; continue
                if None in guards: terminals[token] = None; continue
                if self.contained(belief):
                    child = elapsed, responses, 1, belief, observation
                    self.phase_entries.append((token, child)); self.graph[token] = [("enter_recovery", False, frozenset({child}))]
                    if child not in scheduled: scheduled.add(child); queue.append(child)
                    continue
            else:
                if self.terminal_recovery(token): terminals[token] = True; continue
                if any(w.frame.job in (3, 4) or w.frame.validation == 3 for w in belief): terminals[token] = False; continue
                if not {"restore_jobs", "application_validation"} <= set(self.recovery_fields) or elapsed > self.sessions_valid:
                    terminals[token] = None; continue
            if elapsed >= (self.horizon if phase == 0 else self.deadline): terminals[token] = False; continue
            edges = []
            for action in self.actions(phase, belief) if responses else [None]:
                bad, children = self.transition(token, action); edges.append((action, bad, children))
                for child in children:
                    if child not in scheduled: scheduled.add(child); queue.append(child)
            if phase == 0 and any(self.unknown_acquisition(w.frame) for w in belief):
                edges.append(("unsupported_direct_trust", None, frozenset()))
            self.graph[token] = edges
        results = dict(terminals)
        for token in sorted(self.graph, key=lambda t: (t[0], t[2]), reverse=True):
            win = uncertain = False
            for _, bad, children in self.graph[token]:
                if bad is True or any(results[c] is False for c in children): continue
                if bad is False and children and all(results[c] is True for c in children): win = True
                elif bad is None or any(results[c] is None for c in children): uncertain = True
            results[token] = True if win else None if uncertain else False
        self.results = results
        return LABELS[results[self.root]]


def authority_recovery_reference_analyze(snapshot, contract, bounds=None):
    started = monotonic()
    result = {"reference_version": AUTHORITY_REFERENCE_VERSION, "fragment": AUTHORITY_FRAGMENT,
        "supported": False, "complete": False, "model_status": "unknown", "live_cloud_verified": False,
        "provider_conformance_verified": False, "recovery_strategy_verified": False,
        "overall_restore_deadline_verified": False, "model_recovery_strategy_verified": False,
        "model_overall_restore_deadline_verified": False}
    model = None
    try:
        model = _AuthorityReference(snapshot, contract, bounds or {})
        result["supported"] = True; result["model_status"] = model.solve(); result["complete"] = True
        won = result["model_status"] == "winning_within_model"
        result.update(model_recovery_strategy_verified=won, model_overall_restore_deadline_verified=won)
    except (UnsupportedFragment, TimeoutError) as exc:
        result["reason"] = str(exc)
    if model:
        result.update(examined_states=model.examined, belief_states=model.beliefs,
            transition_branches=model.branches, observation_branches=model.observation_branches,
            maximum_belief_width=model.max_width, auxiliary_attacker_roles=len(model.roles) - 3,
            phase_entry_count=len(model.phase_entries), phase_entry_ticks=sorted({a[0] for a, _ in model.phase_entries}),
            phase_entries_preserve_tick_budget_belief_observation=all(a[:2] == b[:2] and a[3:] == b[3:] for a, b in model.phase_entries))
    result["duration_seconds"] = round(monotonic() - started, 6)
    return result


def _authority_fixture(auxiliaries=1, alternatives=1):
    snapshot, contract, bounds = _joint_fixture(alternatives=alternatives)
    attacker = contract["compromised_principal_arn"]
    for index in range(auxiliaries):
        p = deepcopy(snapshot["principals"][0]); p["arn"] = attacker.rsplit("/", 1)[0] + f"/ModelDerived{index + 1}"
        p["identity_policies"] = [{"Statement": []}]
        p["trust_policy"] = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": attacker}}]}
        snapshot["principals"].append(p)
    bounds.update(attack_depth=2, recovery_depth=10)
    bounds["containment_timing"].update(horizon_ticks=4)
    bounds["containment_timing"]["observation_fields"].append("attacker_roles")
    return snapshot, contract, bounds


def generated_authority_recovery_cases():
    """Hand-derived cases; expected labels do not call either solver."""
    def policy(s, index, action, resource="*", effect="Allow"):
        s["principals"][index]["identity_policies"] = [{"Statement": [{"Effect": effect, "Action": action, "Resource": resource}]}]
    def case(identity, family, expected, reason, mutate, auxiliaries=1, alternatives=1):
        s, c, b = _authority_fixture(auxiliaries, alternatives); mutate(s, c, b)
        return {"id": identity, "family": family, "input_kind": "generated_model_test", "snapshot": s,
                "contract": c, "bounds": b, "hand_checked_model_status": expected, "hand_checked_reason": reason}
    def allow_denials(s, roles):
        s["principals"][1]["identity_policies"][0]["Statement"][1]["Resource"] = roles
    def deny_delay(b, lo, hi):
        b["containment_timing"]["operation_delays"]["iam:PutRolePolicy"] = {"min_ticks": lo, "max_ticks": hi}
    # Two already-held dangerous sessions need two effective denials. Denying
    # the parent preserves the independently acquired derived session.
    for number, delay, deadline in product((1, 2), (0, 1, 2), (3, 4, 5, 6)):
        needed = (number + 1 if delay <= 1 else number + 2) + 2
        def mutate(s, c, b, number=number, delay=delay, deadline=deadline):
            all_attackers = [s["principals"][i]["arn"] for i in (0, *range(3, 3 + number))]
            b["containment_timing"]["initial_attacker_role_arns"] = all_attackers
            for actor in (0, *range(3, 3 + number)): policy(s, actor, "kms:DisableKey", s["resources"][1]["id"])
            allow_denials(s, all_attackers); deny_delay(b, delay, delay)
            b["containment_timing"]["recovery"]["deadline_ticks"] = deadline
            # Initial key is already Disabled: attacks cannot add damage, but
            # durable handoff must cover authority after eventual repair.
            s["resources"][1]["properties"]["state"] = "Disabled"
        expected = "winning_within_model" if deadline >= needed + 1 else "no_winning_strategy"
        yield case(f"held{number + 1}-deny{delay}-deadline{deadline}", "multiple_initial_sessions_shared_deadline", expected,
            f"{number + 1} independently held roles require distinct denial requests; fixed delay {delay}, one repair and start/validate consume absolute deadline at tick {needed + 1}.", mutate, auxiliaries=number)
    for depth, can_deny in product((0, 1, 2, 3), (False, True)):
        def mutate(s, c, b, depth=depth, can_deny=can_deny):
            held = [s["principals"][i]["arn"] for i in (0, 3)]
            b["containment_timing"]["initial_attacker_role_arns"] = held; b["attack_depth"] = depth
            policy(s, 3, "kms:DisableKey", s["resources"][1]["id"])
            if can_deny: allow_denials(s, held)
        yield case(f"held-derived-depth{depth}-deny{int(can_deny)}", "attack_counter_does_not_establish_containment",
            "winning_within_model" if can_deny else "no_winning_strategy",
            "A dangerous independently held session persists even after attack depth reaches zero. Only effective denial (or absent authority) permits durable recovery.", mutate)
    for interval, visible, deny_derived in product(((0, 0), (0, 1), (1, 1)), (False, True), (False, True)):
        lo, hi = interval
        def mutate(s, c, b, lo=lo, hi=hi, visible=visible, deny_derived=deny_derived):
            derived = s["principals"][3]["arn"]
            policy(s, 0, "sts:AssumeRole", derived); policy(s, 3, "kms:DisableKey", s["resources"][1]["id"])
            if deny_derived: allow_denials(s, [c["compromised_principal_arn"], derived])
            deny_delay(b, lo, hi)
            if not visible: b["containment_timing"]["observation_fields"].remove("attacker_roles")
            b["containment_timing"]["recovery"]["deadline_ticks"] = 8
        yield case(f"acquire-deny{lo}{hi}-visible{int(visible)}-derived-deny{int(deny_derived)}", "hidden_acquisition_and_delayed_denial",
            "winning_within_model" if hi == 0 or deny_derived else "no_winning_strategy",
            "An immediate parent denial prevents acquisition. Any delayed branch admits a derived session that survives parent denial; a common derived denial is legal even where acquisition is hidden.", mutate)
    for caller, trust, trust_deny, identity_deny in product((False, True), repeat=4):
        def mutate(s, c, b, caller=caller, trust=trust, trust_deny=trust_deny, identity_deny=identity_deny):
            derived = s["principals"][3]["arn"]
            policy(s, 0, "sts:AssumeRole" if caller else "ec2:DescribeVolumes", derived)
            if identity_deny: s["principals"][0]["identity_policies"][0]["Statement"].append({"Effect": "Deny", "Action": "sts:AssumeRole", "Resource": derived})
            if not trust: s["principals"][3]["trust_policy"] = {"Statement": []}
            elif trust_deny: s["principals"][3]["trust_policy"]["Statement"].append({"Effect": "Deny", "Action": "sts:AssumeRole", "Principal": {"AWS": c["compromised_principal_arn"]}})
            policy(s, 3, "iam:PutRolePolicy", c["destination"]["restore_role_arn"])
            deny_delay(b, 1, 1)
            # Parent cannot be denied; absent caller/trust makes it harmless.
            s["principals"][1]["identity_policies"][0]["Statement"].pop(1)
        active = caller and trust and not trust_deny and not identity_deny
        unsupported_direct = not caller and trust and not trust_deny and not identity_deny
        yield case(f"caller{int(caller)}-trust{int(trust)}-td{int(trust_deny)}-id{int(identity_deny)}", "exact_caller_and_trust_deny_precedence",
            "unknown" if unsupported_direct else "no_winning_strategy" if active else "winning_within_model",
            "Acquisition in this exact fragment requires caller Allow and direct target trust; explicit caller/trust Deny wins. Direct same-account role trust without identity Allow is deliberately unknown, not denied.", mutate)
    for derived_danger, initially_held in product((False, True), repeat=2):
        def mutate(s, c, b, derived_danger=derived_danger, initially_held=initially_held):
            derived = s["principals"][3]["arn"]
            if initially_held: b["containment_timing"]["initial_attacker_role_arns"].append(derived)
            policy(s, 0, "ec2:DescribeVolumes")
            s["principals"][3]["trust_policy"] = {"Statement": []}
            if derived_danger: policy(s, 3, "kms:DisableKey", s["resources"][1]["id"])
            s["principals"][1]["identity_policies"][0]["Statement"].pop(1)
        yield case(f"harmless-held{int(initially_held)}-danger{int(derived_danger)}", "unused_or_harmless_collected_roles",
            "no_winning_strategy" if initially_held and derived_danger else "winning_within_model",
            "Collected auxiliary roles need not be held. A held role with no supported damaging/acquisition authority is harmless; a dangerous held session without deny remains active.", mutate)
    for overlap in (1, 2):
        yield case(f"initial-overlap{overlap}", "protected_initial_session_overlap", "unknown",
            "An initially held trusted recovery or Backup execution identity invalidates the modeled separation of authority.",
            lambda s, c, b, overlap=overlap: b["containment_timing"]["initial_attacker_role_arns"].append(s["principals"][overlap]["arn"]))
    for target, immediate in product((1, 2), (False, True)):
        def mutate(s, c, b, target=target, immediate=immediate):
            role = s["principals"][target]["arn"]
            policy(s, 0, "sts:AssumeRole", role)
            s["principals"][target]["trust_policy"]["Statement"].append({"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": c["compromised_principal_arn"]}})
            deny_delay(b, 0 if immediate else 1, 0 if immediate else 1)
        yield case(f"acquired-overlap{target}-immediate{int(immediate)}", "protected_acquisition_overlap",
            "winning_within_model" if immediate else "unknown",
            "Immediate denial prevents protected-role acquisition. A delayed denial admits overlap with trusted recovery/service authority and must return unknown.", mutate)
    for outcome in ("restore", "validation"):
        def mutate(s, c, b, outcome=outcome):
            b["containment_timing"]["initial_attacker_role_arns"].append(s["principals"][3]["arn"])
            allow_denials(s, [c["compromised_principal_arn"], s["principals"][3]["arn"]]); policy(s, 3, "kms:DisableKey", s["resources"][1]["id"])
            b["containment_timing"]["recovery"]["restore_outcomes" if outcome == "restore" else "validation_outcomes"] = ["COMPLETED", "FAILED"] if outcome == "restore" else ["passed", "failed"]
        yield case(f"acquired-universal-{outcome}-failure", "joint_universal_outcome_failure", "no_winning_strategy",
            "Containing all independently acquired roles does not defeat a declared failing restore/validation outcome.", mutate)
    for depth in (3, 4, 5):
        def mutate(s, c, b, depth=depth):
            b["containment_timing"]["initial_attacker_role_arns"].append(s["principals"][3]["arn"])
            policy(s, 0, "kms:DisableKey", s["resources"][1]["id"]); policy(s, 3, "kms:DisableKey", s["resources"][1]["id"])
            s["resources"][1]["properties"]["state"] = "Disabled"
            allow_denials(s, [c["compromised_principal_arn"], s["principals"][3]["arn"]]); b["recovery_depth"] = depth
        yield case(f"joint-authority-budget{depth}", "shared_containment_recovery_action_budget",
            "winning_within_model" if depth >= 5 else "no_winning_strategy",
            "Two denial requests leave the original action budget. One repair plus timed start/validate require three further requests; the pointwise oracle initially requires four actions including completion.", mutate)
    for visible, depth, final_deny in product((False, True), (1, 2, 3), (False, True)):
        def mutate(s, c, b, visible=visible, depth=depth, final_deny=final_deny):
            first, second = (s["principals"][i]["arn"] for i in (3, 4))
            policy(s, 0, "sts:AssumeRole", first); policy(s, 3, "sts:AssumeRole", second)
            s["principals"][4]["trust_policy"]["Statement"][0]["Principal"] = {"AWS": first}
            policy(s, 4, "kms:DisableKey", s["resources"][1]["id"])
            allow_denials(s, [c["compromised_principal_arn"], first] + ([second] if final_deny else []))
            deny_delay(b, 1, 1); b["attack_depth"] = depth
            # First denial prevents further parent requests after its one
            # admitted acquisition. Denying first at tick one is immediate at
            # next tick: it may acquire the second before arrival at tick two.
            if not visible: b["containment_timing"]["observation_fields"].remove("attacker_roles")
            b["containment_timing"]["recovery"]["deadline_ticks"] = 8
        yield case(f"chain-visible{int(visible)}-depth{depth}-final-deny{int(final_deny)}", "chained_acquisition_persists_after_parent_denials",
            "winning_within_model" if final_deny or depth == 1 else "no_winning_strategy",
            "One attack permits only the first acquisition; denying that source then closes the chain. Two or more attacks admit the downstream session before source denial, and its own effective denial is necessary. A spent counter never removes already acquired authority.", mutate, auxiliaries=2)
    for visible, delay, deadline in product((False, True), (0, 1, 2), (3, 4, 5)):
        def mutate(s, c, b, visible=visible, delay=delay, deadline=deadline):
            role = s["principals"][3]["arn"]
            b["containment_timing"]["initial_attacker_role_arns"].append(role)
            policy(s, 0, "ec2:DescribeVolumes")
            policy(s, 3, "backup:DeleteRecoveryPoint")
            allow_denials(s, [c["compromised_principal_arn"], role]); deny_delay(b, delay, delay)
            s["resources"][2]["properties"].update(locked=False, lock_mode="none")
            b["attack_depth"] = 1
            b["containment_timing"]["observation_fields"] = ["denied_roles", "attacker_roles"]
            recovery = b["containment_timing"]["recovery"]
            recovery["observation_fields"] = ["restore_jobs", "application_validation"] + (["deleted"] if visible else [])
            recovery["deadline_ticks"] = deadline
        needed = max(1, delay) + (1 if delay and visible else 0) + 2
        yield case(f"derived-two-survivors-visible{int(visible)}-deny{delay}-deadline{deadline}", "derived_session_hidden_alternative_survivor",
            "winning_within_model" if (delay == 0 or visible) and deadline >= needed else "no_winning_strategy",
            "A dangerous held derived session can delete at most one alternative before effective denial. Delayed denial leaves a different survivor in each hidden world; one fresh deleted observation is required before a common restore choice. Immediate denial leaves both alternatives intact.", mutate, alternatives=2)
