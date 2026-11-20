"""Independent complete-policy interpreter for a small active-containment game.

Only standard-library imports. Static permissions are part of Spec, not parsed
from IAM documents. Events commit to hidden absolute delivery ticks.
"""
from dataclasses import dataclass, replace
from collections import deque
import json


class InvalidPolicy(ValueError):
    pass


@dataclass(frozen=True)
class Spec:
    keys: tuple[str, ...]
    roles: tuple[str, str]
    responder: str
    workload: str
    backups: tuple[str, str]
    slots: tuple[int, int]
    held: int = 1
    acquire: bool = True
    attack_budget: int = 1
    response_budget: int = 8
    horizon: int = 4
    deadline: int = 12
    delay: int = 0
    lag: int = 0
    restores: tuple[str, ...] = ("COMPLETED",)
    validations: tuple[str, ...] = ("passed",)


@dataclass(frozen=True)
class Frame:
    keys: tuple[bool, ...]
    held: int
    denied: int = 0
    job: int = -1
    status: str = "NOT_STARTED"
    validation: str = "not_started"


@dataclass(frozen=True)
class World:
    frame: Frame
    attacks: int
    pending: tuple = ()  # (kind, target slot, committed absolute tick)
    history: tuple[Frame, ...] = ()


def observation(spec, frame, phase):
    fields = {"keys": [[key, "Enabled" if state else "Disabled"] for key, state in zip(spec.keys, frame.keys)],
              "deleted": [], "denied_roles": sorted(role for i, role in enumerate(spec.roles) if frame.denied & (1 << i))}
    if phase:
        fields.update(restore_jobs=["" if frame.job < 0 else spec.backups[frame.job], frame.status],
                      application_validation=[frame.validation])
    return fields


def obs_key(obs):
    return json.dumps(obs, sort_keys=True, separators=(",", ":"))


def attacks(spec, frame):
    next_frames = set()
    for actor in range(2):
        if not frame.held & (1 << actor) or frame.denied & (1 << actor):
            continue
        for slot, enabled in enumerate(frame.keys):
            if enabled:
                keys = tuple(False if i == slot else value for i, value in enumerate(frame.keys))
                next_frames.add(replace(frame, keys=keys))
        if actor == 0 and spec.acquire and not frame.held & 2:
            next_frames.add(replace(frame, held=frame.held | 2))
    return next_frames


def _safe(spec, world):
    return not attacks(spec, world.frame)  # deliberately ignores attack budget


def _settle(spec, world, now, phase):
    if phase and not _safe(spec, world):
        raise InvalidPolicy("recovery reopens attacker authority")
    due = next((event for event in world.pending if event[2] <= now), None)
    if due is None:
        return {world}
    kind, target, tick = due
    pending = list(world.pending)
    pending.remove(due)
    world = replace(world, pending=tuple(pending))
    f = world.frame
    if kind == "deny":
        f = replace(f, denied=f.denied | (1 << target))
        children = {replace(world, frame=f)}
    elif kind == "enable":
        f = replace(f, keys=tuple(True if i == target else value for i, value in enumerate(f.keys)))
        children = {replace(world, frame=f)}
    elif kind == "start":
        f = replace(f, job=target, status="RUNNING")
        children = {replace(world, frame=f, pending=world.pending + (("complete", target, tick + delay),))
                    for delay in range(spec.delay + 1)}
    elif kind == "complete":
        children = {replace(world, frame=replace(f, status=value)) for value in spec.restores}
    elif kind == "validate":
        children = {replace(world, frame=replace(f, validation=value)) for value in spec.validations}
    else:
        raise InvalidPolicy("unknown event")
    return {finished for child in children for finished in _settle(spec, child, now, phase)}


def root(spec):
    frame = Frame((True,) * len(spec.keys), spec.held)
    world = World(frame, spec.attack_budget, history=(frame,))
    obs = {"observed_tick": 0, "fields": observation(spec, frame, 0)}
    return (0, spec.response_budget, 0, frozenset({world}), obs_key(obs))


def _action(spec, selected):
    if not isinstance(selected, dict):
        raise InvalidPolicy("action must be a record")
    name = selected.get("action")
    if name in ("wait", "enter_recovery", "validated_terminal") and selected == {"action": name}:
        return name, -1
    if set(selected) != {"actor", "action", "resource_id"} or selected["actor"] != spec.responder:
        raise InvalidPolicy("unsupported actor or action record")
    target = selected["resource_id"]
    if name == "iam:PutRolePolicy" and target in spec.roles:
        return "deny", spec.roles.index(target)
    if name == "kms:EnableKey" and target in spec.keys:
        return "enable", spec.keys.index(target)
    if name == "backup:StartRestoreJob" and target in spec.backups:
        return "start", spec.backups.index(target)
    if name == "application:Validate" and target == spec.workload:
        return "validate", 0
    raise InvalidPolicy("action outside fixed fragment")


def advance(spec, token, selected):
    tick, budget, phase, belief, old_obs = token
    kind, target = _action(spec, selected)
    if phase and not all(_safe(spec, world) for world in belief):
        raise InvalidPolicy("unsafe recovery state")
    if kind == "validated_terminal":
        visible = json.loads(old_obs)["fields"]
        good = (phase == 1 and tick <= spec.deadline and all(
            w.frame.status == "COMPLETED" and w.frame.validation == "passed" and not w.pending
            and visible.get("restore_jobs") == [spec.backups[w.frame.job], "COMPLETED"]
            and visible.get("application_validation") == ["passed"] for w in belief))
        if not good:
            raise InvalidPolicy("unobserved or invalid terminal")
        return {}, True
    if kind == "enter_recovery":
        if phase or tick > spec.horizon or any(w.pending or not _safe(spec, w) for w in belief):
            raise InvalidPolicy("unsafe or undrained handoff")
        child = tick, budget, 1, frozenset(replace(w, attacks=0) for w in belief), old_obs
        return {old_obs: child}, False
    if tick >= (spec.deadline if phase else spec.horizon):
        raise InvalidPolicy("deadline reached")
    if kind != "wait":
        if budget <= 0 or (not phase and kind not in ("deny", "enable")) or (phase and kind == "deny"):
            raise InvalidPolicy("action phase or budget")
        if kind == "deny" and not any(w.frame.held & (1 << target) and not w.frame.denied & (1 << target) for w in belief):
            raise InvalidPolicy("denial has no eligible held target")
        for world in belief:
            f = world.frame
            if phase and world.pending:
                raise InvalidPolicy("recovery request while pending")
            if any((event[0] == "deny") == (kind == "deny") and event[1] == target for event in world.pending):
                raise InvalidPolicy("duplicate pending target")
            if kind == "enable" and f.keys[target]:
                raise InvalidPolicy("repair is not uniform")
            if kind == "start" and (f.status != "NOT_STARTED" or not f.keys[spec.slots[target]]):
                raise InvalidPolicy("backup is not uniformly usable")
            if kind == "validate" and (f.status != "COMPLETED" or f.validation != "not_started"):
                raise InvalidPolicy("validation is not uniform")
    successors = set()
    for world in belief:
        issued = ({world} if kind == "wait" else
                  {replace(world, pending=world.pending + ((kind, target, tick + delay),)) for delay in range(spec.delay + 1)})
        for issued_world in issued:
            for immediate in _settle(spec, issued_world, tick, phase):
                opponents = {immediate}
                if not phase and immediate.attacks:
                    opponents |= {replace(immediate, frame=f, attacks=immediate.attacks - 1) for f in attacks(spec, immediate.frame)}
                for opposed in opponents:
                    successors |= _settle(spec, opposed, tick + 1, phase)
    if any(w.frame.status in ("FAILED", "ABORTED") or w.frame.validation == "failed" for w in successors):
        raise InvalidPolicy("opposing failure outcome")
    groups = {}
    for world in successors:
        history = (world.history + (world.frame,))[-(spec.lag + 1):]
        world = replace(world, history=history)
        for offset, frame in enumerate(reversed(history)):
            obs = obs_key({"observed_tick": tick + 1 - offset, "fields": observation(spec, frame, phase)})
            groups.setdefault(obs, set()).add(world)
    return {obs: (tick + 1, budget - (kind != "wait"), phase, frozenset(worlds), obs)
            for obs, worlds in groups.items()}, False


def check(certificate, spec, bindings):
    visited, edges, terminals, max_belief = {}, 0, 0, 0
    try:
        if certificate["schema_version"] != 1 or certificate["kind"] != "cloudsentinel_joint_strategy":
            raise InvalidPolicy("unsupported policy schema")
        if certificate["inputs_sha256"] != bindings:
            raise InvalidPolicy("input binding mismatch")
        nodes = {node["id"]: node for node in certificate["nodes"]}
        if len(nodes) != len(certificate["nodes"]) or not nodes:
            raise InvalidPolicy("duplicate or empty nodes")
        queue = deque([(certificate["root_node_id"], root(spec))])
        while queue:
            identity, token = queue.popleft()
            if identity in visited:
                if visited[identity] != token:
                    raise InvalidPolicy("incompatible incoming beliefs")
                continue
            visited[identity] = token
            tick, budget, phase, belief, obs = token
            if len(visited) > 20000 or len(belief) > 50000:
                return {"status": "unknown", "reason": "finite audit limit"}
            max_belief = max(max_belief, len(belief))
            node = nodes[identity]
            if (node["phase"] != ("recovery" if phase else "containment") or node["elapsed_ticks"] != tick
                    or node["response_actions_remaining"] != budget or obs_key(node["observation"]) != obs):
                raise InvalidPolicy("node metadata or observation mismatch")
            expected, terminal = advance(spec, token, node["action"])
            actual = {obs_key(branch["observation"]): branch["target"] for branch in node["branches"]}
            if len(actual) != len(node["branches"]) or set(actual) != set(expected):
                raise InvalidPolicy("opposing observation branches differ")
            terminals += terminal
            edges += len(expected)
            queue.extend((actual[obs], child) for obs, child in expected.items())
        if set(visited) != set(nodes) or not terminals:
            raise InvalidPolicy("unreachable nodes or no terminal")
        status, reason = "verified", None
    except (InvalidPolicy, KeyError, TypeError, ValueError, IndexError) as error:
        status, reason = "invalid", str(error)
    return {"status": status, "reason": reason, "visited_nodes": len(visited), "edges": edges,
            "terminals": terminals, "max_committed_belief": max_belief}
