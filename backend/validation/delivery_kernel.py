"""Independent committed-time recovery delivery and stale-observation algebra.

No application or earlier transition-reference imports. This models one tick
of the serialized restore/validation fragment, not arbitrary cloud behavior.
"""
from dataclasses import dataclass, replace
from itertools import product


@dataclass(frozen=True)
class World:
    restore: str
    validation: str
    pending: tuple[str, int] | None
    history: tuple[tuple[str, str], ...]


def cases():
    profiles = (((0, 0), (0, 0), (0, 0)),
                ((0, 2), (0, 2), (0, 2)),
                ((1, 2), (1, 2), (1, 2)))
    stages = ("issue_start", "pending_start", "pending_complete", "issue_validation", "pending_validation", "idle")
    for index, (profile, stage, lag, tick, variant) in enumerate(product(
            profiles, stages, range(3), (2, 3),
            ("success", "restore_failure", "validation_failure", "expired", "no_poll"))):
        delays = dict(zip(("start", "complete", "validate"), profile))
        if stage.startswith("pending_"):
            kind = {"pending_start": "start", "pending_complete": "complete", "pending_validation": "validate"}[stage]
            lo, hi = delays[kind]
            # A retained pending event needs a possible future delivery. Its
            # declared delay profile must cover that same window.
            delays[kind] = (lo, max(1, hi))
        yield {"id": f"delivery-{index:03}", **delays, "stage": stage, "lag": lag, "tick": tick,
               "restores": ("COMPLETED", "FAILED") if variant == "restore_failure" else ("COMPLETED",),
               "validations": ("passed", "failed") if variant == "validation_failure" else ("passed",),
               "session_until": tick if variant == "expired" else tick + 2,
               "can_poll": variant != "no_poll", "variant": variant}


def initial(case):
    stage, tick = case["stage"], case["tick"]
    restore = ("RUNNING" if stage == "pending_complete" else
               "COMPLETED" if "validation" in stage else "NOT_STARTED")
    history = (("NOT_STARTED", "not_started"),) * case["lag"] + ((restore, "not_started"),)
    pending = None
    if stage.startswith("pending_"):
        kind = {"pending_start": "start", "pending_complete": "complete", "pending_validation": "validate"}[stage]
        lo, hi = case[kind]
        pending = (kind, tick + lo, tick + hi)
    action = "start" if stage == "issue_start" else "validate" if stage == "issue_validation" else None
    return restore, history, pending, action


def _settle(world, now, case):
    if world.pending is None or world.pending[1] > now:
        return {world}
    kind, due = world.pending
    if kind == "start":
        lo, hi = case["complete"]
        return {child for delay in range(lo, hi + 1)
                for child in _settle(replace(world, restore="RUNNING", pending=("complete", due + delay)), now, case)}
    if kind == "complete":
        return {replace(world, restore=value, pending=None) for value in case["restores"]}
    if kind == "validate":
        return {replace(world, validation=value, pending=None) for value in case["validations"]}
    raise ValueError("Unknown event kind")


def step(case):
    restore, history, pending, action = initial(case)
    tick, now = case["tick"], case["tick"] + 1
    world = World(restore, "not_started", None, history)
    if pending:
        kind, lo, hi = pending
        worlds = {replace(world, pending=(kind, due)) for due in range(max(tick + 1, lo), hi + 1)}
    elif action:
        lo, hi = case[action]
        worlds = {replace(world, pending=(action, tick + delay)) for delay in range(lo, hi + 1)}
    else:
        worlds = {world}
    delivered = {child for parent in worlds for child in _settle(parent, now, case)}
    if any(w.restore in ("FAILED", "ABORTED") or w.validation == "failed" for w in delivered):
        return {}, False, True
    if now > case["session_until"] or (not case["can_poll"] and any(w.restore != "NOT_STARTED" for w in delivered)):
        return {}, True, False
    groups = {}
    for w in delivered:
        history = (w.history + ((w.restore, w.validation),))[-(case["lag"] + 1):]
        child = replace(w, history=history)
        for offset, frame in enumerate(reversed(history)):
            groups.setdefault((now - offset, *frame), set()).add(child)
    return {obs: (now, 3 - bool(action), frozenset(worlds)) for obs, worlds in groups.items()}, False, False
