"""Observe real synthesis calls and compare selected hidden beliefs exactly.

The adapter imports production representations; the semantic kernel and strict
source decoder do not. No transition or search implementation is replaced.
"""
from collections import deque
from dataclasses import asdict
from itertools import product
from pathlib import Path
import sys

from backend.app.engine import analyze_inventory, timed, common_recovery
from . import policy_kernel as kernel
from .policy_source import decode
from .certificates import canonical_sha256


class MappingError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise MappingError(reason)


def capture(source):
    """Collect immutable solver arguments using Python's per-thread profiler."""
    seen = {}
    files = {str(Path(timed.__file__).resolve()): (0, timed._node_id),
             str(Path(common_recovery.__file__).resolve()): (1, common_recovery.node_id)}

    def observe(frame, event, arg):
        if event != "call" or frame.f_code.co_name != "solve" or frame.f_code.co_filename not in files:
            return
        phase, node_id = files[frame.f_code.co_filename]
        token = frame.f_locals["token"]
        identity = node_id(token)
        require(identity not in seen or seen[identity] == (phase, token), "Production node identity collision")
        seen[identity] = phase, token

    previous = sys.getprofile()
    require(previous is None, "Refuse to replace another active profiler")
    try:
        sys.setprofile(observe)
        result = analyze_inventory(**source)["strategy"]["timed_model"]
    finally:
        sys.setprofile(previous)
    certificate = result.get("strategy_certificate", {}).get("certificate")
    require(result["model_status"] == "winning_within_model" and certificate, "No complete winning policy captured")
    selected = {node["id"]: seen[node["id"]] for node in certificate["nodes"]}
    return certificate, selected


def map_frame(spec, raw, phase):
    state = raw.state if phase else raw
    require(tuple(key for key, _ in state.keys) == spec.keys, "Physical key identities differ")
    require(all(value in ("Enabled", "Disabled") for _, value in state.keys), "Unmapped key state")
    require(not any(getattr(state, field) for field in
        ("deleted", "unlocked", "denied_keys", "changed_trust", "removed_boundaries")), "Unmapped mutable state")
    require(state.attacker_roles <= set(spec.roles) and state.denied_roles <= set(spec.roles), "Unmapped role authority")
    held = sum(1 << i for i, role in enumerate(spec.roles) if role in state.attacker_roles)
    denied = sum(1 << i for i, role in enumerate(spec.roles) if role in state.denied_roles)
    job, status = raw.job if phase else ("", "NOT_STARTED")
    require((job == "" and status == "NOT_STARTED") or (job in spec.backups and status in ("RUNNING", "COMPLETED", "FAILED", "ABORTED")), "Unmapped job")
    validation = raw.validation if phase else "not_started"
    require(validation in ("not_started", "passed", "failed"), "Unmapped validation state")
    return kernel.Frame(tuple(value == "Enabled" for _, value in state.keys), held, denied,
                        spec.backups.index(job) if job else -1, status, validation)


def concretize(source, spec, phase, token):
    tick, budget, belief, observation = token
    worlds = set()
    for raw in belief:
        frame = map_frame(spec, raw.frame if phase else raw.state, phase)
        if phase:
            require(raw.actors == frozenset({spec.responder}), "Unmapped recovery actor change")
        choices = []
        for event in raw.pending:
            op = event.operation
            if op == "iam:PutRolePolicy":
                kind, target = "deny", spec.roles.index(event.resource)
            elif op == "kms:EnableKey":
                kind, target = "enable", spec.keys.index(event.resource)
            elif op in ("backup:StartRestoreJob", "backup:WaitForRestoreCompletion"):
                kind = "start" if op == "backup:StartRestoreJob" else "complete"
                target = spec.backups.index(event.resource)
            elif op == "application:Validate" and event.resource == spec.workload:
                kind, target = "validate", 0
            else:
                raise MappingError("Unmapped pending operation")
            actor = source["contract"]["destination"]["restore_role_arn"] if kind == "complete" else spec.responder
            require(event.actor == actor, "Pending event actor differs")
            require(event.expected == ("Disabled" if kind == "enable" else None), "Pending precondition differs")
            values = tuple((kind, target, due) for due in range(max(tick + 1, event.earliest), event.latest + 1))
            require(values, "Pending event has no future commitment")
            choices.append(values)
        history = tuple(map_frame(spec, f, phase) for f in raw.history)
        for commitments in product(*choices):
            worlds.add(kernel.World(frame, 0 if phase else raw.attacks_remaining, commitments, history))
    visible = {"observed_tick": observation[0], "fields": dict(observation[1])}
    return tick, budget, phase, frozenset(worlds), kernel.obs_key(visible)


def record(token):
    tick, budget, phase, worlds, obs = token
    return {"tick": tick, "response_budget": budget, "phase": phase, "observation": obs,
            "worlds": sorted((asdict(world) for world in worlds), key=kernel.obs_key)}


def compare_states(source, certificate, captured, *, mapper=concretize):
    spec = decode(source)
    bindings = {key: canonical_sha256(value) for key, value in source.items()}
    verification = kernel.check(certificate, spec, bindings)
    require(verification["status"] == "verified", "Policy fails independent replay")
    nodes = {node["id"]: node for node in certificate["nodes"]}
    queue = deque([(certificate["root_node_id"], kernel.root(spec))])
    rows, seen = [], {}
    while queue:
        identity, expected = queue.popleft()
        if identity in seen:
            require(seen[identity] == expected, "Incompatible merged kernel beliefs")
            continue
        seen[identity] = expected
        phase, production_token = captured[identity]
        mapped = mapper(source, spec, phase, production_token)
        rows.append({"node_id": identity, "agreed": expected == mapped,
                     "expected": record(expected), "actual": record(mapped)})
        successors, _ = kernel.advance(spec, expected, nodes[identity]["action"])
        targets = {kernel.obs_key(edge["observation"]): edge["target"] for edge in nodes[identity]["branches"]}
        queue.extend((targets[obs], child) for obs, child in successors.items())
    require(set(seen) == set(nodes) == set(captured), "Captured policy coverage differs")
    return {"status": "passed" if all(row["agreed"] for row in rows) else "failed",
            "source_sha256": canonical_sha256(source), "certificate_sha256": canonical_sha256(certificate),
            "spec": asdict(spec), "verification": verification, "nodes": len(rows),
            "agreed": sum(row["agreed"] for row in rows), "rows": rows}


def audit(source):
    decode(source)  # Refuse unsupported sources before running production.
    certificate, captured = capture(source)
    return compare_states(source, certificate, captured)
