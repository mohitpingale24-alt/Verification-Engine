"""Complete selected control-graph capture, independent of display truncation.

This module records the synthesis witness. It does not verify it. A separate
numeric interpreter must check every submitted branch against pinned inputs.
"""
from collections import deque
from hashlib import sha256
import json
from time import monotonic


MAX_NODES = 20000
MAX_EDGES = 100000
MAX_BYTES = 16 * 1024 * 1024
CAPTURE_SECONDS = 1.0


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def fingerprint(value):
    return sha256(canonical(value)).hexdigest()


def _action(value):
    if value["action"] == "wait":
        return {"action": "wait"}
    return {key: value[key] for key in ("actor", "action", "resource_id")}


def capture_strategy(model, root, choices, recovery_roots, recovery, *, outcome, completed,
                     node_id, observation_record, max_nodes=MAX_NODES, max_edges=MAX_EDGES,
                     max_bytes=MAX_BYTES, capture_seconds=CAPTURE_SECONDS):
    """Read every selected reachable choice; never rerun or select a strategy."""
    from .analysis import VERSION
    from .common_recovery import node_id as recovery_id
    from .common_recovery import observation_record as recovery_observation

    limits = {"max_nodes": max_nodes, "max_edges": max_edges,
              "max_bytes": max_bytes, "capture_seconds": capture_seconds}
    result = {"status": "unavailable", "node_count": 0, "edge_count": 0,
              "limits": limits, "capture_complete": False,
              "scope": "Complete selected policy control graph, not independent verification or cloud execution"}
    if not recovery or not completed or outcome != "winning":
        return {**result, "reason": "A complete winning joint containment/recovery strategy is required"}
    deadline = monotonic() + capture_seconds
    queue = deque([("containment", root)])
    scheduled = {("containment", root)}
    nodes, identities = [], set()
    edges = 0
    encoded_nodes_size = 0
    try:
        while queue:
            if monotonic() > deadline:
                raise OverflowError("Certificate capture reached its independent time limit")
            if len(nodes) >= max_nodes:
                raise OverflowError("Certificate capture reached max_nodes")
            phase, token = queue.popleft()
            elapsed, remaining, _, observation = token
            identity = node_id(token) if phase == "containment" else recovery_id(token)
            if identity in identities:
                raise ValueError("Selected policy node identifiers are not unique")
            identities.add(identity)
            node = {"id": identity, "phase": phase, "elapsed_ticks": elapsed,
                    "response_actions_remaining": remaining,
                    "observation": (observation_record if phase == "containment" else recovery_observation)(observation)}
            if phase == "containment" and token in recovery_roots:
                child = recovery_roots[token]
                action = {"action": "enter_recovery"}
                successors = [("recovery", child)]
            else:
                choice = choices.get(token) if phase == "containment" else recovery.choices.get(token)
                if choice:
                    action = _action(choice["defender_action"] if phase == "containment" else choice["action"])
                    successors = [(phase, child) for _, child in sorted(choice["children"].items())]
                elif phase == "recovery" and recovery.memo.get(token) == "winning" and recovery.diagnostics.get(token, {}).get("terminal"):
                    action, successors = {"action": "validated_terminal"}, []
                else:
                    raise ValueError("Selected policy contains an unresolved or unproved leaf")
            node["action"] = action
            branches = []
            for child_phase, child in successors:
                edges += 1
                if edges > max_edges:
                    raise OverflowError("Certificate capture reached max_edges")
                child_id = node_id(child) if child_phase == "containment" else recovery_id(child)
                branches.append({"observation": (observation_record if child_phase == "containment" else recovery_observation)(child[3]),
                                 "target": child_id})
                if (child_phase, child) not in scheduled:
                    scheduled.add((child_phase, child))
                    queue.append((child_phase, child))
            node["branches"] = branches
            encoded_nodes_size += len(canonical(node))
            if encoded_nodes_size > max_bytes:
                raise OverflowError("Certificate capture reached max_bytes")
            nodes.append(node)
        snapshot, contract, bounds = model.certificate_source
        certificate = {"schema_version": 1, "kind": "cloudsentinel_joint_strategy", "engine_version": VERSION,
                       "inputs_sha256": {"snapshot": fingerprint(snapshot), "contract": fingerprint(contract), "bounds": fingerprint(bounds)},
                       "root_node_id": node_id(root), "nodes": nodes}
        encoded = canonical(certificate)
        if len(encoded) > max_bytes or monotonic() > deadline:
            raise OverflowError("Certificate capture reached its size/time limit")
        return {**result, "status": "available", "capture_complete": True,
                "node_count": len(nodes), "edge_count": edges, "bytes": len(encoded),
                "certificate_sha256": sha256(encoded).hexdigest(), "certificate": certificate}
    except (OverflowError, ValueError, TypeError, KeyError) as error:
        # A partial graph is never returned as a verifiable certificate.
        return {**result, "status": "incomplete", "node_count": len(nodes), "edge_count": edges,
                "reason": str(error)}
