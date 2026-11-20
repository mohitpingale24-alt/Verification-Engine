"""Replay a supplied selected policy in the independent numeric joint model.

This module never synthesizes a policy or calls ``solve``.  It shares the
previous independent recovery-closure reference's structural validation,
unconditional policy matcher and numeric transition system.  Consequently it
is independent of the application engine, but is not a second independent
implementation of that reference.  Successful replay proves a selected finite
model policy against the externally supplied inputs; it authenticates neither
the producer nor AWS behavior.
"""
from __future__ import annotations

from collections import deque
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from math import isfinite
from time import monotonic

from .joint_recovery import ASSUME, CANCEL, DENY, ENABLE, EVENT_OPERATIONS, START, VALIDATE
from .recovery_closure import _RecoveryClosureReference, RECOVERY_CLOSURE_VERSION
from .reference import UnsupportedFragment
from .shared_key_recovery import _SharedKeyReference
from .authority_recovery import _AuthorityReference


CERTIFICATE_VERIFIER_VERSION = "1.4.0"
CERTIFICATE_KIND = "cloudsentinel_joint_strategy"
CERTIFICATE_SCHEMA_VERSION = 1


class InvalidCertificate(ValueError):
    """A claimed selected policy fails structure, binding or replay."""


class _CertificateReference(_RecoveryClosureReference):
    """Certificate observations expose validation outcomes on completion.

    The inherited numeric transition system premarks a submitted validation
    with value 1. The producer keeps its frame at ``not_started`` until an
    outcome arrives. Remove only this premark before the inherited enqueue
    enumerates immediate and delayed delivery. The pending queue still blocks
    new requests, and inherited events, outcomes, safety and deadlines are
    unchanged. This also keeps hidden worlds and their stored histories exact,
    rather than only renaming the visible observation after grouping.

    Every opposing observation is generated from these numeric worlds; no
    supplied observation or branch is normalized, removed or trusted.
    """

    def enqueue(self, world, event, tick, phase):
        if phase == 1 and event.kind == VALIDATE and world.frame.validation == 1:
            world = replace(world, frame=replace(world.frame, validation=0))
        return super().enqueue(world, event, tick, phase)


class _SharedKeyCertificateReference(_CertificateReference, _SharedKeyReference):
    """Compose physical-key identity, prefix safety and certificate events.

    Cooperative inheritance routes the closure constructor through the strict
    shared-key source validator. The existing closure safety guard then uses
    the shared reference's physical-key attack and backup-runtime mappings.
    Numeric transitions and completion-only enqueue semantics are inherited;
    no key aliases, independent repair paths or certificate facts are created.
    """


class _AuthorityCertificateReference(_CertificateReference, _AuthorityReference):
    """Compose original held-role authority, prefix safety and completion.

    A protected role in any actual held mask is unsupported, including worlds
    the inherited third-valued guard would otherwise omit. Direct trust with
    unresolved caller authority is unsupported at handoff and at recovery
    prefixes, regardless of the spent attack counter. An immediate effective
    denial may close that route before any attacker turn; initial repairability
    therefore checks protected overlap without prematurely rejecting a useful
    containment action. Source-role denial never clears an acquired held bit.
    """

    def _protected_guard(self, frame):
        if frame.held & self.protected_mask:
            raise UnsupportedFragment("Attacker-held authority overlaps a protected recovery or service role")

    def _acquisition_guard(self, frame):
        self._protected_guard(frame)
        if self.unknown_acquisition(frame):
            raise UnsupportedFragment("Direct role trust without resolved caller authority is outside the certificate fragment")

    def repairable(self, frame):
        self._protected_guard(frame)
        return super().repairable(frame)

    def guard_status(self, frame):
        self._protected_guard(frame)
        return super().guard_status(frame)

    def safe(self, frame):
        self._acquisition_guard(frame)
        return super().safe(frame)

    def durable_containment(self, frame):
        self._acquisition_guard(frame)
        projected = replace(frame, keys=tuple(0 if key in (1, 2) else key for key in frame.keys))
        self._acquisition_guard(projected)
        return super().durable_containment(frame)


class _CombinedCertificateReference(_AuthorityCertificateReference, _SharedKeyReference):
    """Compose fully checked role authority with physical shared-key identity.

    Authority validates the original documents before its existing structural
    projection reaches Shared, which validates the complete resource/slice
    union and reinstates one slot per physical key. Authority then reinstates
    the original roles, policies, trusts and held mask. All safety, event and
    observation guards remain inherited. The new attack enumerator separates
    key effects from backup deletion: sharing a key never merges backups.
    """

    def attack_states(self, frame):
        result = set()
        for actor in self.attack_indices:
            if not frame.held & (1 << actor):
                continue
            for slot, value in enumerate(frame.keys):
                for operation, successor in (("kms:DisableKey", 1), ("kms:ScheduleKeyDeletion", 2)):
                    executable = value == 0 if successor == 1 else value in (0, 1)
                    if executable and self.allowed(frame, actor, operation, self.keys[slot]):
                        keys = list(frame.keys)
                        keys[slot] = successor
                        result.add(replace(frame, keys=tuple(keys)))
            for alternative, arn in enumerate(self.backup_arns):
                if (not frame.deleted & (1 << alternative) and self.unlocked[alternative]
                        and self.allowed(frame, actor, "backup:DeleteRecoveryPoint", arn)):
                    result.add(replace(frame, deleted=frame.deleted | (1 << alternative)))
            for target in (1, 2):
                if (not frame.denied & (1 << target)
                        and self.allowed(frame, actor, "iam:PutRolePolicy", self.roles[target])):
                    result.add(replace(frame, denied=frame.denied | (1 << target)))
            for target in range(1, len(self.roles)):
                if not frame.held & (1 << target) and self.attacker_can_assume(frame, actor, target):
                    result.add(replace(frame, held=frame.held | (1 << target)))
        return result


def _reference_type(snapshot, contract):
    """Dispatch only from an unambiguous explicit encryption topology.

    This selects a validator, never validates the remaining inventory or
    projects it optimistically. Missing, duplicated or malformed selected
    encryption edges must be refused rather than routed through a fallback
    that might discard ambiguity. The chosen constructor checks every source
    resource, relationship, policy, coverage fact and fragment precondition.
    """
    if not isinstance(snapshot, dict) or not isinstance(contract, dict):
        raise UnsupportedFragment("Original snapshot and contract mappings required for reference dispatch")
    selected = contract.get("backup_ids")
    relations = snapshot.get("relationships")
    if not (isinstance(selected, list) and 1 <= len(selected) <= 2
            and all(isinstance(identity, str) and identity for identity in selected)
            and len(set(selected)) == len(selected)):
        raise UnsupportedFragment("One or two unique selected backups required for reference dispatch")
    if not (isinstance(relations, list) and all(isinstance(relation, dict)
            and all(isinstance(relation.get(field), str) and relation[field]
                    for field in ("source", "target", "kind")) for relation in relations)):
        raise UnsupportedFragment("Explicit string relationship mappings required for reference dispatch")
    keys = []
    for backup in selected:
        targets = [relation["target"] for relation in relations
                   if relation["source"] == backup and relation["kind"] == "encrypted_by"]
        if len(targets) != 1:
            raise UnsupportedFragment("Exactly one explicit encryption relationship per selected backup is required")
        keys.append(targets[0])
    return _SharedKeyCertificateReference if len(keys) == 2 and keys[0] == keys[1] else _CertificateReference


def _construct_reference(snapshot, contract, bounds):
    """Union of fully validated fragments over unchanged original facts.

    The established distinct/helper validator is tried first. Only a declared
    unsupported fragment may try the complete authority validator. There is
    no success based on a partial check, no rewriting original policies, and
    no fallback after timeout. A shared topology uses the combined authority
    validator only after the established shared/helper validator refuses it.
    Both constructor attempts share one remaining local deadline.
    """
    started = monotonic()
    reference = _reference_type(snapshot, contract)
    try:
        return reference(snapshot, contract, bounds)
    except UnsupportedFragment:
        pass
    remaining = bounds["timeout_seconds"] - (monotonic() - started)
    if remaining <= 0:
        raise TimeoutError("Independent certificate constructor time limit reached")
    authority_bounds = deepcopy(bounds)
    authority_bounds["timeout_seconds"] = remaining
    authority = _CombinedCertificateReference if reference is _SharedKeyCertificateReference else _AuthorityCertificateReference
    return authority(snapshot, contract, authority_bounds)


def _require(condition, message):
    if not condition:
        raise InvalidCertificate(message)


def canonical_sha256(value):
    """Content binding only; a digest is never producer authentication."""
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True, allow_nan=False).encode("utf-8")).hexdigest()


def _observation(token):
    tick, fields = token[4]
    # Round-trip normalizes tuple-valued numeric-reference observations to
    # their JSON representation without trusting any producer world claims.
    return json.loads(json.dumps({"observed_tick": tick,
                                  "fields": {name: value for name, value in fields}}))


def _observation_key(value):
    _require(isinstance(value, dict) and set(value) == {"observed_tick", "fields"},
             "An exact timestamped observation mapping is required")
    _require(type(value["observed_tick"]) is int and value["observed_tick"] >= 0,
             "Observation timestamps must be nonnegative integers")
    fields = value["fields"]
    _require(isinstance(fields, dict) and all(isinstance(name, str) and isinstance(items, list)
                                            for name, items in fields.items()),
             "Observation fields must map names to JSON arrays")
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _action_record(model, action):
    if action is None:
        return {"action": "wait"}
    actor, kind, target = action
    resource = (model.roles[target] if kind in (DENY, ASSUME) else model.keys[target]
                if kind in (CANCEL, ENABLE) else model.backups[target]
                if kind == START else model.workload if kind == VALIDATE else None)
    return {"actor": model.roles[actor], "action": EVENT_OPERATIONS[kind], "resource_id": resource}


def _selected_action(model, token, claimed):
    _require(isinstance(claimed, dict), "A selected action mapping is required")
    if claimed == {"action": "wait"}:
        return None
    _require(set(claimed) == {"actor", "action", "resource_id"}
             and all(isinstance(value, str) and value for value in claimed.values()),
             "An operation requires exactly actor, action and resource_id")
    # Membership enforces one common executable operation across every actual
    # world. transition() intentionally assumes this precondition.
    for action in model.actions(token[2], token[3]):
        if action is not None and _action_record(model, action) == claimed:
            return action
    raise InvalidCertificate("Selected operation is not uniformly executable in the recomputed belief")


def _prove_node(model, node, token):
    """Check one local obligation and reconstruct all opposing successors."""
    elapsed, responses, phase, belief, observation = token
    _require(node["phase"] == ("containment" if phase == 0 else "recovery")
             and node["elapsed_ticks"] == elapsed and node["response_actions_remaining"] == responses
             and _observation_key(node["observation"]) == _observation_key(_observation(token)),
             "Control-node phase, tick, action budget or observation differs from independent replay")
    if phase == 0:
        _require(all(model.repairable(world.frame) for world in belief),
                 "Pointwise recovery capability fails in a containment belief")
    elif model.objective == "strategy_specific":
        _require(all(model.safe(world.frame) for world in belief),
                 "A recovery belief reopens executable attacker authority")
    selected = node["action"]
    if selected == {"action": "validated_terminal"}:
        _require(phase == 1 and model.terminal_recovery(token),
                 "A selected terminal lacks independently observed completed restore and validation")
        _require(not node["branches"], "A validated terminal cannot have outgoing branches")
        return (), True
    if selected == {"action": "enter_recovery"}:
        _require(phase == 0 and model.contained(belief),
                 "Selected recovery entry lacks effective containment in every actual world")
        # The production recovery graph discards the exhausted or
        # unused attack budget. No recovery authority, effect, safety
        # test or goal consults it. Quotient this irrelevant counter
        # only after effective handoff; containment counters remain
        # exact, and safe() still ignores attack-budget exhaustion.
        recovered_belief = frozenset(replace(world, attacks_left=0) for world in belief)
        children = frozenset({(elapsed, responses, 1, recovered_belief, observation)})
    else:
        deadline = model.horizon if phase == 0 else model.deadline
        _require(elapsed < deadline, "Selected nonterminal action exceeds the external phase deadline")
        if phase == 1:
            _require(not model.terminal_recovery(token), "A completed observed recovery must terminate")
            _require(not any(world.frame.job in (3, 4) or world.frame.validation == 3 for world in belief),
                     "A selected recovery branch includes failed restore or validation")
            if not {"restore_jobs", "application_validation"} <= set(model.recovery_fields) or elapsed > model.sessions_valid:
                raise UnsupportedFragment("Recovery status observations or valid actor sessions are insufficient")
        action = _selected_action(model, token, selected)
        _require(action is None or responses > 0, "Selected operation exhausts the external response-action budget")
        bad, children = model.transition(token, action)
        _require(bad is not True, "An opposing effect, attack or outcome defeats the selected action")
        if bad is None:
            raise UnsupportedFragment("Selected transition has an unresolved independent-model obligation")
        _require(bool(children), "Selected action has no independent successor")
    expected = {_observation_key(_observation(child)): child for child in children}
    _require(len(expected) == len(children), "Independent transitions produced ambiguous observation grouping")
    supplied = {_observation_key(branch["observation"]): branch["target"] for branch in node["branches"]}
    _require(set(supplied) == set(expected), "Selected graph omits or invents an opposing observation branch")
    return tuple((supplied[key], child) for key, child in expected.items()), False


def verify_strategy_certificate(certificate, snapshot, contract, bounds, *, timeout_seconds=10.0,
                                max_states=200000, max_nodes=20000, max_edges=100000,
                                max_certificate_bytes=16_777_216):
    """Verify every opposing branch of exactly the supplied selected policy.

    ``snapshot``, ``contract`` and ``bounds`` are external expected inputs,
    never extracted from the certificate.  Local verifier resource limits are
    separate from synthesis limits.  Resource exhaustion returns ``unknown``;
    facts outside the independent reference's closed fragment return
    ``unsupported``.  Neither condition can become a verified result.
    """
    return _verify_strategy_certificate(
        certificate, snapshot, contract, bounds, timeout_seconds=timeout_seconds,
        max_states=max_states, max_nodes=max_nodes, max_edges=max_edges,
        max_certificate_bytes=max_certificate_bytes)


def _verify_strategy_certificate(certificate, snapshot, contract, bounds, *, timeout_seconds=10.0,
                                 max_states=200000, max_nodes=20000, max_edges=100000,
                                 max_certificate_bytes=16_777_216,
                                 _model_ready=None, _model_verified=None, _node_replay=None):
    """Private same-process instrumentation; the public verifier has no hooks.

    Requalification may instrument local obligations after full construction.
    The public verifier always reconstructs every obligation. Both paths
    validate certificate structure, reachability and compatible merged beliefs.
    """
    started = monotonic()
    result = {"verifier_version": CERTIFICATE_VERIFIER_VERSION,
              "reference_version": RECOVERY_CLOSURE_VERSION,
              "status": "unknown", "verified": False, "supported": False, "complete": False,
              "model_policy_verified": False, "model_recovery_strategy_verified": False,
              "model_overall_restore_deadline_verified": False,
              "live_cloud_verified": False, "provider_conformance_verified": False,
              "certificate_authenticity_verified": False,
              "validation_observation_semantics": "completion_only",
              "scope": "Replay of a supplied selected finite-model policy, including every opposing branch"}
    model = None
    visited = {}
    verified_edges = 0
    terminal_nodes = 0

    def check_time():
        if monotonic() - started > timeout_seconds:
            raise TimeoutError("Independent certificate verifier time limit reached")

    try:
        _require(type(timeout_seconds) in (int, float) and isfinite(timeout_seconds) and timeout_seconds > 0,
                 "Verifier timeout must be finite and positive")
        for name, limit in (("states", max_states), ("nodes", max_nodes), ("edges", max_edges),
                            ("certificate bytes", max_certificate_bytes)):
            _require(type(limit) is int and limit > 0, "Verifier " + name + " limit must be a positive integer")
        _require(isinstance(certificate, dict), "Certificate must be a mapping")
        raw = json.dumps(certificate, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
        if len(raw) > max_certificate_bytes:
            raise TimeoutError("Independent certificate byte limit reached")
        result["certificate_sha256"] = sha256(raw).hexdigest()
        _require(set(certificate) == {"schema_version", "kind", "engine_version", "inputs_sha256",
                                    "root_node_id", "nodes"},
                 "Certificate requires exactly the documented schema, producer, input bindings and selected graph")
        _require(type(certificate.get("schema_version")) is int
                 and certificate["schema_version"] == CERTIFICATE_SCHEMA_VERSION,
                 "Unsupported certificate schema version")
        _require(certificate.get("kind") == CERTIFICATE_KIND, "Unknown certificate kind")
        _require(isinstance(certificate.get("engine_version"), str) and bool(certificate["engine_version"]),
                 "Producer engine version metadata is required")
        inputs = {"snapshot": snapshot, "contract": contract, "bounds": bounds}
        expected_hashes = {name: canonical_sha256(value) for name, value in inputs.items()}
        _require(certificate.get("inputs_sha256") == expected_hashes,
                 "Certificate does not bind the externally supplied snapshot, contract and bounds")
        result["inputs_sha256"] = expected_hashes
        _require(isinstance(bounds, dict) and isinstance(bounds.get("containment_timing"), dict),
                 "Externally supplied timed joint recovery bounds are required")
        objective = bounds["containment_timing"].get("recovery_containment", "conservative")
        result["objective"] = objective
        nodes = certificate.get("nodes")
        _require(isinstance(nodes, list) and bool(nodes), "A nonempty selected control graph is required")
        if len(nodes) > max_nodes:
            raise TimeoutError("Independent certificate node limit reached")
        node_map = {}
        edge_count = 0
        for node in nodes:
            check_time()
            _require(isinstance(node, dict) and set(node) == {"id", "phase", "elapsed_ticks",
                     "response_actions_remaining", "observation", "action", "branches"},
                     "Control nodes require exactly the documented selected-policy fields")
            identity = node["id"]
            _require(isinstance(identity, str) and 0 < len(identity) <= 512 and identity not in node_map,
                     "Control-node identifiers must be unique nonempty bounded strings")
            _require(node["phase"] in ("containment", "recovery"), "Unknown control phase")
            _require(type(node["elapsed_ticks"]) is int and node["elapsed_ticks"] >= 0
                     and type(node["response_actions_remaining"]) is int and node["response_actions_remaining"] >= 0,
                     "Node tick and remaining actions must be nonnegative integers")
            _observation_key(node["observation"])
            _require(isinstance(node["branches"], list), "Opposing branches must be a list")
            branch_observations = set()
            for branch in node["branches"]:
                _require(isinstance(branch, dict) and set(branch) == {"observation", "target"}
                         and isinstance(branch["target"], str) and bool(branch["target"]),
                         "Each opposing branch requires exactly observation and target")
                key = _observation_key(branch["observation"])
                _require(key not in branch_observations, "Duplicate opposing observation branch")
                branch_observations.add(key)
            edge_count += len(node["branches"])
            if edge_count > max_edges:
                raise TimeoutError("Independent certificate edge limit reached")
            node_map[identity] = node
        root = certificate.get("root_node_id")
        _require(isinstance(root, str) and root in node_map, "An existing selected root node is required")
        _require(all(branch["target"] in node_map for node in nodes for branch in node["branches"]),
                 "A selected branch target is missing")
        check_time()
        local_bounds = deepcopy(bounds)
        if not set(local_bounds) <= {"attack_depth", "recovery_depth", "max_states", "timeout_seconds",
                                     "containment_timing", "strategy_certificate"}:
            raise UnsupportedFragment("Unknown external synthesis-bound fields are outside verifier v1")
        source_states = local_bounds.get("max_states", 20000)
        source_timeout = local_bounds.get("timeout_seconds", 60)
        if not (type(source_states) is int and source_states > 0
                and type(source_timeout) in (int, float) and isfinite(source_timeout) and source_timeout > 0):
            raise UnsupportedFragment("External synthesis state/time limits must be finite and positive")
        if "strategy_certificate" in local_bounds:
            _require(type(local_bounds["strategy_certificate"]) is bool, "Certificate export selector must be a boolean")
            local_bounds.pop("strategy_certificate")
        # These only bound verifier work. They do not alter the source action,
        # observation, timing, deadline, actor or objective assumptions.
        local_bounds["max_states"] = max_states
        local_bounds["timeout_seconds"] = max(0.000001, timeout_seconds - (monotonic() - started))
        local_contract = deepcopy(contract)
        # The public Operation schema serializes an absent request context as
        # an explicit empty mapping. Remove only that semantically empty field
        # after hashing the original external facts; nonempty context remains
        # in place and is refused by the strict independent fragment validator.
        for requirement in local_contract.get("validation", {}).get("required_actions", []):
            if isinstance(requirement, dict) and requirement.get("context") == {}:
                requirement.pop("context")
        model = _construct_reference(snapshot, local_contract, local_bounds)
        if _model_ready is not None:
            _model_ready(model)
            check_time()
        result["supported"] = True
        result.update(reference_fragment="shared_key_and_acquired_attacker_roles" if isinstance(model, _CombinedCertificateReference)
                      else "acquired_attacker_roles" if isinstance(model, _AuthorityCertificateReference)
                      else "shared_physical_key" if isinstance(model, _SharedKeyCertificateReference)
                      else "distinct_physical_keys", physical_key_count=len(model.keys),
                      backup_count=len(model.backups),
                      backup_key_slots=list(getattr(model, "backup_key_slots", range(len(model.backups)))))
        if isinstance(model, _AuthorityCertificateReference):
            result.update(tracked_role_count=len(model.roles),
                          initial_attacker_role_count=next(iter(model.root[3])).frame.held.bit_count(),
                          possible_attacker_role_count=len(model.attack_indices))
        queue = deque([(root, model.root)])
        while queue:
            check_time(); model.check()
            identity, token = queue.popleft()
            if identity in visited:
                _require(visited[identity] == token, "A control node is reused for incompatible recomputed beliefs")
                continue
            visited[identity] = token
            node = node_map[identity]
            successors, terminal = (
                _prove_node(model, node, token) if _node_replay is None
                else _node_replay(model, node, token))
            terminal_nodes += int(terminal)
            verified_edges += len(successors)
            queue.extend(successors)
        _require(set(visited) == set(node_map), "Selected graph contains unreachable or extraneous nodes")
        _require(terminal_nodes > 0, "Selected graph has no independently validated terminal")
        if _model_verified is not None:
            _model_verified(model)
        check_time()
        result.update(status="verified", verified=True, complete=True, model_policy_verified=True,
                      model_recovery_strategy_verified=True, model_overall_restore_deadline_verified=True)
    except InvalidCertificate as exc:
        result.update(status="invalid", complete=True, reason=str(exc))
    except UnsupportedFragment as exc:
        result.update(status="unsupported", reason=str(exc))
    except TimeoutError as exc:
        result.update(status="unknown", reason=str(exc))
    except (TypeError, ValueError, KeyError, IndexError, AttributeError, RecursionError, OverflowError) as exc:
        # Fail closed for malformed JSON-shaped inputs, including nested
        # values that cannot be encoded or violate a reference precondition.
        result.update(status="invalid", complete=True, reason="Malformed certificate or expected input: " + str(exc))
    result.update(visited_nodes=len(visited), verified_edges=verified_edges, validated_terminals=terminal_nodes,
                  examined_states=model.examined if model else 0,
                  duration_seconds=round(monotonic() - started, 6))
    return result
