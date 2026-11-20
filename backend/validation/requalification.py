"""Same-process reuse of independently checked finite-model obligations."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, fields, is_dataclass
from hashlib import sha256
from functools import lru_cache
import importlib
import inspect
import json
from math import isfinite
from pathlib import Path
from time import monotonic
from types import CodeType

from .certificates import _prove_node, _verify_strategy_certificate, canonical_sha256

REQUALIFICATION_VERSION = "0.2.0"
_CACHES = ("repair_cache", "safety_cache", "containment_cache")
# The actual phase deadlines, session bounds, root and ALL other attributes are
# included. time_limit is a monotonic wall-clock work budget, not model time.
_RUNTIME = frozenset((*_CACHES, "time_limit", "examined", "beliefs", "branches",
    "observation_branches", "max_width", "graph", "phase_entries", "results",
    "safety_checks", "rejected_unsafe_transitions", "unsafe_witnesses", "_unsafe_effect"))
_MODULES = ("certificates", "joint_recovery", "recovery_closure", "shared_key_recovery",
            "authority_recovery", "reference", "requalification")
_LIMITS = frozenset(("timeout_seconds", "max_states", "max_nodes", "max_edges", "max_certificate_bytes"))
_SCOPE = ("Retrospective complete finite-model selected-policy replay with conservative "
          "same-process physical-predicate cache reuse; not current evidence qualification, "
          "a refreshed recovery schedule, producer authentication or cloud execution")
_BRANCH_SCOPE = ("Retrospective finite-model selected-policy verification with same-process "
                 "reuse of local replay obligations")
_MISSING = object()


def _freeze(value):
    """Exact immutable typed value; unknown attribute kinds disable reuse."""
    kind = type(value)
    if value is None or kind in (bool, int, str):
        return (kind.__name__, value)
    if kind is float:
        if not isfinite(value):
            raise ValueError("Nonfinite compiled attribute")
        return ("float", value.hex())
    if kind in (tuple, list):
        return (kind.__name__, tuple(_freeze(item) for item in value))
    if kind in (set, frozenset):
        return (kind.__name__, tuple(sorted((_freeze(item) for item in value), key=repr)))
    if kind is dict:
        return ("dict", tuple(sorted(((_freeze(key), _freeze(item)) for key, item in value.items()), key=repr)))
    if is_dataclass(value) and not isinstance(value, type):
        return (kind.__module__, kind.__qualname__, tuple((field.name, _freeze(getattr(value, field.name))) for field in fields(value)))
    raise ValueError("Unsupported compiled attribute kind")


def _digest(value):
    return sha256(repr(value).encode("utf-8")).hexdigest()


def _code_signature(code):
    # marshal includes interpreter intern/reference details that can change
    # after execution. Public bytecode and recursively typed constants stay
    # stable under CPython specialization, while method replacement is caught.
    def constant(value):
        if isinstance(value, CodeType):
            return _code_signature(value)
        if isinstance(value, bytes):
            return ("bytes", value.hex())
        if value is Ellipsis:
            return ("ellipsis",)
        return _freeze(value)
    return (code.co_code.hex(), tuple(constant(v) for v in code.co_consts),
            code.co_names, code.co_varnames, code.co_freevars, code.co_cellvars,
            code.co_argcount, code.co_posonlyargcount, code.co_kwonlyargcount,
            code.co_flags, code.co_exceptiontable.hex())


@lru_cache(maxsize=2048)
def _code_digest(code):
    # Code objects are immutable. Source bytes, function identity and mutable
    # module constants are still inspected afresh on every fingerprint.
    return _digest(_code_signature(code))


def _implementation_fingerprint():
    """Pin local source bytes and loaded Python callables for this process.

    Same-process arbitrary code execution is outside this cache trust boundary.
    Normal source replacement and runtime method replacement invalidate reuse.
    """
    record = []
    for short in _MODULES:
        module = importlib.import_module("backend.validation." + short)
        source = Path(module.__file__)
        record.append((module.__name__, sha256(source.read_bytes()).hexdigest()))
        for name, value in sorted(vars(module).items()):
            if inspect.isfunction(value):
                record.append((module.__name__, name, id(value), _code_digest(value.__code__)))
            elif inspect.isclass(value) and value.__module__.startswith("backend.validation."):
                for method, descriptor in sorted(vars(value).items()):
                    function = descriptor.__func__ if isinstance(descriptor, (staticmethod, classmethod)) else descriptor
                    if inspect.isfunction(function):
                        record.append((module.__name__, name, method, id(function), _code_digest(function.__code__)))
            elif not name.startswith("__"):
                try:
                    record.append((module.__name__, name, _freeze(value)))
                except (ValueError, TypeError, RecursionError):
                    pass  # modules/types/runtime objects are not source constants
    return _digest(record)


def _model_signature(model, dependency_mode="complete"):
    # Physical predicates do not enumerate timed effects or asynchronous job
    # outcomes. Their entire authority, resource, frame and repair-budget
    # configuration remains included. Complete transition replay still uses
    # every changed field below. Unknown/new fields remain dependencies.
    excluded = _RUNTIME
    if dependency_mode == "physical_predicates":
        excluded = excluded | {"containment_delays", "recovery_delays", "restore_outcomes", "validation_outcomes"}
    compiled = {key: value for key, value in vars(model).items() if key not in excluded}
    return _digest((type(model).__module__, type(model).__qualname__, _freeze(compiled)))


def _compiled_facts(model):
    return {name: _freeze(value) for name, value in vars(model).items() if name not in _RUNTIME}


@dataclass(frozen=True)
class _NodeProof:
    token: tuple
    dependencies: frozenset[str]
    successors: tuple
    terminal: bool


class _BranchCapture:
    """Record instance facts read by each successful local obligation."""

    def __init__(self, model):
        self.model_type = type(model)
        self.facts = _compiled_facts(model)
        self.implementation = _implementation_fingerprint()
        self.proofs = {}
        self.reads = set()
        reads, facts = self.reads, self.facts

        def read(instance, name):
            if name in facts or name == "__dict__":
                reads.add(name)
            try:
                return object.__getattribute__(instance, name)
            except AttributeError:
                reads.add(name)
                raise

        def write(instance, name, value):
            if name not in _RUNTIME:
                reads.add("__dict__")  # Do not retain an obligation that changes a compiled fact.
            object.__setattr__(instance, name, value)

        self.traced_type = type("_TracingReference", (self.model_type,),
                                {"__getattribute__": read, "__setattr__": write})

    def prove(self, model, node, token):
        # A predicate cache hit would hide the dependencies of its original
        # computation. Each recorded node starts with empty physical caches.
        for name in _CACHES:
            getattr(model, name).clear()
        self.reads.clear()
        model.__class__ = self.traced_type
        try:
            successors, terminal = _prove_node(model, node, token)
        finally:
            object.__setattr__(model, "__class__", self.model_type)
        if "__dict__" not in self.reads:
            self.proofs[node["id"]] = _NodeProof(token, frozenset(self.reads), successors, terminal)
        return successors, terminal

    def changed_facts(self, model):
        if type(model) is not self.model_type or _implementation_fingerprint() != self.implementation:
            return None
        updated = _compiled_facts(model)
        return {name for name in self.facts.keys() | updated.keys()
                if self.facts.get(name, _MISSING) != updated.get(name, _MISSING)}


def _clock_anchor(snapshot, contract, bounds):
    """Lock origins and time windows. Do not restart model time on recheck."""
    timing = bounds.get("containment_timing", {})
    recovery = timing.get("recovery", {})
    tick_seconds = timing.get("tick_seconds")
    # The reference accepts both integer and floating-point tick durations.
    # A browser JSON roundtrip serializes 1.0 as 1; these describe the same
    # schedule. Keep other typed clock fields exact and let the full reference
    # validate the supplied duration independently before any verified result.
    if type(tick_seconds) in (int, float):
        tick_seconds = float(tick_seconds)
    return _freeze((snapshot.get("collected_at"), contract.get("incident_at"),
                    tick_seconds, timing.get("horizon_ticks"),
                    recovery.get("deadline_ticks"), recovery.get("sessions_valid_through_tick")))


class _CountingCache(dict):
    def __init__(self, trusted):
        super().__init__(trusted)
        self.original = frozenset(trusted)
        self.hit_keys = set()
        self.hit_count = 0
        self.computed_keys = set()

    def __setitem__(self, key, value):
        self.computed_keys.add(key)
        super().__setitem__(key, value)

    def __getitem__(self, key):
        result = super().__getitem__(key)
        if key in self.original:
            self.hit_keys.add(key)
            self.hit_count += 1
        return result


def _failure(status, reason):
    return {"status": status, "verified": False, "model_policy_verified": False,
            "live_cloud_verified": False, "provider_conformance_verified": False,
            "certificate_authenticity_verified": False, "reason": reason}


class ModelRequalificationSession:
    """Own an independently replayed baseline and its private replay evidence.

    There is deliberately no import/from-result/cache argument. Creating a new
    session always pays the complete baseline replay cost. Return values are
    defensive copies, and every updated replay starts from the same frozen
    baseline; failed updates cannot poison it. This object is not a security
    sandbox against arbitrary Python code in its own process.
    """
    def __init__(self, certificate, snapshot, contract, bounds, *, dependency_mode="complete", **limits):
        if dependency_mode not in ("complete", "physical_predicates", "branch_dependencies"):
            raise ValueError("Unknown dependency mode")
        self.__dependency_mode = dependency_mode
        if set(limits) - _LIMITS:
            raise TypeError("Unknown verifier limit; cache and callback arguments are not accepted")
        self.__limits = deepcopy(limits)
        self.__certificate = deepcopy(certificate)
        self.__source = deepcopy({"snapshot": snapshot, "contract": contract, "bounds": bounds})
        self.__cache = {}
        self.__signature = None
        self.__implementation = None
        self.__branches = None
        self.__clock = None
        captured = {}
        branch_mode = dependency_mode == "branch_dependencies"

        def ready(model):
            try:
                if branch_mode:
                    captured["branches"] = _BranchCapture(model)
                else:
                    captured["signature"] = _model_signature(model, self.__dependency_mode)
                    captured["implementation"] = _implementation_fingerprint()
            except (ValueError, TypeError, OSError, RecursionError):
                captured.clear()  # baseline replay still runs without reusable evidence

        def prove(model, node, token):
            branch_capture = captured.get("branches")
            return (branch_capture.prove(model, node, token) if branch_capture is not None
                    else _prove_node(model, node, token))

        def verified(model):
            try:
                if branch_mode:
                    branch_capture = captured.get("branches")
                    if branch_capture is not None and branch_capture.changed_facts(model) != set():
                        captured.clear()
                elif captured and captured["implementation"] == _implementation_fingerprint():
                    captured["cache"] = {name: deepcopy(getattr(model, name)) for name in _CACHES}
            except (ValueError, TypeError, OSError, RecursionError):
                captured.clear()

        self.__baseline_result = _verify_strategy_certificate(
            self.__certificate, **self.__source, **self.__limits,
            _model_ready=ready, _model_verified=verified, _node_replay=prove if branch_mode else None)
        if self.__baseline_result["verified"]:
            self.__branches = captured.get("branches")
            if "cache" in captured:
                self.__cache = captured["cache"]
                self.__signature = captured["signature"]
                self.__implementation = captured["implementation"]
            try:
                self.__clock = _clock_anchor(**self.__source)
            except (AttributeError, TypeError, ValueError, RecursionError):
                self.__cache = {}
                self.__branches = None

    @property
    def baseline_result(self):
        return deepcopy(self.__baseline_result)

    def requalify(self, snapshot, contract, bounds):
        started = monotonic()
        branch_mode = self.__dependency_mode == "branch_dependencies"
        result = {"schema_version": 1, "requalification_version": REQUALIFICATION_VERSION,
                  "dependency_mode": self.__dependency_mode,
                  "status": "unknown", "model_policy_verified": False, "review_only": True,
                  "execution_authorized": False, "live_cloud_verified": False,
                  "provider_conformance_verified": False, "certificate_authenticity_verified": False,
                  "freshness_qualified": False, "scope": _BRANCH_SCOPE if branch_mode else _SCOPE,
                  "baseline_certificate_sha256": self.__baseline_result.get("certificate_sha256"),
                  "baseline_status": self.__baseline_result["status"],
                  "verification": None, "candidate_certificate": None,
                  "reuse": {"eligible": False, "reason": "no reusable baseline cache",
                            "seeded_entries": 0, "hit_entries": 0, "hit_count": 0, "computed_entries": 0,
                            "by_predicate": {}, "dependency_signature": None,
                            "implementation_sha256": None}}
        if branch_mode:
            result["branch_replay"] = {"reused_nodes": 0, "recomputed_nodes": 0,
                                       "reused_edges": 0, "recomputed_edges": 0}
            result["reuse"]["reason"] = "See branch_replay for reused and recomputed local obligations"
        if not self.__baseline_result["verified"]:
            result.update(status="baseline_unverified", reason="Baseline must pass complete independent replay before requalification")
            result["verification"] = _failure("baseline_unverified", result["reason"])
            return self._finish(result, started)
        try:
            updated = deepcopy({"snapshot": snapshot, "contract": contract, "bounds": bounds})
            if _clock_anchor(**updated) != self.__clock:
                result.update(status="reanalysis_required", reason="Original collection/incident origin or model clock window changed; this session cannot refresh its schedule")
                result["verification"] = _failure("reanalysis_required", result["reason"])
                return self._finish(result, started)
            candidate = deepcopy(self.__certificate)
            candidate["inputs_sha256"] = {name: canonical_sha256(value) for name, value in updated.items()}
            # Binding is only transport for the candidate. It is not accepted
            # until full structural/source/node/branch replay succeeds below.
            counted = {}
            changed = None

            def ready(model):
                nonlocal changed
                if branch_mode:
                    if self.__branches is not None:
                        try:
                            changed = self.__branches.changed_facts(model)
                        except (ValueError, TypeError, OSError, RecursionError):
                            pass  # Unrepresentable dependencies require ordinary replay.
                    return
                # Empty wrappers also count fresh work on a fallback replay.
                for name in _CACHES:
                    counted[name] = _CountingCache({})
                    setattr(model, name, counted[name])
                try:
                    signature = _model_signature(model, self.__dependency_mode)
                    implementation = _implementation_fingerprint()
                except (ValueError, TypeError, OSError, RecursionError):
                    result["reuse"]["reason"] = "compiled dependencies could not be fully represented; complete replay without reuse"
                    return
                result["reuse"].update(dependency_signature=signature, implementation_sha256=implementation)
                if implementation != self.__implementation:
                    result["reuse"]["reason"] = "verifier implementation changed; complete replay without reuse"
                elif signature != self.__signature:
                    result["reuse"]["reason"] = "compiled semantic dependencies changed; complete replay without reuse"
                elif self.__cache:
                    result["reuse"].update(eligible=True, reason="selected predicate dependencies and implementation match the independently verified baseline")
                    for name in _CACHES:
                        counted[name] = _CountingCache(deepcopy(self.__cache[name]))
                        setattr(model, name, counted[name])
                    result["reuse"]["seeded_entries"] = sum(len(cache) for cache in counted.values())

            def prove(model, node, token):
                counts = result["branch_replay"]
                proof = self.__branches.proofs.get(node["id"]) if changed is not None else None
                if proof is not None and proof.dependencies.isdisjoint(changed) and proof.token == token:
                    counts["reused_nodes"] += 1
                    counts["reused_edges"] += len(proof.successors)
                    return proof.successors, proof.terminal
                counts["recomputed_nodes"] += 1
                successors, terminal = _prove_node(model, node, token)
                counts["recomputed_edges"] += len(successors)
                return successors, terminal

            verification = _verify_strategy_certificate(candidate, **updated, **self.__limits, _model_ready=ready,
                                                        _node_replay=prove if branch_mode else None)
            result.update(status=verification["status"], verification=verification,
                          model_policy_verified=verification["model_policy_verified"])
            for name, cache in counted.items():
                result["reuse"]["by_predicate"][name] = {"seeded_entries": len(cache.original),
                    "hit_entries": len(cache.hit_keys), "hit_count": cache.hit_count,
                    "computed_entries": len(cache.computed_keys)}
            result["reuse"]["hit_entries"] = sum(len(cache.hit_keys) for cache in counted.values())
            result["reuse"]["hit_count"] = sum(cache.hit_count for cache in counted.values())
            result["reuse"]["computed_entries"] = sum(len(cache.computed_keys) for cache in counted.values())
            if verification["verified"]:
                result["candidate_certificate"] = candidate
            else:
                result["reason"] = verification.get("reason", "Updated selected policy was not verified")
        except (AttributeError, TypeError, ValueError, KeyError, RecursionError, OverflowError):
            result.update(status="invalid", reason="Malformed updated model input")
            result["verification"] = _failure("invalid", result["reason"])
        return self._finish(result, started)

    @staticmethod
    def _finish(result, started):
        result["duration_seconds"] = round(monotonic() - started, 6)
        return result
