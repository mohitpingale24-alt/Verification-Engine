"""Read-only checks and replay for bundled finite recovery reference models."""

from functools import lru_cache
from hashlib import sha256
import json
from threading import Lock
from time import perf_counter

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import Field, StrictInt

from backend.validation.extended_recovery_models import ALL_CASES
from backend.validation.external_recovery_model import build_transition_system, generated_scenarios
from backend.validation.recovery_properties import (
    bounded_failure_check, check_recovery_properties, replay_failure, replay_liveness_counterexample,
)
from .auth import require_user
from .ml_runtime_prediction import predict_features
from .schemas import Strict
from .verification_deadline import VerificationLimit, run_with_deadline

router = APIRouter(prefix="/api/v4/formal", dependencies=[Depends(require_user)])
_check_slot = Lock()


@lru_cache(maxsize=1)
def _profiles():
    generated = {model.id: model for model in generated_scenarios()}
    extended = {model.id: model for model in ALL_CASES}
    return generated, extended


def _transition_system(model_id):
    generated, extended = _profiles()
    if model_id in generated:
        return build_transition_system(generated[model_id])
    if model_id in extended:
        return extended[model_id].transitions
    raise HTTPException(404, "Reference model not found")


def _transition_hash(model):
    fingerprint_inputs = {
        "initial": model.initial,
        "successors": [sorted(set(targets)) for targets in model.successors],
        "goal": sorted(model.goal),
        "failure": sorted(model.failure),
    }
    return sha256(json.dumps(fingerprint_inputs, separators=(",", ":")).encode()).hexdigest()


@router.get("/models")
def models():
    generated, extended = _profiles()
    return {"models": [
        *[{"id": case.id, "family": "analytical", "category": "recovery timing",
           "steps": case.deadline} for case in generated.values()],
        *[{"id": case.id, "family": "extended", "category": case.category,
           "steps": case.symbolic_checks[0]["steps"] if case.symbolic_checks else 8}
          for case in extended.values()],
    ]}


def _check_model(model_id, steps, *, deadline):
    model = _transition_system(model_id)
    try:
        explicit = check_recovery_properties(model, deadline=deadline)
        bounded = bounded_failure_check(model, steps=steps, deadline=deadline)
    except ValueError:
        return None
    return {"explicit": explicit, "bounded_failure": bounded,
            "transition_sha256": _transition_hash(model)}


@router.get("/models/{model_id}/check")
def check(model_id: str, steps: int = Query(8, ge=0, le=32)):
    if not any(model_id in group for group in _profiles()):
        raise HTTPException(404, "Reference model not found")
    if not _check_slot.acquire(blocking=False):
        raise HTTPException(429, "A reference check is already running")
    started = perf_counter()
    try:
        try:
            result = run_with_deadline(_check_model, (model_id, steps), timeout_seconds=4)
        except VerificationLimit as exc:
            unknown = {"status": "unknown", "reason": str(exc)}
            result = {"explicit": unknown, "bounded_failure": unknown}
        if result is None:
            raise HTTPException(422, "The reference model contains an invalid transition or state")
        return {"model_id": model_id, "scope": "finite_reference_model", "fairness": "none",
                "duration_ms": round((perf_counter() - started) * 1000, 1),
                "semantics": {"evidence": "declared_model_outcomes",
                              "terminal_states": "stutter",
                              "possible_recovery": "CTL EF validated",
                              "inevitable_recovery": "CTL AF validated over the declared model",
                              "avoids_failure": "CTL AG not failure",
                              "bounded_failure": f"failure reachability within {steps} transitions"},
                **result}
    finally:
        _check_slot.release()


def _feature_vector(model_id, steps):
    """Features available BEFORE verification begins. None if unknown model.

    Uses the module's existing model lookup, so the caller inventory is
    unchanged (build_transition_system / generated_scenarios are already
    called by _profiles and _transition_system).
    """
    generated, extended = _profiles()
    if model_id in generated:
        case = generated[model_id]
        family, category, declared_steps = "analytical", "recovery_timing", case.deadline
    elif model_id in extended:
        case = extended[model_id]
        family = "extended"
        category = case.category
        declared_steps = case.symbolic_checks[0]["steps"] if case.symbolic_checks else 8
    else:
        return None
    ts = _transition_system(model_id)
    succ = ts.successors
    n_states = len(succ)
    counts = [len(set(targets)) for targets in succ]
    n_transitions = sum(counts)
    return {
        "n_states": n_states,
        "n_transitions": n_transitions,
        "goal_size": len(ts.goal),
        "failure_size": len(ts.failure),
        "mean_branching": (n_transitions / n_states) if n_states else 0.0,
        "max_branching": max(counts) if counts else 0,
        "steps": steps,
        "declared_steps": declared_steps,
        "is_extended": 1.0 if family == "extended" else 0.0,
        "category": category,
    }


@router.get("/models/{model_id}/runtime-prediction")
def runtime_prediction(model_id: str, steps: int = Query(8, ge=0, le=32)):
    """Advisory-only runtime estimate for the reference-model check.

    The prediction never triggers verification, never determines a verdict,
    and never changes bounds or deadlines. A missing or failed prediction
    is reported as unavailable; verification continues normally.
    """
    features = _feature_vector(model_id, steps)
    if features is None:
        raise HTTPException(404, "Reference model not found")
    prediction = predict_features(features)
    return {"model_id": model_id, "steps": steps, **prediction}


class CounterexampleReplay(Strict):
    states: list[StrictInt] = Field(min_length=1, max_length=4096)
    cycle_start: StrictInt | None = None
    transition_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


@router.post("/models/{model_id}/replay")
def replay(model_id: str, body: CounterexampleReplay):
    model = _transition_system(model_id)
    if body.transition_sha256 is not None and body.transition_sha256 != _transition_hash(model):
        raise HTTPException(409, "The reference transition system changed")
    if body.cycle_start is None:
        valid = replay_failure(model, body.states)
        kind = "failure"
    else:
        valid = replay_liveness_counterexample(model, body.model_dump())
        kind = "liveness"
    return {"model_id": model_id, "kind": kind, "valid": valid}
