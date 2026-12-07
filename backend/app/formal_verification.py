"""Read-only checks and replay for bundled finite recovery reference models."""

from functools import lru_cache
from threading import Lock
from time import monotonic

from fastapi import APIRouter, Depends, HTTPException, Query

from backend.validation.extended_recovery_models import ALL_CASES
from backend.validation.external_recovery_model import build_transition_system, generated_scenarios
from backend.validation.recovery_properties import (
    bounded_failure_check, check_recovery_properties, replay_failure, replay_liveness_counterexample,
)
from .auth import require_user
from .schemas import Strict
from pydantic import Field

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


@router.get("/models/{model_id}/check")
def check(model_id: str, steps: int = Query(8, ge=0, le=32)):
    if not _check_slot.acquire(blocking=False):
        raise HTTPException(429, "A reference check is already running")
    try:
        model = _transition_system(model_id)
        deadline = monotonic() + 4
        try:
            explicit = check_recovery_properties(model, deadline=deadline)
            bounded = bounded_failure_check(model, steps=steps, deadline=deadline)
        except ValueError:
            raise HTTPException(422, "The reference model contains an invalid transition or state") from None
        return {"model_id": model_id, "scope": "finite_reference_model",
                "fairness": "none", "explicit": explicit, "bounded_failure": bounded}
    finally:
        _check_slot.release()


class CounterexampleReplay(Strict):
    states: list[int] = Field(min_length=1, max_length=4096)
    cycle_start: int | None = None


@router.post("/models/{model_id}/replay")
def replay(model_id: str, body: CounterexampleReplay):
    model = _transition_system(model_id)
    if body.cycle_start is None:
        valid = replay_failure(model, body.states)
        kind = "failure"
    else:
        valid = replay_liveness_counterexample(model, body.model_dump())
        kind = "liveness"
    return {"model_id": model_id, "kind": kind, "valid": valid}
