"""Evaluate the continued validity of a recorded policy synthesis result."""

from pathlib import Path

from sqlalchemy import select

from backend.validation.manifests import canonical_sha256
from backend.validation.refinement_scope import (
    app_refinement_fingerprint, extended_refinement_fingerprint,
)
from .database import Inventory, Job, RecoveryContract
from .exposure import ExposureError
from .policy_synthesis import mapping_table_fingerprint
from .security_graph import GraphLimitError, inventory_security_graph

BACKEND = Path(__file__).resolve().parents[1]


def proposal_input_fingerprints(snapshot, contracts):
    return {
        "inventory": canonical_sha256(snapshot),
        "contracts": {contract.id: canonical_sha256(
            {"version": contract.version, "body": contract.body}
        ) for contract in contracts},
        "engine": extended_refinement_fingerprint(BACKEND),
        "app": app_refinement_fingerprint(BACKEND),
    }


def proposal_unknown_reasons(db, proposal):
    """The unknown reasons for this proposal's own cuts, read from
    the Job result's ``unknown_candidates`` — the per-contract
    detail the persisted row itself does not carry (its
    ``verdicts`` are empty when verification is ``unknown``). Pure
    presentation: it reads already-stored data, it changes
    nothing. Returns [] when the proposal is not an unknown
    candidate of its own run."""
    job = db.get(Job, proposal.job_id)
    result = (job.params.get("result") or {}) if job else {}
    wanted = tuple(proposal.cut_ids or [])
    for entry in result.get("unknown_candidates") or []:
        candidate = entry.get("candidate") or {}
        if tuple(candidate.get("cut_ids") or []) == wanted:
            reasons = entry.get("unknown_reasons") or []
            return sorted(set(reasons))
    return []


def proposal_validity(db, proposal, *, now):
    job = db.get(Job, proposal.job_id)
    result = (job.params.get("result") or {}) if job else {}
    expected = result.get("input_fingerprints")
    if not expected:
        return {"state": "unknown", "reasons": ["Original input fingerprints unavailable"]}
    inventory = db.get(Inventory, proposal.inventory_id)
    contracts = list(db.scalars(select(RecoveryContract).where(
        RecoveryContract.id.in_(proposal.contract_ids),
        RecoveryContract.snapshot_id == proposal.inventory_id,
    )))
    if inventory is None or len(contracts) != len(set(proposal.contract_ids)):
        return {"state": "stale", "reasons": ["An inventory or recovery contract was removed"]}
    if proposal_input_fingerprints(inventory.payload, contracts) != expected:
        return {"state": "stale", "reasons": ["Inventory, contract or verifier inputs changed"]}
    if proposal.mapping_fingerprint != mapping_table_fingerprint():
        return {"state": "stale", "reasons": ["Defensive policy mappings changed"]}
    try:
        graph = inventory_security_graph(db, inventory, now=now)
    except (GraphLimitError, ExposureError):
        return {"state": "unknown", "reasons": ["Current graph evidence cannot be assessed"]}
    if graph["attribution"]["projection_sha256"] != proposal.graph_fingerprint:
        return {"state": "stale", "reasons": ["Graph evidence changed"]}
    return {"state": "current", "reasons": []}
