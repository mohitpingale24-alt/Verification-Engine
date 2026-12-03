"""Authorized job retry (final-gaps track, worker B).

``POST /api/jobs/{id}/retry`` re-runs a failed job as a NEW Job execution
record. The original row is never mutated except for a ``retry_count``
increment; the new job links back via ``retried_from_job_id`` and carries
``retry_depth`` (0 for an original job, +1 per retry in its chain).

Rules, all enforced server-side (the UI only hides/shows the button):
- Supported kinds ONLY: collection, sbom_scan, analysis, reassessment,
  hardening, requalification — idempotent re-runs. Anything else is a
  409: destructive or non-idempotent operations (delete, approve,
  revoke, restore, rebuild, live AWS collection, disposable lab runs)
  and unknown kinds are never retried.
- Only a job in status ``failed`` can be retried. A ``cancelled`` job
  is a deliberate operator stop, so retrying it is a 409 — start a new
  job instead. Queued/running/succeeded jobs are also 409.
- Retry-loop prevention: at most 3 retries per original (root) job and
  ``retry_depth`` capped at 3. The 4th attempt is a 409.
- Duplicate prevention: if an identical retry is already queued or
  running for the same job, the existing retry is returned (200)
  instead of creating another.
- Permission follows the cancel pattern (``main.py`` cancel route):
  owner or the job's creator; owner-only kinds (requalification) need
  the owner gate regardless of creator. Reviewers are read-only via
  ``require_user``. NF2-owned routes (contract PUT/DELETE, incident
  resolve, job cancel) are NOT touched here.
- Revalidation at retry time: the job's source/scan config must still
  exist and be usable, evidence must still be fresh (a contract that
  moved to a newer snapshot/contract version is re-run against the
  current one), and the 50-job queue cap applies (429 when full).
- Late-publication prevention: ``retry_parent_cancelled`` (used by the
  worker's cooperative-cancel checks) refuses to run or publish
  results for a retry whose parent job was cancelled.

The three new ``jobs`` columns are defined HERE, on the ``Job`` model
from ``database.py`` (which this module does not edit): they are
attached to the already-mapped ``Job`` class at import time
(``Table.append_column`` + ``Mapper.add_property`` — verified against
the SQLAlchemy version this app runs on), so ORM code reads and writes
them like any other column. Migration 0018 adds the same columns to
real databases; fresh ``create_all`` schemas include them because
``create_app`` imports this module before any schema is created.
"""
from __future__ import annotations

from copy import deepcopy

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy import Column, ForeignKey, Index, Integer, String, func, select, update
from sqlalchemy.orm import ColumnProperty

from . import auth
from .database import (
    Analysis,
    DataSource,
    Inventory,
    Job,
    RecoveryContract,
    SbomScan,
    audit,
)
from .job_admission import reserve_job_admission

# --- Retry columns on Job (see module docstring) -------------------------
_RETRY_COLUMNS = [
    Column("retried_from_job_id", String(36),
           ForeignKey("jobs.id", name="fk_jobs_retried_from_job_id"),
           nullable=True),
    Column("retry_count", Integer, nullable=False, default=0,
           server_default="0"),
    Column("retry_depth", Integer, nullable=False, default=0,
           server_default="0"),
]


def _attach_retry_columns() -> None:
    """Attach the retry columns to the mapped Job class, once."""
    if "retried_from_job_id" in Job.__table__.c:
        return
    for column in _RETRY_COLUMNS:
        Job.__table__.append_column(column)
    for column in _RETRY_COLUMNS:
        Job.__mapper__.add_property(column.name, ColumnProperty(column))
    # Integration fix: migration 0018 also creates this index, so the
    # ORM side must carry it too — otherwise every metadata-vs-DB
    # comparison reports it as removed. (Previously attached columns
    # only; the five compare tests failed on exactly this one diff.)
    Index("ix_jobs_retried_from_job_id", Job.__table__.c.retried_from_job_id)


_attach_retry_columns()

MAX_RETRY_DEPTH = 3
MAX_RETRIES_PER_ROOT = 3
QUEUE_CAPACITY = 50

# Idempotent re-runs only. Every other kind the worker knows is a 409.
SUPPORTED_KINDS = frozenset({
    "collection", "sbom_scan", "analysis", "reassessment", "hardening",
    "requalification",
})
# Kinds the worker dispatches (worker.py run_once). A kind in this set
# but outside SUPPORTED_KINDS is a known-but-not-retryable kind; a kind
# in neither set is unknown. Both are 409, with different reasons.
KNOWN_WORKER_KINDS = frozenset({
    "scan", "local_lab", "evidence_review", "collection", "sbom_scan",
    "requalification", "reassessment", "release_rebuild", "analysis",
    "hardening", "recoverability",
})
# Kinds whose creation is owner-only, so retrying them is owner-only
# even for the job's creator (a collaborator can never have created one,
# but the gate is explicit rather than assumed).
OWNER_ONLY_KINDS = frozenset({"requalification"})


def retry_parent_cancelled(db, job: Job) -> bool:
    """Late-publication guard for the worker's cooperative-cancel checks.

    True when ``job`` is a retry whose parent job was cancelled (or has
    vanished). The worker calls this in ``_progress`` and in the
    result-publication block, so a cancelled parent stops the run
    before any result is written — the same mechanism as the job's own
    ``cancel_requested`` flag, not a new one.
    """
    parent_id = getattr(job, "retried_from_job_id", None)
    if not parent_id:
        return False
    parent = db.get(Job, parent_id)
    return parent is None or bool(parent.cancel_requested) \
        or parent.status == "cancelled"


def _root_job(db, job: Job) -> Job:
    """Walk ``retried_from_job_id`` up to the original (root) job."""
    root, seen = job, {job.id}
    while getattr(root, "retried_from_job_id", None):
        parent = db.get(Job, root.retried_from_job_id)
        if parent is None or parent.id in seen:
            break
        seen.add(parent.id)
        root = parent
    return root


def _descendant_count(db, root_id: str) -> int:
    """Count every retry in the chain rooted at ``root_id``."""
    count, frontier, seen = 0, [root_id], {root_id}
    while frontier:
        children = db.scalars(select(Job.id).where(
            Job.retried_from_job_id.in_(frontier))).all()
        fresh = [child for child in children if child not in seen]
        count += len(fresh)
        seen.update(fresh)
        frontier = fresh
    return count


def _revalidated_params(db, record: Job) -> tuple[dict, dict]:
    """Revalidate the job's source/scan config and evidence freshness.

    Returns a (possibly refreshed) copy of the original params plus
    audit notes. Raises 409 when the retry can no longer run as the
    original was configured.
    """
    params = deepcopy(record.params or {})
    notes: dict = {}
    kind = record.kind
    if kind == "collection":
        source = db.get(DataSource, params.get("source_id") or "")
        if source is None:
            raise HTTPException(
                409, "The data source for this collection no longer exists")
        if not source.enabled:
            raise HTTPException(409, "The data source is disabled")
        if source.destination_revoked:
            raise HTTPException(
                409, "The data source's PostgreSQL destination is no "
                     "longer allowlisted")
    elif kind == "sbom_scan":
        scan = db.get(SbomScan, params.get("scan_id") or "")
        if scan is None:
            raise HTTPException(
                409, "The SBOM scan for this job no longer exists")
        if scan.status in ("queued", "running"):
            raise HTTPException(
                409, "The SBOM scan is already running")
        if scan.source_id and db.get(DataSource, scan.source_id) is None:
            raise HTTPException(
                409, "The data source for this scan no longer exists")
    elif kind == "analysis":
        contract = db.get(RecoveryContract, params.get("contract_id") or "")
        if contract is None:
            raise HTTPException(
                409, "The recovery contract for this analysis no longer exists")
        snapshot_id = params.get("snapshot_id")
        if contract.snapshot_id != snapshot_id:
            # Evidence freshness: the contract moved to a newer
            # snapshot since the failed run; re-run against the
            # current one instead of superseded evidence.
            if db.get(Inventory, contract.snapshot_id) is None:
                raise HTTPException(
                    409, "The inventory snapshot for this analysis no "
                         "longer exists")
            params["snapshot_id"] = contract.snapshot_id
            notes["snapshot_refreshed"] = True
        elif db.get(Inventory, snapshot_id or "") is None:
            raise HTTPException(
                409, "The inventory snapshot for this analysis no longer exists")
        if contract.version != params.get("contract_version"):
            params["contract_version"] = contract.version
            params["contract"] = contract.body
            notes["contract_refreshed"] = True
    elif kind == "hardening":
        base = db.get(Analysis, params.get("base_analysis_id") or "")
        if base is None:
            raise HTTPException(
                409, "The analysis this hardening was based on no longer exists")
        contract = db.get(RecoveryContract, params.get("contract_id") or "")
        if contract is None:
            raise HTTPException(
                409, "The recovery contract for this hardening no longer exists")
        if db.get(Inventory, params.get("snapshot_id") or "") is None:
            raise HTTPException(
                409, "The inventory snapshot for this hardening no longer exists")
        if contract.version != params.get("contract_version"):
            params["contract_version"] = contract.version
            params["contract"] = contract.body
            notes["contract_refreshed"] = True
    elif kind == "reassessment":
        analysis = db.get(Analysis, params.get("analysis_id") or "")
        if analysis is None:
            raise HTTPException(
                409, "The analysis for this reassessment no longer exists")
        if (analysis.summary or {}).get("reassessment_needed") is not True:
            raise HTTPException(
                409, "The analysis is no longer stale; nothing to reassess")
        if db.get(RecoveryContract, analysis.contract_id) is None:
            raise HTTPException(
                409, "The recovery contract for this reassessment no "
                     "longer exists")
    elif kind == "requalification":
        # No source/scan config to revalidate; owner-only by route.
        pass
    return params, notes


def retry_job(db, record: Job, user, request: Request):
    """Create the retry for ``record`` (or return the live duplicate).

    Returns ``(job, is_duplicate)``. Raises the HTTP error for every
    refusal. The caller owns the session; this commits on success.
    """
    # Permission — cancel pattern: owner or the job's creator; owner-only
    # kinds need the owner gate regardless of creator.
    if record.kind in OWNER_ONLY_KINDS or record.created_by != user.id:
        auth.require_owner(request)
    if record.kind not in SUPPORTED_KINDS:
        if record.kind in KNOWN_WORKER_KINDS:
            raise HTTPException(
                409, f"Job kind '{record.kind}' cannot be retried; "
                     "start a new job instead")
        raise HTTPException(
            409, f"Unknown job kind '{record.kind}' cannot be retried")
    if record.status == "cancelled":
        raise HTTPException(
            409, "A cancelled job cannot be retried; start a new job instead")
    if record.status != "failed":
        raise HTTPException(409, "Only failed jobs can be retried")
    # Duplicate prevention: a live retry already exists for this job.
    existing = db.scalar(select(Job).where(
        Job.retried_from_job_id == record.id,
        Job.status.in_(["queued", "running"])).order_by(Job.created_at))
    if existing is not None:
        return existing, True
    # Retry-loop prevention: at most 3 retries per original job, and a
    # retry chain at most 3 deep.
    root = _root_job(db, record)
    if _descendant_count(db, root.id) >= MAX_RETRIES_PER_ROOT:
        raise HTTPException(
            409, "This job has already been retried 3 times")
    depth = (record.retry_depth or 0) + 1
    if depth > MAX_RETRY_DEPTH:
        raise HTTPException(
            409, "This retry chain has reached its limit of 3 retries")
    params, notes = _revalidated_params(db, record)
    reserve_job_admission(db)
    # Re-check the duplicate condition now that we hold the admission
    # lock. The first check above ran before the lock, so a concurrent
    # retry could have committed while this request waited for it;
    # without this re-check both requests would create a retry (F01:
    # two simultaneous retries both returned 202 with two distinct
    # children). The lock serializes writers, so a live duplicate
    # committed by the first request is visible to this re-check.
    existing = db.scalar(select(Job).where(
        Job.retried_from_job_id == record.id,
        Job.status.in_(["queued", "running"])).order_by(Job.created_at))
    if existing is not None:
        return existing, True
    queued = db.scalar(select(func.count()).select_from(Job).where(
        Job.status.in_(["queued", "running"])))
    if queued >= QUEUE_CAPACITY:
        raise HTTPException(
            429, "Job queue is full; wait for active jobs to complete")
    new_job = Job(kind=record.kind, params=params, created_by=user.id,
                  retried_from_job_id=record.id, retry_depth=depth)
    db.add(new_job)
    db.flush()
    # The original row is never mutated except this counter. Increment
    # it atomically (retry_count = retry_count + 1 in SQL) so two
    # concurrent retries cannot both read the same value and lose one
    # increment (F01: last-writer-wins left retry_count at 1 after
    # two simultaneous retries). Refresh so the in-memory row matches.
    db.execute(
        update(Job)
        .where(Job.id == record.id)
        .values(retry_count=Job.retry_count + 1)
    )
    db.refresh(record)
    audit(db, user.id, "job.retried", new_job.id,
          {"retried_from_job_id": record.id, "kind": record.kind,
           "retry_depth": depth, **notes})
    db.commit()
    return new_job, False


router = APIRouter()


def _retry_view(job: Job, duplicate: bool) -> dict:
    # job_view lives in main.py; lazy import avoids an import cycle
    # (main.py registers this router).
    from .main import job_view
    view = job_view(job)
    view.update({
        "retried_from_job_id": job.retried_from_job_id,
        "retry_count": job.retry_count,
        "retry_depth": job.retry_depth,
        "duplicate": duplicate,
    })
    return view


@router.post("/api/jobs/{record_id}/retry")
def retry_endpoint(record_id: str, request: Request,
                   user=Depends(auth.require_user)):
    factory = request.app.state.session_factory
    with factory() as db:
        record = db.get(Job, record_id)
        if not record:
            raise HTTPException(404, "Job not found")
        new_job, duplicate = retry_job(db, record, user, request)
        return JSONResponse(_retry_view(new_job, duplicate),
                            status_code=200 if duplicate else 202)
