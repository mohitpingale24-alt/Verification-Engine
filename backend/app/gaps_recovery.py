"""Actual recovery execution for approved recovery selections (final-gaps worker A).

A recovery selection (``RecoverySelection``) is an operator decision: which
alternative to restore. Until now nothing executed it — approval selected a
modelled plan. This module connects APPROVED selections to the real lab
recovery adapters (``lab/adapter.py``), so the restore actually runs, and
records the execution durably in ``RecoveryExecution``.

Lifecycle (execution ``status``)
--------------------------------
- ``evaluating`` — an evaluation was recorded (or is running): the lab
  workflow's discovery/prediction phase ran against a disposable lab
  resource, with NO failure injection and NO restore, and the predicted
  RTO/RPO was recorded. The execution waits here for an owner to approve
  it. ``progress`` + ``current_operation`` track the run while it is
  in flight.
- ``approved`` — the owner explicitly authorised this execution to
  restore. Approval of the execution is separate from approval of the
  selection: Restore additionally requires the selection itself to be
  ``approved``.
- ``running`` — a restore is executing (synchronous in the request; a
  running execution cannot be cancelled mid-flight, it can only finish).
- ``succeeded`` / ``failed`` — the restore finished; measured duration
  and measured data loss (rows lost, RPO) are recorded from the lab
  report. ``failed`` also covers a deadline-exceeded run.
- ``blocked`` — the restore was refused by a gate (e.g. the primary
  backup failed integrity and no archive was eligible), with the reason
  in ``error``.
- ``unsupported`` — the adapter cannot run here (Postgres + Docker
  absent). The refusal is recorded, never papered over with a SQLite
  run or a mock.
- ``cancelled`` — the owner cancelled an evaluating/approved execution.

Controls (Recovery Selection page): Evaluate, Approve, Restore, Cancel,
Validate, Export.

Honesty bounds (do not weaken)
------------------------------
- Restores run ONLY against disposable lab resources owned by the lab
  adapter (a throwaway SQLite copy in a temp dir; disposable Postgres
  containers for the docker backend). No production database, no cloud
  account, no unlisted destination is ever touched. Nothing here claims
  live production or cloud recovery.
- The Postgres path uses the docker backend only. Where Docker is absent
  the execution is refused with ``unsupported`` and a clear reason; the
  SQLite adapter is never substituted and nothing is mocked.
- Validate is independent business validation run AFTER execution
  (``lab/validation.py`` + ``lab/checker.py``), recorded separately in
  ``validation`` — it never rewrites the execution's own outcome. The
  restored database itself was disposable and is gone by then, so
  Validate replays the recorded lab bundle and re-runs the business
  contract over the recorded rows in a fresh disposable database.
- Data loss is measured in rows, as the lab measures it; ``bytes_lost``
  stays null with a note — no byte count is invented.
"""
from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy import CheckConstraint, Float, ForeignKey, Integer, JSON, String, Text, select, update
from sqlalchemy.orm import Mapped, mapped_column

from . import auth
from .database import Base, RecoverySelection, audit, iso, uid

logger = logging.getLogger("cloudsentinel.gaps_recovery")

router = APIRouter()

EXECUTION_STATUSES = ("evaluating", "approved", "running", "succeeded",
                      "failed", "cancelled", "blocked", "unsupported")
EXECUTION_ADAPTERS = ("sqlite", "postgres")
_STATUS_CHECK = ("status IN ('evaluating', 'approved', 'running', 'succeeded', "
                 "'failed', 'cancelled', 'blocked', 'unsupported')")

# The lab measures data loss in rows (lost order ids); it never measures
# bytes, so no byte count is ever claimed.
_RPO_SCOPE = "Fixed quiescent two-order workload; no post-backup writes"


class RecoveryExecution(Base):
    """One durable record of an evaluation or restore of a selection."""
    __tablename__ = "recovery_executions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    selection_id: Mapped[str] = mapped_column(ForeignKey("recovery_selections.id"), index=True)
    adapter: Mapped[str] = mapped_column(String(20))
    status: Mapped[str] = mapped_column(String(20), default="evaluating", index=True)
    progress: Mapped[int] = mapped_column(Integer, default=0)
    current_operation: Mapped[str | None] = mapped_column(String(200), nullable=True)
    started_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    finished_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    data_loss: Mapped[dict] = mapped_column(JSON, default=dict)
    validation: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    approved_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    approved_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    __table_args__ = (
        CheckConstraint("adapter IN ('sqlite', 'postgres')",
                        name="ck_recovery_execution_adapter"),
        CheckConstraint(_STATUS_CHECK, name="ck_recovery_execution_status"),
    )


def execution_view(record: RecoveryExecution, with_detail: bool = False) -> dict:
    view = {"id": record.id, "selection_id": record.selection_id,
            "adapter": record.adapter, "status": record.status,
            "progress": record.progress,
            "current_operation": record.current_operation,
            "started_at": iso(record.started_at),
            "finished_at": iso(record.finished_at),
            "duration_ms": record.duration_ms,
            "data_loss": record.data_loss or {},
            "validation": record.validation,
            "error": record.error,
            "created_by": record.created_by,
            "created_at": iso(record.created_at),
            "approved_by": record.approved_by,
            "approved_at": iso(record.approved_at)}
    if with_detail:
        view["detail"] = record.detail or {}
    return view


def _factory(request: Request):
    return request.app.state.session_factory


def _get_selection(factory, selection_id: str) -> RecoverySelection:
    with factory() as db:
        record = db.get(RecoverySelection, selection_id)
    if not record:
        raise HTTPException(404, "Recovery selection not found")
    return record


def _get_execution(factory, selection_id: str, execution_id: str) -> RecoveryExecution:
    with factory() as db:
        record = db.get(RecoveryExecution, execution_id)
    if not record or record.selection_id != selection_id:
        raise HTTPException(404, "Recovery execution not found")
    return record


class _RestoreCancelled(Exception):
    """Task R02: the owner cancelled a running restore (or evaluation).
    Raised by the progress callback when it sees the cancel flag; it
    aborts the lab run without publishing any outcome."""


def _progress_writer(factory, execution_id: str):
    """Progress callback that durably records percent + current operation
    as the adapter runs, in its own short sessions.

    Task R02: it also reads the cancel flag the owner sets in the
    execution's detail (``cancel_requested``). When the flag is set it
    raises ``_RestoreCancelled`` — outside the try/except that swallows
    progress-write errors, so the signal is never eaten — and the lab
    run aborts at the next checkpoint."""
    def progress(percent, operation):
        cancel_requested = False
        try:
            with factory() as db:
                row = db.get(RecoveryExecution, execution_id)
                if row is not None:
                    row.progress = max(0, min(100, int(percent)))
                    row.current_operation = str(operation)[:200]
                    cancel_requested = bool((row.detail or {}).get("cancel_requested"))
                    db.commit()
        except Exception:
            logger.exception("recovery execution progress update failed")
        if cancel_requested:
            raise _RestoreCancelled("restore cancelled by the owner")
    return progress


def _approved_manifest_digest(factory):
    """The packaged lab manifest revision the workspace approved, if any
    (same audit row the lab job path reads)."""
    from .database import Audit
    from .lab.software import manifest_digest
    digest_value = manifest_digest()
    with factory() as db:
        approvals = db.scalars(select(Audit).where(Audit.action == "lab.manifest.approved"))
        if any(row.details.get("sha256") == digest_value for row in approvals):
            return digest_value
    return None


def _finish(factory, execution_id: str, if_status: str | None = None, **fields):
    """Finish an execution, recording its outcome.

    Task R02: when ``if_status`` is given, the outcome is written only
    if the execution is still in that in-progress status, via a
    conditional UPDATE whose rowcount is checked. A concurrent cancel
    (or the startup reconciliation) flips the status first, so the
    rowcount is 0 and nothing is written: a cancelled or interrupted
    execution can never have a success, failure or evaluation published
    into it afterwards. Returns ``(view, wrote)`` — ``wrote`` tells the
    caller whether the outcome landed, so the caller audits only a
    landed outcome."""
    finished_at = time.time()
    with factory() as db:
        row = db.get(RecoveryExecution, execution_id)
        if row is None:
            raise HTTPException(404, "Recovery execution not found")
        values = dict(fields)
        values["finished_at"] = finished_at
        if row.started_at:
            values["duration_ms"] = int((finished_at - row.started_at) * 1000)
        if if_status is None:
            for key, value in values.items():
                setattr(row, key, value)
            db.commit()
            return execution_view(row, with_detail=True), True
        result = db.execute(update(RecoveryExecution).where(
            RecoveryExecution.id == execution_id,
            RecoveryExecution.status == if_status).values(**values))
        db.commit()
        db.refresh(row)
        return execution_view(row, with_detail=True), result.rowcount != 0


def _parse_lab_pair(alternative_id: str):
    """Parse a 'release@point' lab alternative, or None when it is not one."""
    if not isinstance(alternative_id, str) or "@" not in alternative_id:
        return None
    release, point = alternative_id.split("@", 1)
    if not release or not point:
        return None
    return {"release": release, "point": point}


def _canonical_digest(value) -> str:
    """Stable sha256 of a JSON value (sorted keys, compact separators)."""
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                     default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _approved_manifest_digest_in(db) -> str | None:
    """The packaged lab trust-manifest revision the workspace approved,
    read through the given session (the ``_approved_manifest_digest``
    factory variant is the same check over its own session)."""
    from .database import Audit
    from .lab.software import manifest_digest
    digest_value = manifest_digest()
    approvals = db.scalars(select(Audit).where(Audit.action == "lab.manifest.approved"))
    if any(row.details.get("sha256") == digest_value for row in approvals):
        return digest_value
    return None


def compute_approval_fingerprint(db, selection) -> dict:
    """Task R01: the state a selection approval blesses, as digests.

    Recorded in ``selection.detail["approval_fingerprint"]`` at approval
    time; the restore gate recomputes it and compares. No migration:
    the fingerprint lives in the existing detail JSON.

    - analysis selections: the source analysis's result digest, status
      and flagged-stale marker; the assessed snapshot's payload digest;
      the contract's version + body digest; the digest of the
      contract's containment policies (id, status, operations); the
      approved lab trust-manifest digest.
    - lab selections: the source lab run's result digest; the approved
      lab trust-manifest digest.
    ``approved_at`` is copied in so the restore check can tell what
    arrived after the approval (a newer assessment, new evidence).
    """
    from .database import Analysis, ContainmentPolicy, Inventory, LabRun, RecoveryContract
    fingerprint = {"source": selection.source,
                   "approved_at": selection.approved_at,
                   "manifest_sha256": _approved_manifest_digest_in(db)}
    if selection.source == "analysis":
        analysis = db.get(Analysis, selection.analysis_id) if selection.analysis_id else None
        contract = db.get(RecoveryContract, selection.contract_id) if selection.contract_id else None
        inventory = db.get(Inventory, analysis.snapshot_id) if analysis is not None else None
        fingerprint["analysis_id"] = selection.analysis_id
        fingerprint["analysis_result_sha256"] = (
            _canonical_digest(analysis.result or {}) if analysis is not None else None)
        fingerprint["analysis_status"] = analysis.status if analysis is not None else None
        fingerprint["analysis_flagged_stale"] = bool(
            analysis is not None and (analysis.summary or {}).get("reassessment_needed") is True)
        fingerprint["snapshot_payload_sha256"] = (
            _canonical_digest(inventory.payload or {}) if inventory is not None else None)
        fingerprint["contract_version"] = contract.version if contract is not None else None
        fingerprint["contract_body_sha256"] = (
            _canonical_digest(contract.body or {}) if contract is not None else None)
        policies = []
        if contract is not None:
            rows = db.scalars(select(ContainmentPolicy).where(
                ContainmentPolicy.contract_id == contract.id)).all()
            policies = sorted((r.id, r.status, _canonical_digest(r.operations or []))
                              for r in rows)
        fingerprint["policies_sha256"] = _canonical_digest(policies)
    elif selection.source == "lab":
        run = db.get(LabRun, selection.lab_run_id) if selection.lab_run_id else None
        fingerprint["lab_run_id"] = selection.lab_run_id
        fingerprint["lab_run_result_sha256"] = (
            _canonical_digest(run.result or {}) if run is not None else None)
    return fingerprint


def check_selection_stale(factory, selection) -> list[str]:
    """Task R01: compare the live state against the approval fingerprint.

    Returns the list of staleness reasons (empty = fresh). Fail-closed:
    a missing fingerprint (approved before this protection) is stale.
    The caller flips the selection back to ``selected``, audits the
    reasons, and refuses the restore — no restore side effects.

    The manifest comparison is one-directional on purpose: the manifest
    is normally approved AFTER the selection (it is a restore
    prerequisite), so going from unapproved to approved is not stale;
    only a change between two recorded revisions — or the loss of the
    approval for the packaged revision — is.
    """
    from .database import Analysis, EvidenceReview, EvidenceSubmission
    with factory() as db:
        fresh = db.get(RecoverySelection, selection.id)
        if fresh is None:
            return ["selection no longer exists"]
        fingerprint = (fresh.detail or {}).get("approval_fingerprint")
        if not isinstance(fingerprint, dict) or not fingerprint:
            return ["no approval fingerprint recorded (approved before staleness protection); "
                    "fresh approval required"]
        reasons = []
        current = compute_approval_fingerprint(db, fresh)
        approved_at = fingerprint.get("approved_at")
        old_manifest = fingerprint.get("manifest_sha256")
        new_manifest = current.get("manifest_sha256")
        if old_manifest is not None and new_manifest != old_manifest:
            reasons.append("security policy changed since approval (lab trust manifest)")
        if fresh.source == "analysis":
            if current.get("analysis_result_sha256") != fingerprint.get("analysis_result_sha256"):
                reasons.append("assessment result changed since approval")
            if current.get("analysis_status") != fingerprint.get("analysis_status"):
                reasons.append("assessment status changed since approval")
            if current.get("analysis_flagged_stale") and not fingerprint.get("analysis_flagged_stale"):
                reasons.append("assessment flagged stale since approval (reassessment needed)")
            if current.get("snapshot_payload_sha256") != fingerprint.get("snapshot_payload_sha256"):
                reasons.append("assessed snapshot changed since approval")
            if (current.get("contract_version") != fingerprint.get("contract_version")
                    or current.get("contract_body_sha256") != fingerprint.get("contract_body_sha256")):
                reasons.append("recovery contract changed since approval")
            if current.get("policies_sha256") != fingerprint.get("policies_sha256"):
                reasons.append("security policy changed since approval "
                               "(containment policies for this contract)")
            if approved_at is not None:
                analysis = db.get(Analysis, fresh.analysis_id) if fresh.analysis_id else None
                if fresh.contract_id:
                    newer = db.scalars(select(Analysis).where(
                        Analysis.contract_id == fresh.contract_id,
                        Analysis.created_at > approved_at)).all()
                    if any(a.id != fresh.analysis_id for a in newer):
                        reasons.append("a newer assessment exists for this contract since approval")
                if analysis is not None:
                    submissions = db.scalars(select(EvidenceSubmission).where(
                        EvidenceSubmission.inventory_id == analysis.snapshot_id,
                        EvidenceSubmission.created_at > approved_at)).all()
                    if submissions:
                        reasons.append("new evidence submitted for the assessed snapshot since approval")
                    reviews = db.scalars(select(EvidenceReview).where(
                        EvidenceReview.analysis_id == analysis.id,
                        EvidenceReview.created_at > approved_at)).all()
                    if reviews:
                        reasons.append("new evidence review for this assessment since approval")
        elif fresh.source == "lab":
            if current.get("lab_run_result_sha256") != fingerprint.get("lab_run_result_sha256"):
                reasons.append("lab run result changed since approval")
        return reasons


def _resolve_binding(factory, selection) -> dict:
    """Task A2B: resolve an approved selection to its execution binding.

    Re-validates the alternative against its source at restore/evaluate
    time (requirement 2): an analysis alternative must still be a
    feasible plan in the source analysis; a lab alternative must still
    be a recorded pair in the source lab run. Raises 409 when it is not
    — the selection no longer names an executable alternative.

    Returns {"approved_alternative_id", "source", "required_pair",
    "authorized_fallback_pairs", "authorized_by"} where required_pair
    is the exact (release, point) a lab selection names (None for
    analysis selections, whose plans name no lab pair), and the
    authorized fallback pairs come from (a) the fallback the owner's
    approval explicitly covers and (b) any other approved lab
    selection naming that pair.
    """
    from .database import Analysis, LabRun
    with factory() as db:
        required_pair = None
        if selection.source == "analysis":
            analysis = db.get(Analysis, selection.analysis_id) if selection.analysis_id else None
            if analysis is None:
                raise HTTPException(409, "The selection's source analysis no longer exists")
            plans = ((analysis.result or {}).get("recovery_plans")
                     or (analysis.result or {}).get("plans") or [])
            plan = next((p for p in plans if isinstance(p, dict)
                         and p.get("backup_id") == selection.alternative_id), None)
            if plan is None:
                raise HTTPException(409, "The approved alternative is no longer a recovery plan in this analysis")
            if plan.get("feasible") is False:
                raise HTTPException(409, "The approved alternative is not feasible in this analysis")
        elif selection.source == "lab":
            run = db.get(LabRun, selection.lab_run_id) if selection.lab_run_id else None
            if run is None:
                raise HTTPException(409, "The selection's source lab run no longer exists")
            pairs = []
            for exercise in (run.result or {}).get("report", {}).get("runs") or []:
                pairs.extend(((exercise or {}).get("software_selection") or {}).get("pairs") or [])
            required_pair = _parse_lab_pair(selection.alternative_id)
            if required_pair is None:
                raise HTTPException(409, "The approved alternative is not a 'release@point' lab pair")
            if not any(isinstance(p, dict) and p.get("release") == required_pair["release"]
                       and p.get("point") == required_pair["point"] for p in pairs):
                raise HTTPException(409, "The approved alternative is no longer a recorded pair in this lab run")
        else:
            raise HTTPException(409, "Unknown selection source")
        # Authorized fallbacks: (a) the one the owner's approval covers.
        authorized = []
        authorized_by = {}
        covered = (selection.detail or {}).get("approved_fallback_alternative_id")
        covered_pair = _parse_lab_pair(covered) if covered else None
        if covered_pair is not None:
            key = "%s@%s" % (covered_pair["release"], covered_pair["point"])
            authorized.append(covered_pair)
            authorized_by[key] = "approval"
        # (b) any other approved lab selection naming that pair.
        others = db.scalars(select(RecoverySelection).where(
            RecoverySelection.status == "approved",
            RecoverySelection.source == "lab",
            RecoverySelection.id != selection.id)).all()
        for other in others:
            pair = _parse_lab_pair(other.alternative_id)
            if pair is None:
                continue
            key = "%s@%s" % (pair["release"], pair["point"])
            if key not in authorized_by:
                authorized.append(pair)
                authorized_by[key] = "separate_selection:" + other.id
        return {"approved_alternative_id": selection.alternative_id,
                "source": selection.source,
                "required_pair": required_pair,
                "authorized_fallback_pairs": authorized,
                "authorized_by": authorized_by}


def _binding_record(binding: dict, run: dict, adapter_name: str) -> dict:
    """Merge the route's binding resolution with the protected run's
    execution facts into the execution detail's binding record
    (requirement 6): the approved alternative, the required pair, the
    authorized fallbacks, and what actually ran."""
    record = {"approved_alternative_id": binding["approved_alternative_id"],
              "source": binding["source"],
              "required_pair": binding["required_pair"],
              "authorized_fallback_pairs": binding["authorized_fallback_pairs"],
              "authorized_by": binding["authorized_by"]}
    if adapter_name == "sqlite":
        run_binding = (run.get("scenario_evidence") or {}).get("binding") or {}
        record.update({"executed_pair": run_binding.get("executed_pair"),
                       "executed_point": run_binding.get("executed_point"),
                       "fallback_used": run_binding.get("fallback_used", False),
                       "fallback_reason": run_binding.get("fallback_reason"),
                       "fallback_authorized_by": run_binding.get("fallback_authorized_by")})
    else:
        record.update({"executed_pair": None, "executed_point": None,
                       "fallback_used": False, "fallback_reason": None,
                       "fallback_authorized_by": None,
                       "note": ("Pair binding is not enforced on the Postgres "
                                "adapter: it has no release@point recovery "
                                "points. The alternative was validated "
                                "against its source only.")})
    return record


def _evaluate_only(adapter_name: str, progress, required_pair=None) -> dict:
    """Evaluate-only run: the lab workflow's discovery/prediction phase
    against a disposable lab resource. No failure injection, no restore,
    no restore validation. Returns the prediction and the predicted
    RTO/RPO for the record."""
    from .engine.local_recovery import assess_local_recovery
    from .lab.adapter import make_adapter
    backend = "docker" if adapter_name == "postgres" else None
    with make_adapter(adapter_name, False, backend) as adapter_instance:
        progress(10, "launch")
        adapter_instance.backup()
        progress(25, "backup")
        discovery = adapter_instance.discover()
        progress(40, "discover")
        integrity = adapter_instance.verify_backup_integrity()
        progress(55, "verify_backup_integrity")
        prediction = assess_local_recovery(discovery)
        progress(70, "predict")
        selection = None
        if adapter_name == "sqlite":
            from .lab.software import assess_payments_backups
            selection = assess_payments_backups(adapter_instance, 0.0)
        progress(85, "software_selection")
        # Task A2B: the prediction is bound to the approved alternative
        # when the selection names a lab pair. The recorded
        # software_selection stays the unconstrained assessment (the
        # checker recomputes its winner from it); the bound selection
        # below is what the execution will actually attempt, so the
        # predicted RTO names the approved point — or nothing, when
        # the approved pair is not currently eligible.
        selected = (selection or {}).get("selected") or {}
        binding_note = None
        if required_pair is not None and selection is not None:
            row = next((r for r in selection.get("pairs") or []
                        if r.get("release") == required_pair.get("release")
                        and r.get("point") == required_pair.get("point")), None)
            if row is not None and row.get("decision") == "eligible":
                selected = row
            else:
                selected = {}
                binding_note = ("approved alternative %s@%s is not eligible "
                                "in the live assessment"
                                % (required_pair.get("release"),
                                   required_pair.get("point")))
        predicted_rto_ms = None
        if selected.get("restore_seconds") is not None:
            predicted_rto_ms = int(selected["restore_seconds"] * 1000)
        progress(100, "evaluated")
        return {"discovery": discovery, "integrity": integrity,
                "prediction": prediction, "software_selection": selection,
                "selected": selected,
                "binding": {"required_pair": required_pair,
                            "note": binding_note},
                "predicted_rto_ms": predicted_rto_ms,
                # The lab workload is quiescent: no writes happen after
                # the backup point, so a restore from it is predicted to
                # lose no rows. This is a prediction, not a measurement.
                "predicted_rows_lost": 0, "rpo_scope": _RPO_SCOPE}


def _pair_ineligibility(result: dict, required_pair) -> str | None:
    """Item 10: the live assessment's verdict on the required pair, as a
    refusal reason — or None when the pair is eligible (or no pair is
    required). _evaluate_only already computes this verdict as
    binding.note; until now evaluate ignored it and recorded an
    execution with a null prediction, which the owner could approve —
    the refusal only surfaced at restore, after the lab bundle ran.
    The decision is appended from the pair row when the live assessment
    still lists it, so the refusal names the evidence."""
    if required_pair is None:
        return None
    note = (result.get("binding") or {}).get("note")
    if not note:
        return None
    pairs = ((result.get("software_selection") or {}).get("pairs") or [])
    row = next((r for r in pairs
                if r.get("release") == required_pair.get("release")
                and r.get("point") == required_pair.get("point")), None)
    if row is not None and row.get("decision"):
        note = "%s (decision: %s)" % (note, row.get("decision"))
    return note


def _postgres_unavailable_reason() -> str:
    return ("Docker is unavailable in this environment; the Postgres "
            "adapter refuses to substitute anything. Use the lab's local "
            "Postgres exercise path to qualify the Postgres logic, or run "
            "where Docker is available.")


def _validate_recorded_business(records: dict) -> dict:
    """Re-run the business contract (lab/validation.py) over the rows the
    execution recorded, in a fresh disposable database. The restored
    database itself is gone; this replays its recorded evidence rather
    than trusting the stored 'passed' boolean."""
    from .lab.validation import validate_payments
    orders = records.get("orders")
    payments = records.get("payments")
    if (not isinstance(orders, list) or not isinstance(payments, list)
            or any(not isinstance(r, list) or len(r) != 3 for r in orders)
            or any(not isinstance(r, list) or len(r) != 2 for r in payments)):
        return {"passed": False, "checks": {},
                "error": "recorded validation rows are malformed"}
    with tempfile.TemporaryDirectory(prefix="csx-execution-validation-") as owned:
        path = Path(owned) / "recorded.db"
        with sqlite3.connect(path) as db:
            db.executescript(
                "CREATE TABLE orders(id INTEGER PRIMARY KEY, customer TEXT NOT NULL, "
                "amount_cents INTEGER NOT NULL);"
                "CREATE TABLE payments(order_id INTEGER PRIMARY KEY REFERENCES orders(id), "
                "amount_cents INTEGER NOT NULL);")
            db.executemany("INSERT INTO orders VALUES (?,?,?)",
                           [tuple(r) for r in orders])
            db.executemany("INSERT INTO payments VALUES (?,?)",
                           [tuple(r) for r in payments])
            db.commit()
        return validate_payments(path)


def _independent_validation(execution: RecoveryExecution) -> dict:
    """Independent validation of a succeeded execution: replay the
    recorded lab bundle (lab/checker.py) and re-run the business
    contract over the recorded rows (lab/validation.py). Recorded
    separately from the execution's own outcome."""
    from .lab.checker import digest, verify_bundle
    detail = execution.detail or {}
    report = detail.get("lab_report") or {}
    bundle = {"report": report,
              "sha256": detail.get("lab_bundle_sha256") or digest(report)}
    bundle_check = verify_bundle(bundle)
    runs = report.get("runs") or []
    # The execution's outcome is the protected (last) run's; validate
    # that run's recorded validation.
    run = runs[-1] if runs else {}
    records = (run.get("validation") or {}).get("records") or {}
    business = _validate_recorded_business(records) if records else {
        "passed": False, "checks": {},
        "error": "no validation records in the execution evidence"}
    passed = bundle_check.get("status") == "verified" and business.get("passed") is True
    return {"passed": passed, "bundle_check": bundle_check,
            "business_validation": business,
            "validated_at": datetime.now(timezone.utc).isoformat(),
            "scope": ("Independent replay of the recorded lab bundle plus "
                      "a fresh business-contract run over the recorded "
                      "rows; the restored database was disposable and is "
                      "gone, so the check replays its recorded evidence.")}


@router.get("/api/recovery-selections/{selection_id}/executions")
def list_executions(selection_id: str, request: Request,
                    limit: int = Query(200, ge=1, le=500),
                    user=Depends(auth.require_user)):
    factory = _factory(request)
    _get_selection(factory, selection_id)
    with factory() as db:
        rows = db.scalars(select(RecoveryExecution).where(
            RecoveryExecution.selection_id == selection_id).order_by(
            RecoveryExecution.created_at.desc()).limit(limit)).all()
        return {"items": [execution_view(r) for r in rows]}


@router.get("/api/recovery-selections/{selection_id}/executions/{execution_id}")
def get_execution(selection_id: str, execution_id: str, request: Request,
                  user=Depends(auth.require_user)):
    factory = _factory(request)
    record = _get_execution(factory, selection_id, execution_id)
    return execution_view(record, with_detail=True)


@router.post("/api/recovery-selections/{selection_id}/executions/evaluate",
             status_code=201)
def evaluate_execution(selection_id: str, request: Request,
                       body: dict | None = Body(None),
                       user=Depends(auth.require_user)):
    """Evaluate a selection (Evaluate): run the lab workflow in
    evaluate-only mode — discovery, backup, integrity, prediction —
    against a disposable lab resource, with no restore. Records the
    predicted RTO/RPO. The execution waits in ``evaluating`` for an
    owner to approve it."""
    factory = _factory(request)
    selection = _get_selection(factory, selection_id)
    adapter_name = (body or {}).get("adapter", "sqlite")
    if adapter_name not in EXECUTION_ADAPTERS:
        raise HTTPException(422, "adapter must be 'sqlite' or 'postgres'")
    # Task A2B: the alternative is re-validated against its source
    # before anything is recorded; a selection that no longer names an
    # executable alternative is refused here, not at restore time.
    binding = _resolve_binding(factory, selection)
    # Item 10: refuse an ineligible pair BEFORE any execution is
    # recorded. The live assessment's verdict on the required pair is
    # computed by _evaluate_only (binding.note); until now evaluate
    # ignored it, recorded an execution with a null prediction, and let
    # the owner approve it — the refusal only surfaced at restore, after
    # the lab bundle ran. Run the probe first (no execution row exists
    # yet, so progress is local-only); on ineligibility refuse with 409
    # + an audit row and create nothing. A probe failure is not a
    # refusal: it keeps the existing failed-execution path below.
    required_pair = binding["required_pair"] if adapter_name == "sqlite" else None
    precheck = None
    precheck_error = None
    if required_pair is not None:
        from .lab.software import approved_manifest
        token = approved_manifest.set(_approved_manifest_digest(factory))
        try:
            precheck = _evaluate_only(adapter_name,
                                      lambda percent, operation: None,
                                      required_pair=required_pair)
        except Exception as exc:
            precheck_error = exc
        finally:
            approved_manifest.reset(token)
        if precheck is not None:
            reason = _pair_ineligibility(precheck, required_pair)
            if reason:
                with factory() as db:
                    audit(db, user.id, "recovery_execution.refused", selection_id,
                          {"adapter": adapter_name,
                           "required_pair": required_pair,
                           "reason": reason})
                    db.commit()
                raise HTTPException(409, reason + "; no execution was created")
    started = time.time()
    with factory() as db:
        record = RecoveryExecution(selection_id=selection_id, adapter=adapter_name,
                                   status="evaluating", progress=0,
                                   current_operation="launch",
                                   started_at=started, created_by=user.id)
        db.add(record)
        db.flush()
        execution_id = record.id
        db.commit()
    if adapter_name == "postgres":
        from .lab.postgres_adapter import docker_available
        if not docker_available():
            return _finish(factory, execution_id, if_status="evaluating",
                           status="unsupported",
                           progress=100, current_operation="unsupported",
                           error=_postgres_unavailable_reason())[0]
    from .lab.postgres_adapter import PostgresUnsupported
    from .lab.software import approved_manifest
    token = approved_manifest.set(_approved_manifest_digest(factory))
    try:
        if precheck is not None:
            # The probe already ran before the row was created; reuse its
            # result instead of running the lab work a second time.
            result = precheck
        elif precheck_error is not None:
            # The probe already ran and failed; record the failure
            # without running it again.
            raise precheck_error
        else:
            result = _evaluate_only(adapter_name,
                                    _progress_writer(factory, execution_id),
                                    required_pair=(binding["required_pair"]
                                                  if adapter_name == "sqlite" else None))
    except PostgresUnsupported as exc:
        return _finish(factory, execution_id, if_status="evaluating",
                       status="unsupported",
                       progress=100, current_operation="unsupported",
                       error=str(exc))[0]
    except _RestoreCancelled:
        # Task R02: the owner cancelled while the evaluation was
        # running. The cancel request already set the status to
        # "cancelled"; the guarded finish is a no-op, so no evaluation
        # result is published into the cancelled execution.
        return _finish(factory, execution_id, if_status="evaluating",
                       status="cancelled", current_operation="cancelled",
                       error="cancelled by the owner while the evaluation "
                             "was running")[0]
    except Exception as exc:
        return _finish(factory, execution_id, if_status="evaluating",
                       status="failed",
                       progress=100, current_operation="failed",
                       error="%s: %s" % (type(exc).__name__, str(exc)[:1000]))[0]
    finally:
        approved_manifest.reset(token)
    # Task A2B: the predicted point is the bound selection (the approved
    # pair when one is named), not the unconstrained assessment's pick.
    selected = result.get("selected") or {}
    data_loss = {"predicted_rto_ms": result["predicted_rto_ms"],
                 "predicted_rows_lost": result["predicted_rows_lost"],
                 "rpo_scope": result["rpo_scope"],
                 "selected_point": selected.get("point"),
                 "selected_release": selected.get("release")}
    # Task R02: the evaluation is recorded only if the execution is
    # still evaluating — a concurrent cancel must not have its result
    # published into it. The audit follows a landed outcome only.
    view, wrote = _finish(factory, execution_id, if_status="evaluating",
                          progress=100, current_operation="evaluated",
                          data_loss=data_loss, detail={"evaluation": result})
    if wrote:
        with factory() as db:
            audit(db, user.id, "recovery_execution.evaluated", execution_id,
                  {"selection_id": selection_id, "adapter": adapter_name,
                   "predicted_rto_ms": result["predicted_rto_ms"]})
            db.commit()
    return view


@router.post("/api/recovery-selections/{selection_id}/executions/{execution_id}/approve")
def approve_execution(selection_id: str, execution_id: str, request: Request,
                      user=Depends(auth.require_owner)):
    """Approve an execution (Approve): the owner explicitly authorises
    this execution to restore. It does not approve the selection itself
    and it does not start the restore."""
    factory = _factory(request)
    _get_selection(factory, selection_id)
    with factory() as db:
        record = db.get(RecoveryExecution, execution_id)
        if not record or record.selection_id != selection_id:
            raise HTTPException(404, "Recovery execution not found")
        if record.status != "evaluating":
            raise HTTPException(409, "Only an evaluating execution can be approved")
        record.status = "approved"
        record.approved_by = user.id
        record.approved_at = time.time()
        audit(db, user.id, "recovery_execution.approved", record.id,
              {"selection_id": selection_id})
        db.commit()
        return execution_view(record, with_detail=True)


@router.post("/api/recovery-selections/{selection_id}/executions/{execution_id}/restore")
def restore_execution(selection_id: str, execution_id: str, request: Request,
                      body: dict | None = Body(None),
                      user=Depends(auth.require_owner)):
    """Restore (Restore): execute the real restore through the lab
    adapter against a disposable lab resource only. Owner-only, and
    requires BOTH the execution and the selection to be approved.
    Postgres uses the docker backend; where Docker is absent the
    execution is recorded ``unsupported``, never substituted. The
    restore runs the lab bundle (baseline control + protected run) and
    the execution's outcome is the protected run's; the baseline is
    preserved in the stored bundle as evidence."""
    from .lab.interface import SCENARIOS
    factory = _factory(request)
    selection = _get_selection(factory, selection_id)
    scenario = (body or {}).get("scenario", "data_deletion")
    if scenario not in SCENARIOS:
        raise HTTPException(422, "Unknown lab scenario")
    with factory() as db:
        record = db.get(RecoveryExecution, execution_id)
        if not record or record.selection_id != selection_id:
            raise HTTPException(404, "Recovery execution not found")
        if record.status != "approved":
            raise HTTPException(409, "Only an approved execution can restore; evaluate and approve it first")
        if selection.status != "approved":
            raise HTTPException(409, "The selection itself must be approved before restore")
        # Task A2B: re-validate the alternative against its source
        # before the execution is marked running — a selection that no
        # longer names an executable alternative is refused here.
        binding = _resolve_binding(factory, selection)
        # Task R01: revalidate the approval itself immediately before
        # restoration — the evidence, assessment, contract or policy
        # the approval blessed may have changed since. A stale
        # selection is flipped back to "selected" (so only a fresh
        # approval can restore it), the reasons are audited, and the
        # restore is refused with 409 before anything runs: the
        # execution stays "approved" and no lab resource is touched.
        stale_reasons = check_selection_stale(factory, selection)
        if stale_reasons:
            with factory() as db:
                stale_row = db.get(RecoverySelection, selection.id)
                stale_row.status = "selected"
                stale_row.approved_by = None
                stale_row.approved_at = None
                audit(db, user.id, "recovery_selection.stale", selection.id,
                      {"reasons": stale_reasons, "execution_id": execution_id})
                db.commit()
            raise HTTPException(409, "This selection is stale; fresh approval is required: "
                                     + "; ".join(stale_reasons))
        # Item 10: re-check the required pair against the live assessment
        # before anything runs. Eligibility can change between evaluate
        # and restore — the advisory store and pins are re-read live, and
        # the staleness check above does not cover them for lab
        # selections — and the old code only found out inside the lab
        # bundle, after the baseline control had run. A pair that is no
        # longer eligible is refused here with 409 + an audit row, the
        # selection is flipped back to "selected" (only a fresh approval
        # can restore it, as with staleness), the execution stays
        # "approved", and no lab resource is touched. A probe failure is
        # not a refusal: the restore proceeds and the failure surfaces
        # through the existing path.
        required_pair = (binding["required_pair"]
                         if record.adapter == "sqlite" else None)
        if required_pair is not None:
            from .lab.software import approved_manifest
            token = approved_manifest.set(_approved_manifest_digest(factory))
            try:
                recheck = _evaluate_only(record.adapter,
                                         lambda percent, operation: None,
                                         required_pair=required_pair)
            except Exception:
                recheck = None
            finally:
                approved_manifest.reset(token)
            if recheck is not None:
                reason = _pair_ineligibility(recheck, required_pair)
                if reason:
                    stale_row = db.get(RecoverySelection, selection.id)
                    stale_row.status = "selected"
                    stale_row.approved_by = None
                    stale_row.approved_at = None
                    audit(db, user.id, "recovery_execution.refused", execution_id,
                          {"selection_id": selection_id,
                           "adapter": record.adapter,
                           "required_pair": required_pair,
                           "reason": reason,
                           "selection_flipped_to": "selected"})
                    db.commit()
                    raise HTTPException(409, reason + "; fresh approval is required")
        adapter_name = record.adapter
        record.status = "running"
        record.progress = 0
        record.current_operation = "launch"
        record.started_at = time.time()
        record.finished_at = None
        record.duration_ms = None
        db.commit()
    if adapter_name == "postgres":
        from .lab.postgres_adapter import docker_available
        if not docker_available():
            with factory() as db:
                audit(db, user.id, "recovery_execution.unsupported", execution_id,
                      {"selection_id": selection_id, "adapter": adapter_name})
                db.commit()
            return _finish(factory, execution_id, if_status="running",
                           status="unsupported",
                           progress=100, current_operation="unsupported",
                           error=_postgres_unavailable_reason())[0]
    from .lab.postgres_adapter import PostgresUnsupported
    from .lab.software import approved_manifest
    from .lab.workflow import run_lab
    token = approved_manifest.set(_approved_manifest_digest(factory))
    try:
        # Task A2B: pair binding is enforced only on the SQLite adapter,
        # which is the one with release@point recovery points. On
        # Postgres the alternative was still validated against its
        # source above; the binding record below says so plainly.
        bundle = run_lab(True, progress=_progress_writer(factory, execution_id),
                         adapter=adapter_name,
                         backend="docker" if adapter_name == "postgres" else None,
                         scenario=scenario,
                         binding=binding if adapter_name == "sqlite" else None)
    except PostgresUnsupported as exc:
        return _finish(factory, execution_id, if_status="running",
                       status="unsupported",
                       progress=100, current_operation="unsupported",
                       error=str(exc))[0]
    except _RestoreCancelled:
        # Task R02: the owner cancelled while the restore was running.
        # The lab run aborted at the next checkpoint (the adapter's
        # __exit__ removed the disposable temp dir); the execution is
        # recorded cancelled with no lab report, and the cancellation
        # is audited only if this finish landed.
        view, wrote = _finish(factory, execution_id, if_status="running",
                              status="cancelled", current_operation="cancelled",
                              error="cancelled by the owner while the restore "
                                    "was running")
        if wrote:
            with factory() as db:
                audit(db, user.id, "recovery_execution.cancelled", execution_id,
                      {"selection_id": selection_id})
                db.commit()
        return view
    except Exception as exc:
        return _finish(factory, execution_id, if_status="running",
                       status="failed",
                       progress=100, current_operation="failed",
                       error="%s: %s" % (type(exc).__name__, str(exc)[:1000]))[0]
    finally:
        approved_manifest.reset(token)
    report = bundle["report"]
    # The bundle runs the baseline control first and the protected
    # (read-only backup) run last; the execution's outcome is the
    # protected run's — the configuration in which recovery is expected.
    # The baseline run is preserved in the stored bundle as evidence.
    run = (report.get("runs") or [{}])[-1]
    outcome = run.get("outcome")
    status = {"recovered": "succeeded", "recovery_failed": "failed",
              "deadline_exceeded": "failed", "blocked": "blocked",
              "unsupported": "unsupported"}.get(outcome, "failed")
    seconds = run.get("measured_recovery_seconds")
    if seconds is None:
        seconds = run.get("measured_attempt_seconds") or 0
    lost = sorted(run.get("lost_order_ids") or [])
    with factory() as db:
        row = db.get(RecoveryExecution, execution_id)
        data_loss = dict(row.data_loss or {})
        data_loss.update({"measured_duration_ms": int(seconds * 1000),
                          "measured_rows_lost": len(lost),
                          "lost_order_ids": lost,
                          "bytes_lost": None,
                          "bytes_note": ("The lab measures lost rows, not "
                                         "bytes; no byte count is claimed."),
                          "rpo_measured_rows": len(lost),
                          "rpo_scope": run.get("rpo_scope")})
        binding_record = _binding_record(binding, run, adapter_name)
        detail = {"lab_report": report,
                  "lab_bundle_sha256": bundle.get("sha256"),
                  "lab_independent_check": bundle.get("independent_check"),
                  "scenario": scenario,
                  # Task A2B: what was approved vs what actually ran.
                  # For SQLite the executed pair comes from the protected
                  # run's binding record; for Postgres the pair binding
                  # does not apply and the record says so.
                  "binding": binding_record}
        error = run.get("restore_error")
        if outcome == "blocked":
            error = "blocked: %s" % (run.get("blocked_reason") or "restore refused by a gate")
        elif outcome == "deadline_exceeded":
            # Task A2: a deadline trip returns a bundle, it does not
            # raise, so without this the execution would record "failed"
            # with no reason. An interrupted run must name its
            # interruption — it never publishes a success, and the
            # evidence must say why it stopped.
            error = ("deadline_exceeded: the lab deadline tripped before the "
                     "restore completed; no success is claimed")
        # Task R02: the bundle is recorded only if the execution is
        # still running — a concurrent cancel (or the startup
        # reconciliation) must not have its outcome published into it.
        # The audit follows a landed outcome only.
        view, wrote = _finish(factory, execution_id, if_status="running",
                              status=status, progress=100,
                              current_operation=outcome or status,
                              data_loss=data_loss, detail=detail, error=error)
        if wrote:
            with factory() as db:
                audit(db, user.id, "recovery_execution.restored", execution_id,
                      {"selection_id": selection_id, "adapter": adapter_name,
                       "outcome": outcome, "status": status,
                       "executed_point": binding_record.get("executed_point"),
                       "fallback_used": binding_record.get("fallback_used")})
                db.commit()
        return view


@router.post("/api/recovery-selections/{selection_id}/executions/{execution_id}/cancel")
def cancel_execution(selection_id: str, execution_id: str, request: Request,
                     user=Depends(auth.require_owner)):
    """Cancel (Cancel): owner-only. An evaluating or approved execution
    is cancelled at once. A running restore is cancelled
    cooperatively: the request records ``cancel_requested`` in the
    execution's detail (202) and the restore aborts at its next
    checkpoint, so the run stops safely and publishes no success.
    Terminal executions cannot be cancelled."""
    factory = _factory(request)
    _get_selection(factory, selection_id)
    with factory() as db:
        record = db.get(RecoveryExecution, execution_id)
        if not record or record.selection_id != selection_id:
            raise HTTPException(404, "Recovery execution not found")
        if record.status == "running":
            detail = dict(record.detail or {})
            if detail.get("cancel_requested"):
                # A repeat request while the restore is still stopping:
                # idempotent — no second audit row, still 202.
                return JSONResponse(
                    status_code=202,
                    content=execution_view(record, with_detail=True))
            detail["cancel_requested"] = True
            detail["cancel_requested_at"] = time.time()
            detail["cancel_requested_by"] = user.id
            record.detail = detail
            audit(db, user.id, "recovery_execution.cancel_requested", record.id,
                  {"selection_id": selection_id})
            db.commit()
            return JSONResponse(
                status_code=202,
                content=execution_view(record, with_detail=True))
        if record.status not in ("evaluating", "approved"):
            raise HTTPException(409, "Only an evaluating or approved execution can be cancelled")
        record.status = "cancelled"
        record.finished_at = time.time()
        if record.started_at:
            record.duration_ms = int((record.finished_at - record.started_at) * 1000)
        # Task R02: record the request in the detail too — an evaluation
        # in flight reads this flag at its next progress call and aborts
        # early instead of running to completion (the guarded finish
        # would still block its publish, but the run should stop).
        detail = dict(record.detail or {})
        detail["cancel_requested"] = True
        detail["cancel_requested_at"] = time.time()
        detail["cancel_requested_by"] = user.id
        record.detail = detail
        audit(db, user.id, "recovery_execution.cancelled", record.id,
              {"selection_id": selection_id})
        db.commit()
        return execution_view(record, with_detail=True)


def reconcile_interrupted_executions(factory) -> int:
    """Task R02: reconcile executions left ``running`` by a process
    that died mid-restore (worker interruption + restart).

    Restores run synchronously in-request in this process, so at
    startup none can be running: any ``running`` row belongs to a dead
    process. Each is marked ``failed`` with an interruption error —
    never a success — and audited as ``recovery_execution.interrupted``.
    Returns the number reconciled.

    Limitation: with several app workers, a second worker starting
    while another is mid-restore would reconcile the live one. This
    deployment runs a single process; a heartbeat/lease is the
    follow-up if that ever changes."""
    count = 0
    with factory() as db:
        rows = db.scalars(select(RecoveryExecution).where(
            RecoveryExecution.status == "running")).all()
        for row in rows:
            row.status = "failed"
            row.current_operation = "interrupted"
            row.finished_at = time.time()
            if row.started_at:
                row.duration_ms = int((row.finished_at - row.started_at) * 1000)
            row.error = ("interrupted: the process stopped while the restore "
                         "was running; no success is claimed")
            audit(db, "system", "recovery_execution.interrupted", row.id,
                  {"selection_id": row.selection_id})
            count += 1
        db.commit()
    return count


@router.post("/api/recovery-selections/{selection_id}/executions/{execution_id}/validate")
def validate_execution(selection_id: str, execution_id: str, request: Request,
                       user=Depends(auth.require_user)):
    """Validate (Validate): independent business validation AFTER
    execution — replay the recorded lab bundle (lab/checker.py) and
    re-run the business contract over the recorded rows
    (lab/validation.py). Recorded separately in ``validation``; the
    execution's own outcome is never rewritten."""
    factory = _factory(request)
    _get_selection(factory, selection_id)
    with factory() as db:
        record = db.get(RecoveryExecution, execution_id)
        if not record or record.selection_id != selection_id:
            raise HTTPException(404, "Recovery execution not found")
        if record.status != "succeeded":
            raise HTTPException(409, "Only a succeeded execution can be validated")
        if not (record.detail or {}).get("lab_report"):
            raise HTTPException(409, "This execution recorded no lab evidence to validate")
        validation = _independent_validation(record)
        record.validation = validation
        audit(db, user.id, "recovery_execution.validated", record.id,
              {"selection_id": selection_id, "passed": validation["passed"]})
        db.commit()
        return execution_view(record, with_detail=True)


@router.get("/api/recovery-selections/{selection_id}/executions/{execution_id}/export")
def export_execution(selection_id: str, execution_id: str, request: Request,
                     user=Depends(auth.require_user)):
    """Export (Export): the execution record + its lab evidence as JSON."""
    factory = _factory(request)
    record = _get_execution(factory, selection_id, execution_id)
    payload = execution_view(record, with_detail=True)
    return JSONResponse(payload, headers={
        "Content-Disposition":
            'attachment; filename="recovery-execution-%s.json"' % record.id})
