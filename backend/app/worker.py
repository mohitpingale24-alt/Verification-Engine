"""Durable database job claims, leases, cancellation, and evidence persistence."""
from __future__ import annotations

import logging
import multiprocessing
import secrets
import threading
import time
from datetime import datetime, timezone

from sqlalchemy import select, update

from .config import Settings
from .database import (LabRun, Analysis, Inventory, Job, RecoveryContract, SbomScan, audit,
                       make_database, migrate_database)
from .gaps_notify import notify, notify_lab_outcome
from .schemas import InventoryPayload
from .secrets import unseal

logger = logging.getLogger("cloudsentinel.worker")

# O4 — orphan-scan grace period (seconds). A scan row is committed
# before its job is created (POST /api/sbom-scans: scan commit, then
# save_job in a second session), so a scan is briefly jobless by
# construction. One lease length (60s) is far beyond that sub-second
# window and matches the job-lease horizon the expired sweep above
# already uses.
ORPHAN_SCAN_GRACE_SECONDS = 60


def evidence_monitor_time():
    """Execution time is independent of the earlier scheduling reservation."""
    return datetime.now(timezone.utc)


class Cancelled(Exception):
    pass


class CloudAccessDisabled(Exception):
    pass


class CloudCostPolicyChanged(Exception):
    pass


def _analysis_entry(connection, kind, snapshot, params):
    """Each solver job gets its own process and Z3 context."""
    try:
        from .engine import analyze_inventory, synthesize_hardening
        if kind == "recoverability":
            from .engine.recoverability import verify_recoverability
            result = verify_recoverability(snapshot, params["contract"], params["bounds"],
                                           harden=bool(params.get("harden")))
        elif kind == "analysis":
            result = analyze_inventory(snapshot, params["contract"], params["bounds"])
            envelope = result.get("strategy", {}).get("timed_model", {}).get("strategy_certificate", {})
            if envelope.get("status") == "available":
                from backend.validation.certificates import verify_strategy_certificate
                envelope["verification"] = verify_strategy_certificate(
                    envelope["certificate"], snapshot, params["contract"], params["bounds"],
                    timeout_seconds=2.0, max_states=20000)
        else:
            result = synthesize_hardening(snapshot, params["contract"], params["bounds"],
                                         controls=params.get("controls"), weights=params.get("weights"))
        connection.send((True, result))
    except Exception as exc:
        connection.send((False, type(exc).__name__))
    finally:
        connection.close()


def persist_hardening_recommendations(db, analysis, result: dict) -> int:
    """Persist selected hardening controls as real rows (Step 2a / P2).

    Called by the worker after an Analysis row is flushed. Only the
    controls the engine actually selected are stored; an empty or
    missing selection stores nothing. Idempotent per (analysis, control).
    """
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    from sqlalchemy.dialects.sqlite import insert as sqlite_insert

    from .database import HardeningRecommendation
    hardening = (result or {}).get("hardening") or {}
    selected = hardening.get("selected_controls") or []
    if not isinstance(selected, list):
        return 0
    dialect = db.bind.dialect.name if db.bind is not None else "sqlite"
    insert = (pg_insert if dialect == "postgresql" else sqlite_insert)(
        HardeningRecommendation.__table__)
    count = 0
    for control in selected:
        if isinstance(control, dict):
            control_id, cost = control.get("id"), control.get("cost")
        else:
            control_id, cost = str(control), None
        if not control_id:
            continue
        try:
            cost_value = float(cost) if cost is not None else None
        except (TypeError, ValueError):
            cost_value = None
        db.execute(insert.values(
            analysis_id=analysis.id, control_id=str(control_id), cost=cost_value,
            status="proposed", detail={}, created_at=time.time()).on_conflict_do_nothing(
            index_elements=["analysis_id", "control_id"]))
        count += 1
    return count


def write_analysis_edges(db, analysis, user_id: str) -> None:
    """Step 2a (P1) — producer analysis_completion: ASSESSES analysis ->
    contract, EVIDENCES snapshot -> analysis, SUPERSEDES analysis ->
    previous analysis of the same contract. Best-effort within the
    worker's completion transaction: a writer rejection must not lose
    the analysis row, so failures are audited, not raised.
    """
    from .database import Analysis as AnalysisModel
    from .relationships import RelationshipError, write_relationships
    try:
        edges = [
            {"source_type": "ANALYSIS", "source_id": analysis.id,
             "rel_type": "ASSESSES", "target_type": "CONTRACT",
             "target_id": analysis.contract_id},
            {"source_type": "INVENTORY", "source_id": analysis.snapshot_id,
             "rel_type": "EVIDENCES", "target_type": "ANALYSIS",
             "target_id": analysis.id},
        ]
        previous = db.scalars(select(AnalysisModel).where(
            AnalysisModel.contract_id == analysis.contract_id,
            AnalysisModel.id != analysis.id).order_by(
            AnalysisModel.created_at.desc(), AnalysisModel.id.desc()).limit(1)).first()
        if previous is not None:
            edges.append({"source_type": "ANALYSIS", "source_id": analysis.id,
                          "rel_type": "SUPERSEDES", "target_type": "ANALYSIS",
                          "target_id": previous.id})
        write_relationships(db, producer="analysis_completion",
                            producer_ref=analysis.id, evidence_id=analysis.id,
                            evidence_kind="analysis", edges=edges, actor=user_id)
    except RelationshipError as exc:
        audit(db, user_id, "relationship.analysis_edges_failed", analysis.id,
              {"error": str(exc)[:200]})


class Worker:
    def __init__(self, session_factory, settings: Settings):
        self.session_factory = session_factory
        self.settings = settings
        self.identity = "worker-" + secrets.token_hex(8)
        self.stopping = threading.Event()
        self.thread: threading.Thread | None = None

    def start(self):
        self.thread = threading.Thread(target=self.loop, name="cloudsentinel-jobs", daemon=True)
        self.thread.start()

    def stop(self):
        self.stopping.set()
        if self.thread:
            self.thread.join(timeout=3)

    def _progress(self, job_id: str, progress: int, message: str):
        with self.session_factory() as db:
            job = db.get(Job, job_id)
            if not job or job.cancel_requested or self.stopping.is_set():
                raise Cancelled()
            # gaps-retry late-publication guard: a retry whose parent job
            # was cancelled after the retry was queued must not run or
            # publish results. Same cooperative-cancel mechanism as the
            # job's own cancel_requested flag, checked here so a
            # mid-run cancellation stops the run promptly.
            from .gaps_retry import retry_parent_cancelled
            if retry_parent_cancelled(db, job):
                raise Cancelled()
            if job.status != "running" or job.worker_id != self.identity:
                raise Cancelled()
            job.progress = max(job.progress, min(99, max(0, int(progress))))
            job.message = str(message)[:500]
            job.lease_until = time.time() + 60
            db.commit()

    def _should_cancel(self, job_id: str):
        """Throttled cancel check for long discovery/scan stretches between
        progress checkpoints; safe to call frequently from walk loops."""
        state = {"checked_at": 0.0, "cancelled": False}

        def check():
            now = time.monotonic()
            if now - state["checked_at"] < 0.2:
                return state["cancelled"]
            state["checked_at"] = now
            try:
                with self.session_factory() as db:
                    job = db.get(Job, job_id)
                    state["cancelled"] = job is None or bool(job.cancel_requested) \
                        or job.status != "running" or self.stopping.is_set()
            except Exception:
                state["cancelled"] = False
            return state["cancelled"]

        return check

    def _heartbeat(self, job_id: str, done: threading.Event):
        while not done.wait(10):
            with self.session_factory() as db:
                db.execute(update(Job).where(Job.id == job_id, Job.worker_id == self.identity,
                                             Job.status == "running").values(lease_until=time.time() + 60))
                db.commit()

    def claim(self) -> str | None:
        with self.session_factory() as db:
            expired = db.execute(update(Job).where(Job.status == "running", Job.lease_until < time.time()).values(
                status="failed", finished_at=time.time(), lease_until=None,
                message="Worker stopped before the job completed",
                error="The job was interrupted. Start a new job to obtain a complete result."
            ).returning(Job.id, Job.created_by)).all()
            for expired_id, actor_id in expired:
                from .evidence_monitoring import complete_monitor_run
                complete_monitor_run(db, db.get(Job, expired_id), status="failed")
                audit(db, actor_id, "job.interrupted", expired_id)
                # Final-gaps (worker C): an interrupted job is a failed
                # job — notify alongside the audit row, once per job.
                notify(db, kind="job_failed", title="Job interrupted",
                       body=("A running job was interrupted when its worker "
                             "lease expired. Start a new job to obtain a "
                             "complete result."),
                       link="#/assessments?tab=jobs", record_id=expired_id,
                       dedupe_key=f"job_failed:{expired_id}", user_id=actor_id)
                from .database import finish_collection_job
                finish_collection_job(db, db.get(Job, expired_id), "failed")
            # O4 — orphan-scan reaper. The expired-lease sweep above
            # reconciles a scan whose job died mid-run, but only while
            # the job row is still "running". A scan can also be left
            # "queued" with NO live job at all: its job went terminal
            # without the scan being marked (e.g. the DB died between
            # the job-failed write and the scan-failed write, so
            # _fail_scan could not persist), its job was never created
            # (scan commit, then save_job in a second session — a 429
            # queue-full there leaves a jobless scan), or the scan was
            # driven outside the worker. Such a scan can never run and
            # would sit queued forever. Reconcile it here, in the same
            # claim transaction: a queued scan older than the grace
            # period with no queued/running sbom_scan job referencing
            # it is failed with an honest error. The grace period
            # covers the sub-second scan-then-job creation window, so a
            # scan created moments ago is never touched; a scan with a
            # queued or running job is never touched either. This runs
            # on every claim cycle, including worker startup, so
            # reconciliation after a DB recovery needs no operator step
            # — only a live DB and a running worker.
            live_scan_ids = {
                (job.params or {}).get("scan_id")
                for job in db.scalars(select(Job).where(
                    Job.kind == "sbom_scan",
                    Job.status.in_(("queued", "running")))).all()
            }
            orphans = db.scalars(select(SbomScan).where(
                SbomScan.status == "queued",
                SbomScan.created_at < time.time() - ORPHAN_SCAN_GRACE_SECONDS
            ).order_by(SbomScan.created_at).limit(100)).all()
            for scan in orphans:
                if scan.id in live_scan_ids:
                    continue
                scan.status = "failed"
                scan.finished_at = time.time()
                scan.error = ("SBOM scan has no live job; it can no longer run. "
                              "Re-run the scan to obtain a result.")
                audit(db, scan.created_by, "sbom_scan.orphaned", scan.id,
                      {"error": scan.error})
            db.commit()
            candidate = db.scalar(select(Job.id).where(Job.status == "queued").order_by(Job.created_at).limit(1))
            if not candidate:
                return None
            claim = db.execute(update(Job).where(Job.id == candidate, Job.status == "queued").values(
                status="running", started_at=time.time(), worker_id=self.identity,
                lease_until=time.time() + 60, message="Starting job", progress=1))
            db.commit()
            return candidate if claim.rowcount == 1 else None

    def _analyze(self, job_id, kind, snapshot, params):
        context = multiprocessing.get_context("spawn")
        receiving, sending = context.Pipe(duplex=False)
        process = context.Process(target=_analysis_entry, args=(sending, kind, snapshot, params), daemon=True)
        process.start()
        sending.close()
        deadline = time.monotonic() + params["bounds"]["timeout_seconds"] + 5
        try:
            while not receiving.poll(0.5):
                self._progress(job_id, 20, "Exploring bounded recovery and containment states")
                if time.monotonic() >= deadline:
                    if kind == "recoverability":
                        return {"version": "2.0.0", "verdict": "unknown",
                                "label": "Unknown: the check did not complete",
                                "plans": [], "killing_sets": [], "minimum_killing_set": None,
                                "witness": None, "unkillable_plan": None,
                                "exploration": {"attack_states": 0, "exhausted": False},
                                "bounds": params["bounds"],
                                "hardening": {"status": "unknown", "selected_controls": [], "total_cost": 0.0},
                                "unknown_reasons": ["Worker time limit; no completed verification"],
                                "mode_a": {"status": None, "agreement": None},
                                "live_cloud_verified": False}
                    return {"status": "unknown", "summary": {"message": "Analysis reached its time limit"},
                            "bounds": params["bounds"], "coverage": [{"component": "analysis", "status": "unknown", "details": "Worker time limit"}],
                            "findings": [], "recovery_plans": [], "attack_sequences": [],
                            "strategy": {"status": "unknown"}, "hardening": None,
                            "evidence": {"reason": "Worker time limit; no completed verification"}}
                if not process.is_alive():
                    raise RuntimeError("Analysis process stopped")
            success, result = receiving.recv()
            if not success:
                raise RuntimeError("Analysis process failed")
            return result
        finally:
            receiving.close()
            if process.is_alive():
                process.terminate()
            process.join(timeout=2)
            if process.is_alive():
                process.kill()
                process.join(timeout=1)

    def run_once(self) -> bool:
        if self.stopping.is_set():
            return False
        from .evidence_monitoring import queue_due_monitors, execute_monitor_review, complete_monitor_run
        queue_due_monitors(self.session_factory, now=evidence_monitor_time().timestamp())
        from .data_collection.service import queue_due_collections
        queue_due_collections(self.session_factory, now=evidence_monitor_time().timestamp())
        job_id = self.claim()
        if not job_id:
            return False
        done = threading.Event()
        heartbeat = threading.Thread(target=self._heartbeat, args=(job_id, done), daemon=True)
        heartbeat.start()
        try:
            with self.session_factory() as db:
                job = db.get(Job, job_id)
                params, kind, user = job.params, job.kind, job.created_by
            self._progress(job_id, 3, "Reading job inputs")
            if kind == "scan":
                if not self.settings.cloud_access_enabled:
                    raise CloudAccessDisabled()
                from .aws_cost_guard import policy_status
                saved_policy = params.get("cloud_cost_policy")
                if "cloud_cost_policy" in params and (
                    not isinstance(saved_policy, dict) or saved_policy.get("id") != policy_status()["id"]
                ):
                    raise CloudCostPolicyChanged()
                from .aws_collector import collect_inventory
                external = unseal(params["external_id_sealed"], self.settings.secret) if params.get("external_id_sealed") else None
                payload = collect_inventory(params.get("profile"), params["regions"], params.get("role_arn"), external,
                                            progress=lambda p, message: self._progress(job_id, p, message))
                payload = InventoryPayload.model_validate(payload).model_dump(mode="json")
                record = Inventory(name=f"AWS {payload['account_id']} · {', '.join(payload['regions'])}",
                                   account_id=payload["account_id"], regions=payload["regions"], source="live_aws",
                                   payload=payload, resource_count=len(payload["resources"]),
                                   gap_count=len(payload["gaps"]), created_by=user)
            elif kind == "local_lab":
                from .lab.workflow import run_lab
                if params.get("authorize_disposable_failure") is not True:
                    raise RuntimeError("Disposable exercise authorization missing")
                adapter = params.get("adapter", "sqlite")
                if adapter != "sqlite" and not (adapter == "postgres" and self.settings.local_postgres_lab):
                    raise ValueError("Unsupported local recovery adapter")
                from .lab.checker import digest
                def journal(runs):
                    report = {"schema_version": "local-lab-journal-v1", "job_id": job_id, "runs": runs}
                    partial = {"report": report, "sha256": digest(report),
                               "independent_check": {"status": "inconclusive", "scope": "Incomplete execution journal"}}
                    with self.session_factory() as db:
                        claim = db.execute(update(Job).where(Job.id == job_id, Job.worker_id == self.identity,
                            Job.status == "running").values(result_id=job_id))
                        if claim.rowcount != 1:
                            raise Cancelled()
                        db.merge(LabRun(id=job_id, status="incomplete", result=partial, created_by=user))
                        db.commit()
                journal([])
                from .lab.software import approved_manifest
                token = approved_manifest.set(params.get("approved_manifest"))
                try:
                    result = run_lab(bool(params.get("harden")), journal=journal,
                                     progress=lambda p, m: self._progress(job_id, p, m),
                                     adapter=adapter,
                                     backend="local" if adapter == "postgres" else None,
                                     scenario=params.get("scenario", "data_deletion"))
                finally:
                    approved_manifest.reset(token)
                record = LabRun(id=job_id, status=result["independent_check"]["status"], result=result, created_by=user)
            elif kind == "evidence_review":
                self._progress(job_id, 15, "Reviewing the captured evidence source and original assessment")
                record = execute_monitor_review(params, checked_at=evidence_monitor_time())
                self._progress(job_id, 90, "Saving the independent evidence review")
            elif kind == "collection":
                from .data_collection.service import run_collection
                from .database import CollectionRun
                self._progress(job_id, 10, "Collecting from the data source")
                run_id = run_collection(self.session_factory, params["source_id"], user, self.settings.secret,
                                        progress=lambda p, m: self._progress(job_id, p, m),
                                        settings=self.settings, on_cancel=self._should_cancel(job_id))
                self._progress(job_id, 90, "Saving the collection run")
                with self.session_factory() as db:
                    record = db.get(CollectionRun, run_id)
                if record is None:
                    raise RuntimeError("Collection run was removed before it could be saved")
                if record.status == "failed":
                    raise RuntimeError(record.error or "Collection failed")
            elif kind == "sbom_scan":
                from .data_collection.service import run_sbom_scan
                from .database import SbomScan
                self._progress(job_id, 10, "Scanning software components")
                scan_id = run_sbom_scan(self.session_factory, params["scan_id"], user, self.settings.secret,
                                        progress=lambda p, m: self._progress(job_id, p, m),
                                        offline=bool(params.get("offline")), settings=self.settings,
                                        on_cancel=self._should_cancel(job_id))
                self._progress(job_id, 90, "Saving the SBOM scan")
                with self.session_factory() as db:
                    record = db.get(SbomScan, scan_id)
                if record is None:
                    raise RuntimeError("SBOM scan was removed before it could be saved")
                if record.status == "failed":
                    raise RuntimeError(record.error or "SBOM scan failed")
            elif kind == "requalification":
                # Step 2a (P2): the wired requalification workflow.
                # requalify_osv_scans resets defective OSV scans and
                # invalidates their AFFECTS / CONTAINS edges.
                from .data_collection.service import requalify_osv_scans
                self._progress(job_id, 50, "Requalifying stored OSV scans")
                requalified = requalify_osv_scans(self.session_factory, user)
                record = None
                job_message = f"Requalified {len(requalified)} stored OSV scan(s)"
            elif kind == "reassessment":
                # Step 2a (P2): an authorized reassessment job. It re-runs
                # the assessment for the flagged analysis's contract by
                # queueing a fresh analysis job — it never re-queues
                # itself, so no reassessment loop can form.
                from .database import Analysis as _Analysis
                self._progress(job_id, 50, "Reassessing flagged analysis")
                with self.session_factory() as db:
                    analysis_id = params.get("analysis_id")
                    if analysis_id is None:
                        # Task R05: an orphaned legacy row — it never
                        # named an analysis, so it cannot be executed.
                        # Record the specific cause in the audit trail
                        # (the generic job.failed row does not carry
                        # it) and fail with a distinct error instead of
                        # the misleading "no longer available".
                        audit(db, user, "reassessment.orphan_failed", job_id,
                              {"advisory_id": params.get("advisory_id"),
                               "advisory_version": params.get("advisory_version")})
                        db.commit()
                        raise RuntimeError(
                            "Reassessment job has no analysis_id; cannot "
                            "execute (incomplete parameters)")
                    analysis = db.get(_Analysis, analysis_id)
                    if analysis is None:
                        raise RuntimeError("The analysis for this reassessment is no longer available")
                    contract = db.get(RecoveryContract, analysis.contract_id)
                    if contract is None:
                        raise RuntimeError("The contract for this reassessment is no longer available")
                    summary = dict(analysis.summary or {})
                    if summary.get("reassessment_needed") is not True:
                        record = None
                        job_message = "Analysis is no longer stale; nothing to reassess"
                    else:
                        # Task R05: duplicate legacy rows. Two live
                        # reassessment jobs can share one triple (both
                        # pre-date migration 0016's index, or one is an
                        # ambiguous leftover). The EARLIER row wins; a
                        # later twin stands down and records itself
                        # superseded, so one reassessment runs exactly
                        # once. "Earlier" (not "already succeeded") is
                        # deterministic when two workers claim twins
                        # concurrently. If the earlier twin later fails,
                        # the next refresh re-queues (failed never
                        # blocks), so the reassessment is delayed, not
                        # lost.
                        from .data_collection.service import _earlier_live_reassessment_twin
                        twin = _earlier_live_reassessment_twin(
                            self.session_factory, job_id, params)
                        if twin is not None:
                            audit(db, user, "reassessment.duplicate_skipped", job_id,
                                  {"analysis_id": analysis.id,
                                   "advisory_id": params.get("advisory_id"),
                                   "advisory_version": params.get("advisory_version"),
                                   "superseded_by": twin})
                            db.commit()
                            record = None
                            job_message = (f"Superseded by duplicate reassessment {twin}")
                        else:
                            from .job_admission import reserve_job_admission
                            reserve_job_admission(db)
                            new_job = Job(kind="analysis", params={
                                "contract_id": contract.id, "contract_version": contract.version,
                                "snapshot_id": contract.snapshot_id, "contract": contract.body,
                                "bounds": analysis.bounds, "reassessment_of": analysis.id,
                                "reassessment_trigger": params.get("trigger_chain", [])},
                                created_by=user)
                            db.add(new_job)
                            db.flush()
                            audit(db, user, "reassessment.analysis_queued", new_job.id,
                                  {"analysis_id": analysis.id,
                                   "advisory_id": params.get("advisory_id"),
                                   "advisory_version": params.get("advisory_version")})
                            db.commit()
                            record = None
                            job_message = f"Reassessment queued as analysis job {new_job.id}"
            elif kind == "release_rebuild":
                # Step 2a (P3): rebuild a lab release. Docker absent in
                # this VM -> the rebuild row records `unsupported`
                # (fail closed); the job itself completes normally.
                from .lab.rebuild import rebuild_release
                self._progress(job_id, 50, "Rebuilding lab release")
                rebuild_id = rebuild_release(self.session_factory, params["release_version"], user)
                record = None
                job_message = f"Release rebuild recorded as {rebuild_id}"
            else:
                with self.session_factory() as db:
                    inventory = db.get(Inventory, params["snapshot_id"])
                    if not inventory:
                        raise RuntimeError("The inventory for this job is no longer available")
                    snapshot = inventory.payload
                self._progress(job_id, 15, "Checking recovery dependencies and current authority")
                if kind not in ("analysis", "hardening", "recoverability"):
                    raise RuntimeError("Unsupported job type")
                result = self._analyze(job_id, kind, snapshot, params)
                self._progress(job_id, 90, "Saving findings and verification evidence")
                if kind == "recoverability":
                    verdict = result.get("verdict", "unknown")
                    record = Analysis(
                        contract_id=params["contract_id"], snapshot_id=params["snapshot_id"],
                        contract_version=params["contract_version"], contract_snapshot=params["contract"],
                        bounds=params["bounds"],
                        status={"violation_found": "violation"}.get(verdict, verdict), result=result,
                        summary={"mode": "2.0", "verdict": verdict, "label": result.get("label"),
                                 "finding_count": 1 if verdict == "violation_found" else 0,
                                 "violation_count": 1 if verdict == "violation_found" else 0,
                                 "analysis_complete": bool(result.get("exploration", {}).get("exhausted")),
                                 "live_cloud_verified": False},
                        coverage=[{"component": "recoverability (2.0)", "status": verdict,
                                   "details": result.get("claim_scope")}],
                        finding_count=1 if verdict == "violation_found" else 0,
                        created_by=user)
                else:
                    record = Analysis(contract_id=params["contract_id"], snapshot_id=params["snapshot_id"],
                                      contract_version=params["contract_version"], contract_snapshot=params["contract"],
                                      bounds=params["bounds"], status=result.get("status", "unknown"), result=result,
                                      summary=result.get("summary", {}), coverage=result.get("coverage", []),
                                      finding_count=len(result.get("findings", [])),
                                      created_by=user)
            self._progress(job_id, 99, "Completing job")
            with self.session_factory() as db:
                job = db.get(Job, job_id)
                if job.cancel_requested or job.status != "running" or job.worker_id != self.identity:
                    raise Cancelled()
                # gaps-retry late-publication guard (see _progress): a
                # retry whose parent job was cancelled must not publish
                # results, even if the cancellation landed after the
                # last progress checkpoint. The Cancelled handler below
                # marks the job cancelled and writes no result row.
                from .gaps_retry import retry_parent_cancelled
                if retry_parent_cancelled(db, job):
                    raise Cancelled()
                if record is None:
                    # Requalification / reassessment / release-rebuild jobs
                    # record their outcome in their own rows (scan rows,
                    # queued analysis job, rebuild row); there is no
                    # result record to attach to this job.
                    completed = db.execute(update(Job).where(Job.id == job_id, Job.status == "running",
                        Job.worker_id == self.identity, Job.cancel_requested.is_(False)).values(
                        result_id=None, status="succeeded", progress=100,
                        message=job_message if 'job_message' in dir() else "Completed",
                        finished_at=time.time(), lease_until=None))
                    if completed.rowcount != 1:
                        db.rollback()
                        raise Cancelled()
                    complete_monitor_run(db, job, status="succeeded")
                    audit(db, user, f"job.{kind}.completed", job_id, {})
                    # Final-gaps (worker C): a reassessment job finishing
                    # is a reassessment result — notify alongside the
                    # audit row, once per job.
                    if kind == "reassessment":
                        notify(db, kind="reassessment_completed",
                               title="Reassessment completed",
                               body=job_message if 'job_message' in dir() else "Completed",
                               link="#/assessments?tab=jobs", record_id=job_id,
                               dedupe_key=f"reassessment_completed:{job_id}",
                               user_id=user)
                    db.commit()
                    return True
                if kind == "local_lab":
                    record = db.merge(record)
                else:
                    db.add(record)
                db.flush()
                if kind in ("analysis", "hardening", "recoverability"):
                    # Step 2a (P1/P2): analysis edges + hardening rows,
                    # in the same transaction as the analysis row.
                    persist_hardening_recommendations(db, record, result)
                    write_analysis_edges(db, record, user)
                completed = db.execute(update(Job).where(Job.id == job_id, Job.status == "running",
                    Job.worker_id == self.identity, Job.cancel_requested.is_(False)).values(
                    result_id=record.id, status="succeeded", progress=100, message="Completed",
                    finished_at=time.time(), lease_until=None))
                if completed.rowcount != 1:
                    db.rollback()
                    raise Cancelled()
                complete_monitor_run(db, job, review_id=record.id if kind == "evidence_review" else None,
                                     status="succeeded")
                audit(db, user, f"job.{kind}.completed", job_id, {"result_id": record.id})
                # Final-gaps (worker C): a lab run whose restore failed
                # is a recovery failure, not a job failure — notify
                # alongside the audit row (no worker-A hook exists, so
                # the lab outcome is the signal; see gaps_notify).
                notify_lab_outcome(db, job_id, user, kind,
                                   result if "result" in dir() else None)
                db.commit()
        except Cancelled:
            with self.session_factory() as db:
                job = db.get(Job, job_id)
                if job and job.worker_id == self.identity and job.status == "running":
                    job.status, job.message, job.finished_at = "cancelled", "Cancelled", time.time()
                    job.lease_until = None
                    from .database import finish_collection_job
                    finish_collection_job(db, job, "cancelled")
                    complete_monitor_run(db, job, status="cancelled")
                    audit(db, job.created_by, "job.cancelled", job.id)
                    db.commit()
        except Exception as exc:
            # External SDK/config errors may contain identifiers or credential material.
            # Preserve error class and a useful sanitized category, never raw request text.
            category = type(exc).__name__
            safe = {"CloudAccessDisabled": "Free local mode blocks live AWS calls. Import an existing inventory instead.",
                    "CloudCostPolicyChanged": "The free AWS request policy changed. Queue a new collection under the current policy.",
                    "AWSCollectionError": "AWS connection unavailable. Check an existing supported static credential profile and commercial AWS region; no paid service is enabled.",
                    "AWSRequestCostBlocked": "The free AWS request policy blocked this connection. No paid or unverified-cost request is permitted.",
                    "ProfileNotFound": "AWS profile not found on the service host.",
                    "NoCredentialsError": "AWS credentials unavailable. Sign in to the selected local AWS profile.",
                    "UnauthorizedSSOTokenError": "AWS SSO session expired. Sign in to the selected AWS profile.",
                    "EndpointConnectionError": "AWS could not be reached from the service host.",
                    "ValidationError": "Collected data did not meet the inventory contract; review collector coverage.",
                    "ValueError": "The configuration could not be processed; review the connection and contract."}.get(
                        category, f"Job failed ({category}). Review configuration and service logs.")
            logger.error("Job %s failed with %s", job_id, category)
            with self.session_factory() as db:
                job = db.get(Job, job_id)
                if job and job.worker_id == self.identity and job.status == "running":
                    job.status, job.message, job.error = "failed", "Job failed", safe
                    job.finished_at, job.lease_until = time.time(), None
                    from .database import finish_collection_job
                    finish_collection_job(db, job, "failed")
                    complete_monitor_run(db, job, status="failed")
                    audit(db, job.created_by, "job.failed", job.id, {"category": category})
                    # Final-gaps (worker C): notify alongside the audit
                    # row, once per job. A failed reassessment job is
                    # reported as a reassessment failure (not also as a
                    # generic job failure) so one event is one alert.
                    # ("kind" is bound just after the job is fetched;
                    # guard the vanishingly early failure window.)
                    failed_kind = kind if "kind" in dir() else ""
                    if failed_kind == "reassessment":
                        notify(db, kind="reassessment_failed",
                               title="Reassessment failed", body=safe,
                               link="#/assessments?tab=jobs", record_id=job.id,
                               dedupe_key=f"reassessment_failed:{job.id}",
                               user_id=job.created_by)
                    else:
                        notify(db, kind="job_failed",
                               title=f"Job failed ({failed_kind or 'job'})", body=safe,
                               link="#/assessments?tab=jobs", record_id=job.id,
                               dedupe_key=f"job_failed:{job.id}",
                               user_id=job.created_by)
                    db.commit()
        finally:
            done.set()
            heartbeat.join(timeout=1)
        return True

    def loop(self):
        while not self.stopping.is_set():
            try:
                if not self.run_once():
                    self.stopping.wait(1)
            except Exception as exc:
                logger.error("Worker loop error: %s", type(exc).__name__)
                self.stopping.wait(2)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    settings = Settings.from_environment()
    engine, sessions = make_database(settings.database_url)
    if settings.auto_create_schema:
        migrate_database(settings.database_url)
    worker = Worker(sessions, settings)
    try:
        worker.loop()
    except KeyboardInterrupt:
        worker.stop()
