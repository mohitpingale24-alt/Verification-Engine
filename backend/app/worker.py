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
from .database import Analysis, Inventory, Job, audit, make_database, migrate_database
from .schemas import InventoryPayload
from .secrets import unseal

logger = logging.getLogger("cloudsentinel.worker")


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
        if kind == "analysis":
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
            if job.status != "running" or job.worker_id != self.identity:
                raise Cancelled()
            job.progress = max(job.progress, min(99, max(0, int(progress))))
            job.message = str(message)[:500]
            job.lease_until = time.time() + 60
            db.commit()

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
            elif kind == "evidence_review":
                self._progress(job_id, 15, "Reviewing the captured evidence source and original assessment")
                record = execute_monitor_review(params, checked_at=evidence_monitor_time())
                self._progress(job_id, 90, "Saving the independent evidence review")
            else:
                with self.session_factory() as db:
                    inventory = db.get(Inventory, params["snapshot_id"])
                    if not inventory:
                        raise RuntimeError("The inventory for this job is no longer available")
                    snapshot = inventory.payload
                self._progress(job_id, 15, "Checking recovery dependencies and current authority")
                if kind not in ("analysis", "hardening"):
                    raise RuntimeError("Unsupported job type")
                result = self._analyze(job_id, kind, snapshot, params)
                self._progress(job_id, 90, "Saving findings and verification evidence")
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
                db.add(record)
                db.flush()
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
                db.commit()
        except Cancelled:
            with self.session_factory() as db:
                job = db.get(Job, job_id)
                if job and job.worker_id == self.identity and job.status == "running":
                    job.status, job.message, job.finished_at = "cancelled", "Cancelled", time.time()
                    job.lease_until = None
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
                    complete_monitor_run(db, job, status="failed")
                    audit(db, job.created_by, "job.failed", job.id, {"category": category})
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
