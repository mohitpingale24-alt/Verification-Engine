"""Repeat saved checks against newer observations from the same source."""
import json

from sqlalchemy import func, select

from .database import Analysis, CollectionRun, Job, RecoveryContract, audit


def queue_drift_rechecks(db, run, inventory_id, assessment_ids, actor_id):
    """Called inside the collection transaction after queue admission is locked."""
    for assessment_id in assessment_ids:
        audit(db, actor_id, "assessment.evidence.changed", assessment_id,
              {"collection_id": run.id, "source_id": run.source_id, "inventory_id": inventory_id})
    if not assessment_ids or not inventory_id:
        return []
    snapshots = select(CollectionRun.inventory_id).where(CollectionRun.source_id == run.source_id)
    prior = db.execute(select(Job, Analysis, RecoveryContract)
        .join(Analysis, Job.result_id == Analysis.id)
        .join(RecoveryContract, Analysis.contract_id == RecoveryContract.id)
        .where(Analysis.id.in_(assessment_ids), Analysis.snapshot_id.in_(snapshots),
               RecoveryContract.snapshot_id.in_(snapshots), Analysis.contract_version == RecoveryContract.version,
               Job.status == "succeeded", Job.kind.in_(("analysis", "recoverability")))
        .order_by(Analysis.created_at.desc(), Analysis.id.desc()))
    available = 50 - db.scalar(select(func.count()).select_from(Job).where(Job.status.in_(("queued", "running"))))
    seen = set()
    checks = []
    for old_job, assessment, contract in prior:
        params = dict(old_job.params)
        key = (contract.id, old_job.kind, json.dumps(params.get("bounds", {}), sort_keys=True),
               params.get("harden", False))
        if key in seen:
            continue
        seen.add(key)
        item = {"previous_assessment_id": assessment.id, "contract_id": contract.id,
                "inventory_id": inventory_id}
        if available > 0:
            params.update(snapshot_id=inventory_id, drift_collection_id=run.id,
                          previous_assessment_id=assessment.id)
            job = Job(kind=old_job.kind, params=params, created_by=actor_id)
            db.add(job)
            db.flush()
            item["job_id"] = job.id
            available -= 1
            audit(db, actor_id, "assessment.recheck.queued", job.id, item.copy())
        else:
            item["reason"] = "queue_full"
        checks.append(item)
    return checks
