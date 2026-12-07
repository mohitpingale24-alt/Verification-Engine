"""Queue the bounded formal-model backstop through the durable worker."""

from __future__ import annotations

import hashlib
from pathlib import Path

from sqlalchemy import func, select

from .database import Job, P8RequalificationRun, Workspace, audit
from .job_admission import reserve_job_admission
from .requalification import frozen_inputs_sha256
from backend.validation.manifests import build_manifest
from backend.validation.refinement_scope import extended_refinement_fingerprint

JOB_KIND = "p8_requalification"
PROFILE = "formal:external_recovery_model"
PROFILE_FILE = "validation/external_recovery_model.py"
INTERVAL_SECONDS = 7 * 24 * 60 * 60


def profile_manifest():
    backend_dir = Path(__file__).resolve().parents[1]
    path = backend_dir / PROFILE_FILE
    fingerprint = extended_refinement_fingerprint(backend_dir)
    return build_manifest(
        PROFILE, "formal_property",
        dependencies={
            f"file:{PROFILE_FILE}": {
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            },
            "engine:refinement_model": {"sha256": fingerprint},
        },
        engine_fingerprint=fingerprint,
    )


def queue_due_formal_backstop(session_factory, *, now):
    """Queue when the reviewed declaration fingerprint changes or a week elapses."""
    with session_factory() as db:
        if db.get(Workspace, "primary") is None:
            return None
    manifest = profile_manifest()
    with session_factory() as db:
        reserve_job_admission(db)
        owner = db.get(Workspace, "primary")
        if owner is None:
            return None
        last = db.scalars(
            select(Job).where(Job.kind == JOB_KIND,
                              Job.params["scheduled_profile"].as_string() == PROFILE)
            .order_by(Job.created_at.desc(), Job.id.desc()).limit(1)
        ).first()
        if last and last.status in {"queued", "running"}:
            return None
        if last:
            fingerprint_unchanged = last.params.get("engine_fingerprint") == manifest["engine_fingerprint"]
            recent_state = db.scalar(select(P8RequalificationRun.state_after).where(
                P8RequalificationRun.job_id == last.id,
                P8RequalificationRun.result_id == PROFILE,
            ).order_by(P8RequalificationRun.created_at.desc(),
                       P8RequalificationRun.id.desc()).limit(1))
            accepted = last.status == "succeeded" and recent_state == "requalified"
            interval = INTERVAL_SECONDS if accepted else 3600
            if fingerprint_unchanged and now < last.created_at + interval:
                return None
        active = db.scalar(
            select(func.count()).select_from(Job)
            .where(Job.status.in_(["queued", "running"]))
        )
        if active >= 50:
            return None
        changes = [{
            "dependency_id": "engine:refinement_model",
            "family": "S6",
            "change": "changed",
        }]
        job = Job(kind=JOB_KIND, created_at=now, created_by=owner.admin_id, params={
            "scheduled_profile": PROFILE,
            "engine_fingerprint": manifest["engine_fingerprint"],
            "change_set": changes,
            "manifests": [manifest],
            "inputs_sha256": frozen_inputs_sha256(changes, [manifest]),
        })
        db.add(job)
        db.flush()
        audit(db, owner.admin_id, "p8.backstop.queued", job.id, {"profile": PROFILE})
        db.commit()
        return job.id


def queue_recovery_contract_drift(session_factory, *, now):
    """Invalidate assessed contract revisions that differ from the live contract."""
    from sqlalchemy import String, cast, literal, or_
    from sqlalchemy.orm import aliased
    from .database import Analysis, RecoveryContract
    from backend.validation.manifests import canonical_sha256

    latest = aliased(Analysis)
    newer_analysis = select(latest.id).where(
        latest.contract_id == Analysis.contract_id,
        or_(latest.created_at > Analysis.created_at,
            (latest.created_at == Analysis.created_at) & (latest.id > Analysis.id)),
    ).exists()
    prefix = (literal("p8:contract:").concat(Analysis.id).concat(":")
              .concat(cast(RecoveryContract.version, String)).concat(":")
              .concat(RecoveryContract.snapshot_id).concat(":"))
    recent_or_active = select(Job.id).where(
        Job.dedupe_key.like(prefix.concat("%")),
        or_(Job.status.in_(["queued", "running"]), Job.created_at > now - 3600),
    ).correlate(Analysis, RecoveryContract).exists()
    with session_factory() as db:
        reserve_job_admission(db)
        owner = db.get(Workspace, "primary")
        if owner is None:
            return None
        active = db.scalar(select(func.count()).select_from(Job)
                           .where(Job.status.in_(["queued", "running"])))
        if active >= 50:
            return None
        candidate = db.execute(
            select(Analysis, RecoveryContract).join(RecoveryContract)
            .where(~newer_analysis, ~recent_or_active, or_(
                Analysis.contract_version != RecoveryContract.version,
                Analysis.snapshot_id != RecoveryContract.snapshot_id,
            ))
            .order_by(Analysis.created_at, Analysis.id).limit(1)
        ).first()
        if candidate is None:
            return None
        analysis, contract = candidate
        prior = canonical_sha256({"body": analysis.contract_snapshot,
                                  "version": analysis.contract_version})
        dependency = f"contract:{contract.id}"
        manifests = [build_manifest(
            analysis.id, "analysis_verdict", dependencies={dependency: {"sha256": prior}},
        )]
        changes = [{"dependency_id": dependency, "family": "S2", "change": "changed"}]
        key = f"p8:contract:{analysis.id}:{contract.version}:{contract.snapshot_id}:{int(now)}"
        job = Job(kind=JOB_KIND, created_at=now, created_by=owner.admin_id,
                  dedupe_key=key, params={
                      "scheduled_scope": "recovery_contract_drift",
                      "change_set": changes,
                      "manifests": manifests,
                      "inputs_sha256": frozen_inputs_sha256(changes, manifests),
                  })
        analysis.summary = {**(analysis.summary or {}), "reassessment_needed": True}
        db.add(job)
        db.flush()
        audit(db, owner.admin_id, "p8.recovery_contract_drift.queued", job.id,
              {"analysis_id": analysis.id, "contract_id": contract.id})
        db.commit()
        return job.id
