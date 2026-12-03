"""Current release policy applied to historical backup observations."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select

from . import auth
from .database import Audit, LabRun
from .engine.release_selection import evaluate_pairs
from .lab.software import ROOT, release_inventory


def review_selections(report, approved):
    manifest = (ROOT / "trust/payments-v1.json").read_bytes()
    digest = sha256(manifest).hexdigest()
    pins = json.loads(manifest)
    inventory = release_inventory()
    releases = []
    advisories = {}
    for release in inventory["releases"]:
        artifact = (ROOT / "releases" / release["file"]).read_bytes()
        releases.append({"id": release["version"], "artifact": artifact})
        evidence = release["advisory"]
        if evidence and not evidence.get("qualification_control") and release["observed"] == sha256(artifact).hexdigest():
            advisories[release["observed"]] = {**evidence, "collected_at": datetime.fromisoformat(evidence["collected_at"])}
    now = datetime.now(timezone.utc)
    reviews = []
    for index, run in enumerate(report.get("runs", [])):
        selection = run.get("software_selection")
        if not selection or not selection.get("point_observations"):
            continue
        points = [{**p, "created_at":datetime.fromisoformat(p["created_at"])} for p in selection["point_observations"]]
        result = evaluate_pairs(releases, points, pins=pins, advisories=advisories, now=now,
                                max_advisory_age=timedelta(days=1), deadline_seconds=30,
                                objective=selection["objective"], manifest_approval=True if digest in approved else None)
        reviews.append({"run_index":index, "status":result["status"], "pairs":result["pairs"]})
    return {"evaluated_at":now.isoformat(), "manifest_sha256":digest, "reviews":reviews}


def recovery_review_router(factory):
    router = APIRouter()

    @router.get("/api/lab/runs/{run_id}/eligibility")
    def eligibility(run_id: str, user=Depends(auth.require_user)):
        with factory() as db:
            record = db.get(LabRun, run_id)
            if record is None:
                raise HTTPException(404, "Exercise not found")
            approved = {row.get("sha256") for row in db.scalars(select(Audit.details).where(
                Audit.action == "lab.manifest.approved"))}
            return review_selections((record.result or {}).get("report", {}), approved)

    return router
