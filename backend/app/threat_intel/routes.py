"""Threat-intel read route + refresh trigger (P6 wiring, migration 0024).

Read path (design §8): enrichment is a read-time join on CVE id over
the threat_intel_cache table — no new DomainRelationship rows, no new
node or edge types. Every block carries its freshness and source
version, or says unknown with the reason. There is no merged score
and no risk score, ever.

- GET /api/v4/threat-intel/{cve_id} — enrichment for one CVE id.
  ATT&CK attaches only where a technique is named (?technique=T…,
  repeatable); with no technique the attack block is unknown.
- GET /api/v4/threat-intel/advisories/{advisory_id} — the same block
  for an advisory in the OSV cache: a CVE-shaped id resolves
  directly; any other advisory resolves through its CVE alias, or
  the blocks are unknown with the reason.
- POST /api/v4/threat-intel/refresh — owner-only; queues a
  threat_intel_refresh job (same admission + queue cap as save_job
  in main.py). The worker runs it.
- GET /api/v4/threat-intel/status — per-source cache state (version,
  fetched_at, freshness, sha256, rows), the ATT&CK pin, and the NVD
  rate the job stays within.

An unknown CVE returns 200 with unknown blocks, not 404: the route
cannot know whether the CVE exists in the world, only that nothing
is cached for it. A malformed CVE id is 422.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field, StringConstraints
from sqlalchemy import func, select

from .. import auth
from ..database import AdvisoryCache, Job, audit
from ..job_admission import reserve_job_admission
from . import refresh as refresh_module
from .cache import TTL_SECONDS
from .core import freshness
from .enrich import enrich_advisory, normalize_cve_id
from .models import ThreatIntelCache

router = APIRouter()

# Route order matters: FastAPI matches in definition order, so the
# literal /status route must come before /{cve_id}, or "status" would
# be swallowed as a CVE id and 422.

_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def _factory(request: Request):
    return request.app.state.session_factory


def _iso(epoch: float | None) -> str | None:
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def _job_view(record: Job) -> dict:
    # Same fields as main.job_view (kept local: importing main here
    # would be circular).
    return {"id": record.id, "kind": record.kind, "status": record.status,
            "progress": record.progress, "message": record.message,
            "created_at": _iso(record.created_at),
            "started_at": _iso(record.started_at),
            "finished_at": _iso(record.finished_at),
            "result_id": record.result_id, "error": record.error,
            "cancel_requested": record.cancel_requested}


def _enrichment_for(db, cve_id: str, technique_ids: list[str]) -> dict:
    kev_row = db.get(ThreatIntelCache, ("kev", "catalog"))
    kev_entry = None
    kev_freshness = "unknown"
    kev_fetched_at = None
    if kev_row is not None:
        kev_entry = (kev_row.payload or {}).get("entries", {}).get(cve_id)
        kev_freshness = freshness(_iso(kev_row.fetched_at), TTL_SECONDS["kev"])
        kev_fetched_at = _iso(kev_row.fetched_at)
    epss_row = db.get(ThreatIntelCache, ("epss", cve_id))
    epss_entry = epss_row.payload if epss_row is not None else None
    epss_freshness = ("unknown" if epss_row is None else
                      freshness(_iso(epss_row.fetched_at), TTL_SECONDS["epss"]))
    epss_fetched_at = _iso(epss_row.fetched_at) if epss_row is not None else None
    epss_model = epss_row.source_version if epss_row else None
    epss_score_date = (epss_entry or {}).get("score_date")
    nvd_row = db.get(ThreatIntelCache, ("nvd", cve_id))
    nvd_record = nvd_row.payload if nvd_row is not None else None
    nvd_freshness = ("unknown" if nvd_row is None else
                     freshness(_iso(nvd_row.fetched_at), TTL_SECONDS["nvd"]))
    cve_org_row = db.get(ThreatIntelCache, ("cve_org", cve_id))
    cve_org_record = cve_org_row.payload if cve_org_row is not None else None
    cve_org_freshness = ("unknown" if cve_org_row is None else
                         freshness(_iso(cve_org_row.fetched_at), TTL_SECONDS["cve_org"]))
    pin = refresh_module.attack_pin()
    attack_row = db.get(ThreatIntelCache, ("attack", pin)) if pin and technique_ids else None
    attack_freshness = ("unknown" if attack_row is None else
                        freshness(_iso(attack_row.fetched_at), TTL_SECONDS["attack"]))
    attack_techniques: list[dict] = []
    if attack_row is not None and technique_ids:
        index = attack_row.payload or {}
        techniques = index.get("techniques", {})
        mitigations = index.get("mitigations", {})
        for technique_id in technique_ids:
            entry = techniques.get(technique_id)
            if entry is None:
                continue  # not in the cached bundle: unknown, not invented
            attack_techniques.append({
                "external_id": technique_id,
                "name": entry.get("name"),
                "tactics": entry.get("tactics", []),
                "platforms": entry.get("platforms", []),
                "mitigations": mitigations.get(entry.get("stix_id", ""), []),
            })
    result = enrich_advisory(
        cve_id,
        kev_entry=kev_entry, kev_freshness=kev_freshness,
        kev_fetched_at=kev_fetched_at,
        epss_entry=epss_entry, epss_model_version=epss_model,
        epss_score_date=epss_score_date, epss_freshness=epss_freshness,
        epss_fetched_at=epss_fetched_at,
        nvd_record=nvd_record, nvd_freshness=nvd_freshness,
        cve_org_record=cve_org_record, cve_org_freshness=cve_org_freshness,
        attack_techniques=attack_techniques or None,
        attack_freshness=attack_freshness)
    if kev_row is None:
        result["kev"].update(kev_listed=None, reason="CISA KEV catalog is unavailable")
    elif kev_entry is None and kev_freshness != "fresh":
        result["kev"].update(kev_listed=None, reason="CISA KEV catalog is stale")
    return result


def _check_technique_ids(technique_ids: list[str]) -> list[str]:
    checked = []
    for raw in technique_ids or []:
        value = (raw or "").strip().upper()
        if not _TECHNIQUE_RE.match(value):
            raise HTTPException(422, "Malformed ATT&CK technique id")
        checked.append(value)
    return list(dict.fromkeys(checked))


@router.get("/api/v4/threat-intel/status")
def threat_intel_status(request: Request, user=Depends(auth.require_user)):
    cache = ThreatIntelCache
    by_source = {}
    with _factory(request)() as db:
        counts = dict(db.execute(select(cache.source, func.count()).group_by(
            cache.source)).all())
        for source in refresh_module.SOURCES:
            latest = select(cache.fetched_at, cache.source_version, cache.sha256).where(
                cache.source == source)
            if source == "attack":
                latest = latest.where(cache.key == refresh_module.attack_pin())
            row = db.execute(latest.order_by(cache.fetched_at.desc(), cache.key)
                             .limit(1)).first()
            fetched_at = _iso(row.fetched_at) if row else None
            by_source[source] = {
                "rows": counts.get(source, 0),
                "source_version": row.source_version if row else None,
                "fetched_at": fetched_at,
                "sha256": row.sha256 if row else None,
                "freshness": freshness(fetched_at, TTL_SECONDS[source]),
            }
    return {"sources": by_source,
            "attack_pin": refresh_module.attack_pin(),
            "nvd_rate": "5 requests / 30 s (unauthenticated; 50 / 30 s with a free API key)"}


@router.get("/api/v4/threat-intel/{cve_id}")
def threat_intel_by_cve(cve_id: str, request: Request,
                        technique: list[str] = Query(default=[], max_length=32),
                        user=Depends(auth.require_user)):
    try:
        cve = normalize_cve_id(cve_id)
    except ValueError:
        raise HTTPException(422, "Malformed CVE id") from None
    technique_ids = _check_technique_ids(technique)
    with _factory(request)() as db:
        return _enrichment_for(db, cve, technique_ids)


@router.get("/api/v4/threat-intel/advisories/{advisory_id}")
def threat_intel_by_advisory(advisory_id: str, request: Request,
                             technique: list[str] = Query(default=[], max_length=32),
                             user=Depends(auth.require_user)):
    technique_ids = _check_technique_ids(technique)
    with _factory(request)() as db:
        try:
            cve = normalize_cve_id(advisory_id)
            resolved = cve
        except ValueError:
            row = db.scalars(select(AdvisoryCache).where(
                AdvisoryCache.advisory_id == advisory_id)).first()
            if row is None:
                raise HTTPException(404, "Advisory not found") from None
            aliases = (row.payload or {}).get("aliases", [])
            resolved = None
            for alias in aliases:
                try:
                    resolved = normalize_cve_id(str(alias))
                    break
                except ValueError:
                    continue
            if resolved is None:
                return {
                    "cve_id": None,
                    "advisory_id": advisory_id,
                    "resolved_cve_id": None,
                    **{source: {"status": "unknown", "freshness": "unknown",
                                "reason": "Advisory has no CVE alias"}
                       for source in refresh_module.SOURCES},
                }
        out = _enrichment_for(db, resolved, technique_ids)
        out["advisory_id"] = advisory_id
        out["resolved_cve_id"] = resolved
        return out


_RefreshValue = Annotated[str, StringConstraints(max_length=32)]


class ThreatIntelRefreshBody(BaseModel):
    sources: list[_RefreshValue] | None = Field(default=None, max_length=len(refresh_module.SOURCES))
    cve_ids: list[_RefreshValue] | None = Field(default=None, max_length=refresh_module.MAX_CVES)



@router.post("/api/v4/threat-intel/refresh", status_code=202)
def threat_intel_refresh(body: ThreatIntelRefreshBody, request: Request,
                         user=Depends(auth.require_user)):
    auth.require_owner(request)
    sources = list(dict.fromkeys(body.sources or refresh_module.SOURCES))
    unknown = [s for s in sources if s not in refresh_module.SOURCES]
    if unknown:
        raise HTTPException(422, "Unknown threat-intel source")
    cve_ids: list[str] = []
    for raw in body.cve_ids or []:
        try:
            cve_ids.append(normalize_cve_id(str(raw)))
        except ValueError:
            raise HTTPException(422, "Malformed CVE id") from None
    with _factory(request)() as db:
        # Mirrors save_job in main.py: same admission + queue cap.
        reserve_job_admission(db)
        queued = db.scalar(select(func.count()).select_from(Job).where(
            Job.status.in_(["queued", "running"])))
        if queued >= 50:
            raise HTTPException(429, "Job queue is full; wait for active jobs to complete")
        active_refresh = db.scalar(select(Job.id).where(
            Job.kind == refresh_module.JOB_KIND,
            Job.status.in_(["queued", "running"])).limit(1))
        if active_refresh:
            raise HTTPException(409, "A threat intelligence refresh is already active")
        job = Job(kind=refresh_module.JOB_KIND,
                  params={"sources": sources, "cve_ids": list(dict.fromkeys(cve_ids))},
                  created_by=user.id)
        db.add(job)
        db.flush()
        audit(db, user.id, f"job.{refresh_module.JOB_KIND}.queued", job.id)
        db.commit()
        return _job_view(job)
