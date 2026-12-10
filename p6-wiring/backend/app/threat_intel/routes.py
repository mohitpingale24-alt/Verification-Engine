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

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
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
    epss_bulk = db.get(ThreatIntelCache, ("epss", "bulk"))
    epss_row = db.get(ThreatIntelCache, ("epss", cve_id))
    epss_entry = epss_row.payload if epss_row is not None else None
    epss_freshness = ("unknown" if epss_row is None else
                      freshness(_iso(epss_row.fetched_at), TTL_SECONDS["epss"]))
    epss_fetched_at = _iso(epss_row.fetched_at) if epss_row is not None else None
    epss_model = (epss_bulk.payload or {}).get("model_version") if epss_bulk else None
    epss_score_date = (epss_bulk.payload or {}).get("score_date") if epss_bulk else None
    nvd_row = db.get(ThreatIntelCache, ("nvd", cve_id))
    nvd_record = nvd_row.payload if nvd_row is not None else None
    nvd_freshness = ("unknown" if nvd_row is None else
                     freshness(_iso(nvd_row.fetched_at), TTL_SECONDS["nvd"]))
    cve_org_row = db.get(ThreatIntelCache, ("cve_org", cve_id))
    cve_org_record = cve_org_row.payload if cve_org_row is not None else None
    cve_org_freshness = ("unknown" if cve_org_row is None else
                         freshness(_iso(cve_org_row.fetched_at), TTL_SECONDS["cve_org"]))
    attack_row = db.scalars(select(ThreatIntelCache).where(
        ThreatIntelCache.source == "attack").order_by(
        ThreatIntelCache.fetched_at.desc()).limit(1)).first()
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
    return enrich_advisory(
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


def _check_technique_ids(technique_ids: list[str]) -> list[str]:
    checked = []
    for raw in technique_ids or []:
        value = (raw or "").strip().upper()
        if not _TECHNIQUE_RE.match(value):
            raise HTTPException(422, f"Malformed ATT&CK technique id {raw!r}")
        checked.append(value)
    return checked


@router.get("/api/v4/threat-intel/status")
def threat_intel_status(request: Request, user=Depends(auth.require_user)):
    with _factory(request)() as db:
        rows = db.scalars(select(ThreatIntelCache)).all()
    # Newest row per source (by fetched_at epoch) carries the version.
    newest: dict[str, ThreatIntelCache] = {}
    counts: dict[str, int] = {}
    for row in rows:
        counts[row.source] = counts.get(row.source, 0) + 1
        current = newest.get(row.source)
        if current is None or row.fetched_at > current.fetched_at:
            newest[row.source] = row
    by_source: dict = {}
    for source in refresh_module.SOURCES:
        row = newest.get(source)
        by_source[source] = {
            "rows": counts.get(source, 0),
            "source_version": row.source_version if row else None,
            "fetched_at": _iso(row.fetched_at) if row else None,
            "sha256": row.sha256 if row else None,
            "freshness": ("unknown" if row is None else
                          freshness(_iso(row.fetched_at), TTL_SECONDS[source])),
        }
    return {"sources": by_source,
            "attack_pin": refresh_module.attack_pin(),
            "nvd_rate": "5 requests / 30 s (unauthenticated; 50 / 30 s with a free API key)"}


@router.get("/api/v4/threat-intel/{cve_id}")
def threat_intel_by_cve(cve_id: str, request: Request,
                        technique: list[str] = Query(default=[]),
                        user=Depends(auth.require_user)):
    try:
        cve = normalize_cve_id(cve_id)
    except ValueError:
        raise HTTPException(422, f"Malformed CVE id {cve_id!r}") from None
    technique_ids = _check_technique_ids(technique)
    with _factory(request)() as db:
        return _enrichment_for(db, cve, technique_ids)


@router.get("/api/v4/threat-intel/advisories/{advisory_id}")
def threat_intel_by_advisory(advisory_id: str, request: Request,
                             technique: list[str] = Query(default=[]),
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
                # The advisory exists but names no CVE: every block is
                # unknown with the reason, never a guessed CVE.
                # "CVE-0000-0000" is a placeholder that only selects the
                # all-unknown path inside _enrichment_for; it never
                # leaves this function (cve_id is overwritten below).
                out = _enrichment_for(db, "CVE-0000-0000", [])
                out["cve_id"] = None
                out["advisory_id"] = advisory_id
                out["resolved_cve_id"] = None
                return out
        out = _enrichment_for(db, resolved, technique_ids)
        out["advisory_id"] = advisory_id
        out["resolved_cve_id"] = resolved
        return out


class ThreatIntelRefreshBody(BaseModel):
    sources: list[str] | None = None
    cve_ids: list[str] | None = None


@router.post("/api/v4/threat-intel/refresh", status_code=202)
def threat_intel_refresh(body: ThreatIntelRefreshBody, request: Request,
                         user=Depends(auth.require_user)):
    auth.require_owner(request)
    sources = body.sources or list(refresh_module.SOURCES)
    unknown = [s for s in sources if s not in refresh_module.SOURCES]
    if unknown:
        raise HTTPException(422, f"Unknown threat-intel source(s): {unknown}")
    cve_ids: list[str] = []
    for raw in body.cve_ids or []:
        try:
            cve_ids.append(normalize_cve_id(str(raw)))
        except ValueError:
            raise HTTPException(422, f"Malformed CVE id {raw!r}") from None
    with _factory(request)() as db:
        # Mirrors save_job in main.py: same admission + queue cap.
        reserve_job_admission(db)
        queued = db.scalar(select(func.count()).select_from(Job).where(
            Job.status.in_(["queued", "running"])))
        if queued >= 50:
            raise HTTPException(429, "Job queue is full; wait for active jobs to complete")
        job = Job(kind=refresh_module.JOB_KIND,
                  params={"sources": sources, "cve_ids": cve_ids},
                  created_by=user.id)
        db.add(job)
        db.flush()
        audit(db, user.id, f"job.{refresh_module.JOB_KIND}.queued", job.id)
        db.commit()
        return _job_view(job)
