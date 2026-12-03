"""Server-side global search (final-gaps worker C, item 5).

``GET /api/search?q=...&type=...&cursor=...&limit=...`` searches the
workspace server-side, replacing the palette's client-side scan of
the 50 most recent snapshots/contracts/analyses/jobs
(``App.tsx:153-166``), which could never see vulnerabilities,
incidents, data sources, scans, releases, evidence, audit or
telemetry.

Safety rules, enforced by construction:
  * Only indexed text columns appear in the WHERE clause (LIKE with
    ``autoescape=True``; user text is never a wildcard or SQL).
    The searchable columns per type are listed in ``SEARCH_TYPES``;
    unindexed blobs (payloads, JSON bodies, sealed configs) are
    never scanned.
  * Results carry an explicit allowlist of fields only (type, id,
    title, link, snippet) — never a DSN, token, target, password or
    secret column — and every result passes through the existing
    redaction as a second layer.
  * Bounded: default 20, max 50 results per type; keyset pagination
    (created_at, id) per type, same cursor shape as ``collection_page``.
  * Workspace-authorized: ``require_user`` on the route.
"""
from __future__ import annotations

import base64
import json
import math

from fastapi import Depends, HTTPException, Query
from sqlalchemy import and_, or_, select

from . import auth
from .data_collection.redact import redact_obj
from .database import (Analysis, CollectedResource, DataSource,
                       DomainRelationship, EvidenceReview, Incident, Job,
                       RecoveryContract, ReleaseRebuild,
                       VulnerabilityFinding, iso)

# type -> (model, [indexed text columns searched], title, link, snippet)
# ``title``/``link``/``snippet`` are display-only: they read the row
# after the match, they are never part of the WHERE clause.
SEARCH_TYPES = {
    "resources": (
        CollectedResource,
        [CollectedResource.external_id, CollectedResource.kind,
         CollectedResource.name, CollectedResource.id],
        lambda r: r.name or r.external_id,
        lambda r: f"#/data-sources/{r.source_id}",
        lambda r: f"{r.kind} · {r.external_id}",
    ),
    "vulnerabilities": (
        VulnerabilityFinding,
        [VulnerabilityFinding.advisory_id, VulnerabilityFinding.component_name,
         VulnerabilityFinding.id],
        lambda r: f"{r.advisory_id} · {r.component_name} {r.component_version}",
        lambda r: "#/vulnerabilities",
        lambda r: f"severity {r.severity}",
    ),
    "incidents": (
        Incident,
        [Incident.kind, Incident.status, Incident.title, Incident.id],
        lambda r: r.title or r.kind,
        lambda r: f"#/incidents/{r.id}",
        lambda r: f"{r.kind} · {r.status} · severity {r.severity}",
    ),
    "releases": (
        ReleaseRebuild,
        [ReleaseRebuild.release_version, ReleaseRebuild.status,
         ReleaseRebuild.id],
        lambda r: f"Release {r.release_version}",
        lambda r: "#/releases",
        lambda r: r.status,
    ),
    "dependencies": (
        DomainRelationship,
        [DomainRelationship.source_id, DomainRelationship.target_id,
         DomainRelationship.rel_type],
        lambda r: f"{r.rel_type}: {r.source_id} -> {r.target_id}",
        lambda r: "#/twin",
        lambda r: f"{r.source_type} {r.rel_type} {r.target_type} · {r.status}",
    ),
    "data-sources": (
        DataSource,
        [DataSource.kind, DataSource.name, DataSource.id],
        lambda r: r.name,
        lambda r: f"#/data-sources/{r.id}",
        lambda r: f"{r.kind} · {r.status}",
    ),
    "assessments": (
        Analysis,
        [Analysis.status, Analysis.contract_id, Analysis.snapshot_id,
         Analysis.id],
        lambda r: f"Assessment {r.id[:8]} ({r.status})",
        lambda r: f"#/assessments/{r.id}",
        lambda r: r.status,
    ),
    "recovery-contracts": (
        RecoveryContract,
        [RecoveryContract.snapshot_id, RecoveryContract.name,
         RecoveryContract.id],
        lambda r: r.name,
        lambda r: f"#/contracts/{r.id}",
        lambda r: f"version {r.version}",
    ),
    "jobs": (
        Job,
        [Job.kind, Job.status, Job.id],
        lambda r: f"{r.kind} job ({r.status})",
        lambda r: "#/assessments?tab=jobs",
        lambda r: r.message or r.status,
    ),
    "evidence": (
        EvidenceReview,
        [EvidenceReview.status, EvidenceReview.analysis_id,
         EvidenceReview.id],
        lambda r: f"Evidence review ({r.status})",
        lambda r: f"#/assessments/{r.analysis_id}?tab=reviews",
        lambda r: r.status,
    ),
}

_DEFAULT_LIMIT = 20
_MAX_LIMIT = 50


def _decode_cursor(cursor: str | None, scope: str):
    """Keyset cursor [scope, created_at, id]; invalid cursors are 422,
    exactly like ``collection_page``."""
    if not cursor:
        return None
    try:
        table, created_at, identity = json.loads(
            base64.urlsafe_b64decode(cursor.encode()))
        if (table != scope or type(created_at) not in (int, float)
                or not math.isfinite(created_at) or not isinstance(identity, str)
                or not identity or len(identity) > 2048):
            raise ValueError()
    except (ValueError, TypeError, UnicodeError):
        raise HTTPException(422, "Invalid search cursor") from None
    return created_at, identity


def _encode_cursor(scope: str, record) -> str:
    return base64.urlsafe_b64encode(json.dumps(
        [scope, record.created_at, record.id],
        separators=(",", ":")).encode()).decode()


def search_type(db, type_name: str, q: str, limit: int,
                cursor: str | None) -> dict:
    """One bounded, paginated page of one type. Only the type's
    indexed columns are matched; only allowlisted fields leave."""
    model, columns, title, link, snippet = SEARCH_TYPES[type_name]
    scope = f"search:{type_name}:{q}"
    position = _decode_cursor(cursor, scope)
    query = select(model).where(
        or_(*(column.icontains(q, autoescape=True) for column in columns)))
    if position is not None:
        created_at, identity = position
        query = query.where(or_(model.created_at < created_at,
                                and_(model.created_at == created_at,
                                     model.id < identity)))
    rows = db.scalars(query.order_by(
        model.created_at.desc(), model.id.desc()).limit(limit + 1)).all()
    more = len(rows) > limit
    rows = rows[:limit]
    items = []
    for record in rows:
        items.append(redact_obj({
            "type": type_name, "id": record.id,
            "title": title(record), "link": link(record),
            "snippet": snippet(record),
            "created_at": iso(record.created_at)}))
    return {"type": type_name, "items": items,
            "next_cursor": _encode_cursor(scope, rows[-1]) if more else None,
            "has_more": more, "limit": limit}


def register_search_routes(app, factory) -> None:
    @app.get("/api/search")
    def search(q: str = Query(..., min_length=2, max_length=200),
               type: str | None = Query(None, max_length=40),
               cursor: str | None = Query(None, max_length=1024),
               limit: int = Query(_DEFAULT_LIMIT, ge=1, le=_MAX_LIMIT),
               user=Depends(auth.require_user)):
        q = q.strip()
        if len(q) < 2:
            raise HTTPException(422, "Search needs at least 2 characters")
        wanted = list(SEARCH_TYPES) if type in (None, "all") else [type]
        if type not in (None, "all") and type not in SEARCH_TYPES:
            raise HTTPException(422, "Unknown search type")
        if cursor is not None and len(wanted) != 1:
            raise HTTPException(
                422, "A search cursor applies to one type at a time; pass type=...")
        with factory() as db:
            return {"query": q, "results": [
                search_type(db, name, q, limit,
                            cursor if name == wanted[0] else None)
                for name in wanted]}
