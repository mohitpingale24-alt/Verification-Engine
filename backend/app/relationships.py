"""Persistent typed cross-domain relationships (Step 2a / P1).

One table, ``domain_relationships``, connects the ten domains named in
``RELATIONSHIP_MODEL_DESIGN.md`` (migration 0012). Edges are written only
by named producers inside server transactions, never by a public endpoint,
and never without a provenance evidence row. Traversal is single-hop only;
a missing hop is reported as ``unknown``, never inferred.

Canonical ids: exactly one function per entity type lives here. The
resource canonicalizer merges the two G3 helpers that used to live in
``data_collection.service`` (``canonical_resource_id`` /
``canonical_snapshot_resource_id``); the service module now delegates to
this module, so there is one writer of resource endpoints.
"""
from __future__ import annotations

import re
import time

from sqlalchemy import and_, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError

from .database import (AdvisoryCache, Analysis, CollectionRun, DataSource, DomainRelationship,
                       EvidenceMonitor, EvidenceReview, EvidenceSource, Inventory, RecoveryContract, SbomScan,
                       Workspace, audit)

WORKSPACE_ID = "primary"

ENTITY_TYPES = frozenset({
    "RESOURCE", "PRINCIPAL", "COMPONENT", "ADVISORY", "CONTRACT", "ANALYSIS",
    "INVENTORY", "SBOM_SCAN", "DATA_SOURCE", "COLLECTION_RUN",
    "EVIDENCE_REVIEW", "EVIDENCE_MONITOR", "EVIDENCE_SOURCE", "SERVICE_IDENTITY",
})

REL_TYPES = frozenset({
    "CONTAINS", "DEPENDS_ON", "ENCRYPTED_BY", "STORED_IN", "BACKS_UP",
    "PROTECTS", "RECOVERS_VIA", "ASSESSES", "EVIDENCES", "AFFECTS",
    "HAS_SCAN", "SUPERSEDES", "MONITORS", "COLLECTED_FROM", "DERIVED_FROM",
})

# Allowed (source_type, rel_type, target_type) triples (design doc §4.2).
ALLOWED_TRIPLES = frozenset({
    ("RESOURCE", "CONTAINS", "RESOURCE"),
    ("SBOM_SCAN", "CONTAINS", "COMPONENT"),
    ("RESOURCE", "DEPENDS_ON", "RESOURCE"),
    ("RESOURCE", "ENCRYPTED_BY", "RESOURCE"),
    ("RESOURCE", "STORED_IN", "RESOURCE"),
    ("RESOURCE", "BACKS_UP", "RESOURCE"),
    ("CONTRACT", "PROTECTS", "RESOURCE"),
    ("CONTRACT", "RECOVERS_VIA", "PRINCIPAL"),
    ("ANALYSIS", "ASSESSES", "CONTRACT"),
    ("INVENTORY", "EVIDENCES", "ANALYSIS"),
    ("INVENTORY", "EVIDENCES", "EVIDENCE_REVIEW"),
    ("ADVISORY", "AFFECTS", "COMPONENT"),
    ("RESOURCE", "HAS_SCAN", "SBOM_SCAN"),
    ("ANALYSIS", "SUPERSEDES", "ANALYSIS"),
    ("INVENTORY", "SUPERSEDES", "INVENTORY"),
    ("EVIDENCE_MONITOR", "MONITORS", "ANALYSIS"),
    ("EVIDENCE_MONITOR", "MONITORS", "DATA_SOURCE"),
    ("EVIDENCE_MONITOR", "MONITORS", "EVIDENCE_SOURCE"),
    ("RESOURCE", "COLLECTED_FROM", "DATA_SOURCE"),
    ("SERVICE_IDENTITY", "COLLECTED_FROM", "DATA_SOURCE"),
    ("COLLECTION_RUN", "COLLECTED_FROM", "DATA_SOURCE"),
    ("INVENTORY", "DERIVED_FROM", "COLLECTION_RUN"),
})

PRODUCERS = frozenset({
    "discovery_promotion", "cloud_import", "collection_persistence",
    "contract_creation", "analysis_completion", "evidence_review_creation",
    "scan_completion", "advisory_refresh", "monitor_creation", "requalification",
})

EVIDENCE_KINDS = frozenset({
    "collection_run", "sbom_scan", "inventory", "contract", "analysis",
    "evidence_review", "advisory_cache", "evidence_monitor",
})

# Evidence-kind -> ORM model, for the writer's existence check.
_EVIDENCE_MODELS = {
    "collection_run": CollectionRun,
    "sbom_scan": SbomScan,
    "inventory": Inventory,
    "contract": RecoveryContract,
    "analysis": Analysis,
    "evidence_review": EvidenceReview,
    "advisory_cache": AdvisoryCache,
    "evidence_monitor": EvidenceMonitor,
}

# Entity type -> ORM model for UUID endpoints (RESOURCE/PRINCIPAL/
# COMPONENT/ADVISORY are canonical strings, resolved separately).
_UUID_MODELS = {
    "CONTRACT": RecoveryContract,
    "ANALYSIS": Analysis,
    "INVENTORY": Inventory,
    "SBOM_SCAN": SbomScan,
    "DATA_SOURCE": DataSource,
    "COLLECTION_RUN": CollectionRun,
    "EVIDENCE_REVIEW": EvidenceReview,
    "EVIDENCE_MONITOR": EvidenceMonitor,
    "EVIDENCE_SOURCE": EvidenceSource,
}

# Per-type staleness TTL in seconds (design doc §3.6). None = lifecycle only.
STALE_AFTER_SECONDS = {
    "CONTAINS": 604800,
    "AFFECTS": 604800,
}

# Resource kinds, from schemas.Resource.type (kept in sync; the writer
# rejects anything outside this set rather than guessing).
RESOURCE_KINDS = frozenset({
    "ec2_instance", "ebs_volume", "recovery_point", "backup_vault", "kms_key",
    "iam_role", "ebs_snapshot", "local_directory", "local_file", "git_repository",
    "sqlite_database", "sqlite_table", "postgres_database", "postgres_table",
    "container", "container_image", "log_file", "release_artifact", "backup_file",
    "sbom_component", "service",
})

_ADVISORY_RE = re.compile(r"^(GHSA|CVE|OSV|PYSEC|RUSTSEC|GO)-")

ADVISORY_MAX_AGE_SECONDS = 7 * 24 * 3600


class RelationshipError(ValueError):
    """A writer validation failure: the edge is rejected, never coerced."""


def _now() -> float:
    return time.time()


# ---------------------------------------------------------------- canonical ids

def canonical_resource_id(kind_or_resource, external_id: str | None = None) -> str:
    """The single canonical identity for a resource (G3 fix by construction).

    Accepts ``(kind, external_id)`` or a stored snapshot resource dict
    ``{"id": ..., "type": ...}`` — the two old helpers
    (``canonical_resource_id`` / ``canonical_snapshot_resource_id``) are
    folded into this one function. ``local://``-prefixed ids pass through
    unchanged (never double-prefixed); a native id containing ``://``
    under any other scheme is rejected, not guessed at.

    The kind is NOT validated against the closed ``RESOURCE_KINDS`` set:
    the pre-existing G3 regression test pins
    ``canonical_resource_id("aws_s3_bucket", "local://aws_s3_bucket/key-x")``
    (the old helper never restricted kinds, and stored snapshot ids can
    carry kinds outside ``schemas.Resource.type``). Kind validation is
    the writer's job: a RESOURCE endpoint only becomes an edge when it
    resolves (producer-known set or a collected resource), so a stray
    kind can never fabricate a relationship.
    """
    if isinstance(kind_or_resource, dict):
        stored_id = str(kind_or_resource.get("id") or "")
        kind = str(kind_or_resource.get("type") or "")
        if stored_id.startswith("local://"):
            return stored_id
        return canonical_resource_id(kind, stored_id)
    if external_id is None and str(kind_or_resource).startswith("local://"):
        return str(kind_or_resource)
    kind = str(kind_or_resource or "")
    external = str(external_id or "")
    if external.startswith("local://"):
        return external
    if not kind.strip():
        raise RelationshipError("Resource kind must be non-empty")
    if not external.strip():
        raise RelationshipError("Resource external_id must be non-empty")
    if "://" in external:
        raise RelationshipError(
            f"Ambiguous resource id scheme in {external!r}: only local:// is accepted")
    return f"local://{kind}/{external}"


def canonical_component_id(ecosystem: str, name: str, version: str, purl: str | None = None) -> str:
    """Component key: the purl when present, else a synthetic purl."""
    if purl:
        return str(purl).strip()
    eco = str(ecosystem or "").strip().lower()
    if not eco or not str(name or "").strip() or not str(version or "").strip():
        raise RelationshipError("Component needs ecosystem, name and version")
    return f"pkg:{eco}/{name}@{version}"


def canonical_advisory_id(advisory_id: str) -> str:
    value = str(advisory_id or "").strip()
    if not _ADVISORY_RE.match(value):
        raise RelationshipError(f"Unknown advisory id shape: {advisory_id!r}")
    return value


def canonical_principal_id(arn: str) -> str:
    value = str(arn or "").strip()
    if not value.startswith("arn:"):
        raise RelationshipError(f"Principal must be an ARN: {arn!r}")
    return value


_SERVICE_IDENTITY_ID = re.compile(r"local://service/mac-collector/[A-Za-z0-9][A-Za-z0-9._-]{0,255}")


def is_service_identity(identity: str, collector_kind: str | None) -> bool:
    return collector_kind == "mac_service_identity" and _SERVICE_IDENTITY_ID.fullmatch(identity) is not None


def canonical_id(entity_type: str, entity_id: str, *, kind: str | None = None) -> str:
    """Canonicalize an endpoint id for its entity type.

    RESOURCE ids are canonicalized with §5.1 (a native id needs its kind;
    when ``kind`` is absent and the id is already canonical it passes
    through). Every other type is validated verbatim.
    """
    if entity_type == "RESOURCE":
        if kind:
            return canonical_resource_id(kind, entity_id)
        if str(entity_id).startswith("local://"):
            return str(entity_id)
        raise RelationshipError(
            "A native resource id needs its kind to canonicalize; pass kind=")
    if entity_type == "SERVICE_IDENTITY":
        if not isinstance(entity_id, str) or not _SERVICE_IDENTITY_ID.fullmatch(entity_id):
            raise RelationshipError("Invalid local service identity")
        return entity_id
    if entity_type == "PRINCIPAL":
        return canonical_principal_id(entity_id)
    if entity_type == "ADVISORY":
        return canonical_advisory_id(entity_id)
    if entity_type == "COMPONENT":
        value = str(entity_id or "").strip()
        if not value.startswith("pkg:"):
            raise RelationshipError(f"Component id must be a purl: {entity_id!r}")
        return value
    return str(entity_id or "").strip()


# ---------------------------------------------------------------- freshness

def edge_freshness(edge, now: float | None = None) -> str:
    """Computed freshness: fresh / stale / superseded / invalidated."""
    if edge.status in ("superseded", "invalidated"):
        return edge.status
    if edge.stale_after_seconds is not None:
        moment = now if now is not None else _now()
        if moment > (edge.last_verified_at or 0) + edge.stale_after_seconds:
            return "stale"
    return "fresh"


def edge_view(edge, *, direction: str) -> dict:
    from .database import iso
    return {
        "id": edge.id, "rel_type": edge.rel_type, "direction": direction,
        "source": {"type": edge.source_type, "id": edge.source_id},
        "source_version": edge.source_version,
        "target": {"type": edge.target_type, "id": edge.target_id},
        "status": edge.status, "freshness": edge_freshness(edge),
        "last_verified_at": iso(edge.last_verified_at),
        "stale_after_seconds": edge.stale_after_seconds,
        "producer": edge.producer, "evidence_id": edge.evidence_id,
        "evidence_kind": edge.evidence_kind,
        "invalidation_reason": edge.invalidation_reason,
    }


# ---------------------------------------------------------------- writer

def _resolve_resource(db, canonical: str, known_resource_ids=None) -> bool:
    """Exact-equality resolution of a resource endpoint.

    A canonical id resolves when it is in the producer-supplied known set
    (the payload the producer already holds) or when a collected resource
    with the same (kind, external_id) exists. No LIKE / prefix matching.
    """
    if known_resource_ids and canonical in known_resource_ids:
        return True
    if not canonical.startswith("local://"):
        return False
    rest = canonical[len("local://"):]
    kind, _, external = rest.partition("/")
    if not kind or not external:
        return False
    from .database import CollectedResource
    return db.scalar(select(CollectedResource.id).where(
        CollectedResource.kind == kind,
        CollectedResource.external_id == external).limit(1)) is not None


def _resolve_endpoint(db, entity_type: str, entity_id: str, known_resource_ids=None) -> bool:
    if entity_type in ("RESOURCE", "SERVICE_IDENTITY"):
        return _resolve_resource(db, entity_id, known_resource_ids)
    if entity_type in ("PRINCIPAL", "COMPONENT", "ADVISORY"):
        # Canonical strings with no row of their own: a principal resolves
        # against a live inventory's principals, a component against a
        # stored SbomComponent purl/key, an advisory against the advisory
        # cache. Callers that hold the evidence pass known ids; otherwise
        # the writer checks the stored tables by exact equality.
        if entity_type == "COMPONENT":
            from .database import SbomComponent
            if db.scalar(select(SbomComponent.id).where(
                    SbomComponent.purl == entity_id).limit(1)) is not None:
                return True
            # Synthetic purl: match on ecosystem/name/version exactly.
            try:
                eco_name, _, version = entity_id.removeprefix("pkg:").partition("@")
                eco, _, name = eco_name.partition("/")
                return db.scalar(select(SbomComponent.id).where(
                    SbomComponent.ecosystem == eco, SbomComponent.name == name,
                    SbomComponent.version == version).limit(1)) is not None
            except Exception:
                return False
        if entity_type == "ADVISORY":
            from .database import VulnerabilityFinding
            if db.scalar(select(AdvisoryCache.id).where(
                    AdvisoryCache.advisory_id == entity_id).limit(1)) is not None:
                return True
            # An advisory evidenced by a finding row in this workspace
            # also resolves (external scanners do not populate the cache).
            return db.scalar(select(VulnerabilityFinding.id).where(
                VulnerabilityFinding.advisory_id == entity_id).limit(1)) is not None
        # PRINCIPAL: no principal table exists; resolution is the
        # producer's known set (contract validation already checked the
        # ARN against the snapshot payload). Without a known set the
        # writer accepts the validated ARN form.
        return True
    model = _UUID_MODELS.get(entity_type)
    if model is None:
        return False
    return db.get(model, entity_id) is not None


def write_relationships(db, *, workspace_id: str = WORKSPACE_ID, producer: str,
                        producer_ref: str, evidence_id: str, evidence_kind: str,
                        edges: list, known_resource_ids=None, actor: str | None = None) -> list[str]:
    """Write (upsert) edges in the caller's transaction. All-or-nothing.

    Each edge: {source_type, source_id, source_version?, rel_type,
    target_type, target_id, stale_after_seconds?, detail?}. Endpoints are
    canonicalized here — callers never hand-build an endpoint string for a
    RESOURCE (they pass kind+external via ``source_kind``/``target_kind``
    or a ``{"id","type"}`` dict); UUID endpoints pass through verbatim.

    One-way invalidation (design §8.3, Phase 6 B5): an edge whose stored
    row is ``invalidated`` is NEVER re-activated by a re-write, whatever
    the new evidence is — the row keeps its status, ``invalidated_at`` /
    ``invalidated_by`` and reason, and the edge is skipped (it is not
    counted in the returned list or the audit ``edges`` count). A
    ``superseded`` row is re-activated only by a re-write with genuinely
    new evidence (a different ``evidence_id`` — a rescan, a new
    collection run); a same-evidence re-write leaves it as history.
    A re-verified edge has its provenance refreshed to the run that
    re-verified it (``evidence_id`` / ``evidence_kind`` / ``producer`` /
    ``producer_ref``) — the B8 fix: a shared (advisory, component)
    AFFECTS row must point at the rescan that re-verified it, or the
    rescan-completion step (which supersedes prior scans' edges matched
    by ``evidence_id``) supersedes the rescan's own findings.

    TOCTOU guard (NF3, round-2 review §4): the pre-select above can
    race a concurrent invalidation (the worker is serial, but HTTP
    routes are threaded — re-derive vs requalify can overlap), so the
    upsert itself carries a ``WHERE status != 'invalidated'`` guard:
    a row invalidated after the pre-select is left untouched by the
    upsert (rowcount 0), and the stored status is then re-checked and
    the edge counted as ``skipped_invalidated`` instead of written.
    The guard keyword is ``where`` in this SQLAlchemy version (the
    review's ``where_`` spelling is rejected); the guard compiles on
    both supported dialects (SQLite and PostgreSQL) and a fresh insert
    is unaffected (no conflicting row, so the WHERE never applies).

    Fresh-session rule (NF3): the session factory uses
    ``expire_on_commit=False``, so an ORM instance loaded before a
    Core upsert keeps its in-memory (pre-upsert) state afterwards.
    NEVER assert on a row in the same session that ran
    ``write_relationships`` — verify every state transition in a
    FRESH session (or ``db.expire()`` / ``db.refresh()`` the row
    first). The rowcount re-check below reads the stored status with
    a Core scalar select for exactly this reason: the identity-mapped
    ``existing`` instance would still report its pre-upsert state.
    """
    if workspace_id != WORKSPACE_ID:
        raise RelationshipError(f"Unknown workspace: {workspace_id!r}")
    if producer not in PRODUCERS:
        raise RelationshipError(f"Unknown producer: {producer!r}")
    if not evidence_id or not isinstance(evidence_id, str):
        raise RelationshipError("evidence_id is required")
    if evidence_kind not in EVIDENCE_KINDS:
        raise RelationshipError(f"Unknown evidence_kind: {evidence_kind!r}")
    evidence_model = _EVIDENCE_MODELS[evidence_kind]
    if db.get(evidence_model, evidence_id) is None:
        raise RelationshipError(
            f"Evidence row does not exist: {evidence_kind} {evidence_id}")
    if not producer_ref:
        raise RelationshipError("producer_ref is required")
    if not edges:
        return []
    known = set(known_resource_ids or set())
    now = _now()
    written = []
    skipped_invalidated = 0
    skipped_superseded = 0
    for raw in edges:
        source_type = raw["source_type"]
        target_type = raw["target_type"]
        rel_type = raw["rel_type"]
        if source_type not in ENTITY_TYPES or target_type not in ENTITY_TYPES:
            raise RelationshipError(f"Unknown entity type: {source_type}/{target_type}")
        if rel_type not in REL_TYPES:
            raise RelationshipError(f"Unknown rel_type: {rel_type!r}")
        if (source_type, rel_type, target_type) not in ALLOWED_TRIPLES:
            raise RelationshipError(
                f"Triple not allowed: {source_type} -{rel_type}-> {target_type}")
        source_id = _canonicalize_endpoint(raw, "source")
        target_id = _canonicalize_endpoint(raw, "target")
        if source_type == target_type and source_id == target_id:
            raise RelationshipError("Self-edge is not allowed")
        if not _resolve_endpoint(db, source_type, source_id, known):
            raise RelationshipError(
                f"Source endpoint does not resolve: {source_type} {source_id}")
        if not _resolve_endpoint(db, target_type, target_id, known):
            raise RelationshipError(
                f"Target endpoint does not resolve: {target_type} {target_id}")
        source_version = int(raw.get("source_version") or 0)
        if "stale_after_seconds" in raw:
            ttl = raw["stale_after_seconds"]
        else:
            ttl = STALE_AFTER_SECONDS.get(rel_type)
        detail = raw.get("detail") or {}
        if not isinstance(detail, dict):
            raise RelationshipError("detail must be an object")
        # One-way invalidation (B5) / evidence gate for superseded rows
        # (design §8.3): decide against the row the unique key already
        # holds before upserting. An invalidated row is terminal for
        # this key — it is skipped, never re-activated, and its
        # invalidation is never cleared. A superseded row is re-activated
        # only by genuinely new evidence (a different evidence_id); a
        # same-evidence re-write (e.g. re-deriving an old scan after a
        # newer scan superseded it) leaves it as history.
        existing = db.scalars(select(DomainRelationship).where(
            DomainRelationship.workspace_id == workspace_id,
            DomainRelationship.source_type == source_type,
            DomainRelationship.source_id == source_id,
            DomainRelationship.source_version == source_version,
            DomainRelationship.rel_type == rel_type,
            DomainRelationship.target_type == target_type,
            DomainRelationship.target_id == target_id).limit(1)).first()
        if existing is not None and existing.status == "invalidated":
            skipped_invalidated += 1
            continue
        if (existing is not None and existing.status == "superseded"
                and existing.evidence_id == evidence_id):
            skipped_superseded += 1
            continue
        dialect = db.bind.dialect.name if db.bind is not None else "sqlite"
        insert = (pg_insert if dialect == "postgresql" else sqlite_insert)(
            DomainRelationship.__table__)
        values = {
            "workspace_id": workspace_id, "source_type": source_type,
            "source_id": source_id, "source_version": source_version,
            "rel_type": rel_type, "target_type": target_type,
            "target_id": target_id, "status": "active", "producer": producer,
            "producer_ref": producer_ref, "evidence_id": evidence_id,
            "evidence_kind": evidence_kind, "created_at": now,
            "updated_at": now, "last_verified_at": now,
            "verified_by": producer_ref, "stale_after_seconds": ttl,
            "invalidated_at": None, "invalidated_by": None,
            "invalidation_reason": None, "detail": detail,
        }
        # NF3: the WHERE guard is the second half of one-way
        # invalidation — the pre-select above can race a concurrent
        # invalidation, and without the guard the upsert below would
        # clear invalidated_at/invalidated_by/reason and resurrect the
        # row. With it, a row invalidated after the pre-select makes
        # the upsert a no-op (rowcount 0); the stored status is then
        # re-checked below and the edge is counted as skipped.
        stmt = insert.values(**values).on_conflict_do_update(
            index_elements=["workspace_id", "source_type", "source_id",
                            "source_version", "rel_type", "target_type", "target_id"],
            set_={"status": "active", "last_verified_at": now,
                  "verified_by": producer_ref, "updated_at": now,
                  "invalidated_at": None, "invalidated_by": None,
                  "invalidation_reason": None,
                  # B8: re-verification refreshes provenance to the run
                  # that re-verified the link. Without this a shared
                  # AFFECTS row keeps the old scan's evidence_id and
                  # the rescan-completion supersede step (matched by
                  # evidence_id) supersedes the rescan's own findings.
                  "evidence_id": evidence_id, "evidence_kind": evidence_kind,
                  "producer": producer, "producer_ref": producer_ref,
                  "stale_after_seconds": ttl, "detail": detail},
            where=(DomainRelationship.__table__.c.status != "invalidated"))
        result = db.execute(stmt)
        if existing is not None and result.rowcount == 0:
            # Rowcount 0 on an existing row means the WHERE guard
            # fired: the row was invalidated between the pre-select
            # and the upsert. Confirm against the STORED row with a
            # Core scalar select — the identity-mapped ``existing``
            # instance still reports its pre-upsert state
            # (expire_on_commit=False; see the fresh-session rule in
            # the docstring) and must not be trusted here.
            stored_status = db.scalar(select(DomainRelationship.status).where(
                DomainRelationship.id == existing.id))
            if stored_status == "invalidated":
                skipped_invalidated += 1
                continue
        written.append(values)
        _ = result
    audit(db, actor, "relationship.written", evidence_id,
          {"producer": producer, "edges": len(written),
           "skipped_invalidated": skipped_invalidated,
           "skipped_superseded_same_evidence": skipped_superseded})
    return [f"{w['source_type']}:{w['source_id']} -{w['rel_type']}-> "
            f"{w['target_type']}:{w['target_id']}" for w in written]


def _is_unique_violation(exc: Exception) -> bool:
    """Task 8B Defect 2: True only for a unique-key violation.

    PostgreSQL reports SQLSTATE 23505 on the DBAPI error (``pgcode``
    on psycopg2, ``sqlstate`` on psycopg3, or the "duplicate key
    value violates unique constraint" message); SQLite reports
    "UNIQUE constraint failed: ...". Any other IntegrityError
    (foreign key, NOT NULL, check) is a real defect and must
    propagate, never be swallowed as a lost race.
    """
    orig = getattr(exc, "orig", None)
    if orig is None:
        return False
    if getattr(orig, "pgcode", None) == "23505":
        return True
    if getattr(orig, "sqlstate", None) == "23505":
        return True
    text = str(orig)
    return ("UNIQUE constraint failed" in text
            or "duplicate key value violates unique constraint" in text)


def restore_invalidated_edges(db, *, workspace_id: str = WORKSPACE_ID, producer: str,
                              producer_ref: str, evidence_id: str, evidence_kind: str,
                              edges: list, actor: str, reason: str) -> list[str]:
    """Versioned restoration of invalidated edges (round-2 review §5a).

    No schema change is needed: the unique key already includes
    ``source_version``, so a genuinely new evidence run re-creates the
    link under a bumped ``source_version`` — a NEW row/key, never a
    resurrection of the invalidated row. The invalidated row is left
    untouched (status, ``invalidated_at`` / ``invalidated_by`` and
    reason preserved as history); the new row carries the new evidence
    (the re-verifying run) and the audit row
    ``relationship.restored`` records old/new versions, actor and
    reason. A plain ``write_relationships`` re-write of an invalidated
    key still returns ``[]`` — restoration happens ONLY through this
    function, and only when a new evidence run genuinely re-verifies
    the link (the caller passes exactly the edges that run verified).

    Owner gate (fail-closed): ``actor`` must be the workspace owner
    (``Workspace.admin_id``) and ``reason`` must be non-empty, or the
    call raises ``RelationshipError`` / restores nothing. A non-owner
    actor restores nothing and the refusal is audited
    (``relationship.restore.refused``) when invalidated candidates
    existed — the call never raises into the caller's scan, so a
    collaborator rescan still records its findings. Route-level
    gating of who may trigger a rescan belongs to the rescan endpoint,
    not to this function; this gate is the graph-mutation gate.
    Per edge: skipped when no invalidated row exists for the key at
    any version, or when an active row already exists at any version
    (the link is already live — nothing to restore).
    Returns the restored edge strings (``[]`` when nothing was
    restored, including a non-owner refusal).
    """
    if not actor:
        raise RelationshipError("restoration requires an actor (owner-gated)")
    if not reason:
        raise RelationshipError("restoration requires a reason")
    workspace = db.get(Workspace, "primary")
    is_owner = workspace is not None and workspace.admin_id == actor
    restored: list[str] = []
    refused: list[dict] = []
    for raw in edges:
        if raw.get("source_version"):
            raise RelationshipError(
                "restoration computes source_version itself; callers must not pass one")
        source_type, target_type, rel_type = raw["source_type"], raw["target_type"], raw["rel_type"]
        source_id = _canonicalize_endpoint(raw, "source")
        target_id = _canonicalize_endpoint(raw, "target")
        rows = db.scalars(select(DomainRelationship).where(
            DomainRelationship.workspace_id == workspace_id,
            DomainRelationship.source_type == source_type,
            DomainRelationship.source_id == source_id,
            DomainRelationship.rel_type == rel_type,
            DomainRelationship.target_type == target_type,
            DomainRelationship.target_id == target_id)).all()
        if not any(r.status == "invalidated" for r in rows):
            continue
        if any(r.status == "active" for r in rows):
            continue
        if not is_owner:
            refused.append({"source_type": source_type, "source_id": source_id,
                            "rel_type": rel_type, "target_type": target_type,
                            "target_id": target_id,
                            "old_source_version": max(r.source_version for r in rows)})
            continue
        new_version = max(r.source_version for r in rows) + 1
        old_row = max((r for r in rows if r.status == "invalidated"),
                      key=lambda r: r.source_version)
        edge = dict(raw)
        edge["source_version"] = new_version
        # Task 8B Defect 2: the restore write must be atomic. The old
        # check-then-act (pre-select "no active row", then an upsert
        # that always reports a write, then an unconditional audit)
        # let two concurrent restorers each write a
        # ``relationship.restored`` row for one restoration. A
        # threading lock cannot fix this: the brief requires
        # concurrency across independent processes. What serializes
        # across threads AND processes on both engines is the
        # database itself: a plain INSERT against the unique key
        # (``uq_domain_relationship``) lets exactly one restorer win.
        # The insert runs inside a per-edge savepoint so a unique
        # violation rolls back only to the savepoint and the loser's
        # session stays usable; a unique violation means "another
        # restorer won" and writes no audit row. Any other
        # IntegrityError is a real defect and is re-raised. The values
        # are exactly the ones the upsert used to set (same provenance,
        # same B8 field set); the row is new, so there is nothing to
        # refresh. Endpoint resolution and the evidence-existence
        # check mirror ``write_relationships`` — the insert path must
        # not accept an edge the writer would have rejected.
        if not _resolve_endpoint(db, source_type, source_id, set()):
            raise RelationshipError(
                f"Source endpoint does not resolve: {source_type} {source_id}")
        if not _resolve_endpoint(db, target_type, target_id, set()):
            raise RelationshipError(
                f"Target endpoint does not resolve: {target_type} {target_id}")
        evidence_model = _EVIDENCE_MODELS[evidence_kind]
        if db.get(evidence_model, evidence_id) is None:
            raise RelationshipError(
                f"Evidence row does not exist: {evidence_kind} {evidence_id}")
        detail = edge.get("detail") or {}
        if not isinstance(detail, dict):
            raise RelationshipError("detail must be an object")
        if "stale_after_seconds" in edge:
            ttl = edge["stale_after_seconds"]
        else:
            ttl = STALE_AFTER_SECONDS.get(rel_type)
        now = _now()
        values = {
            "workspace_id": workspace_id, "source_type": source_type,
            "source_id": source_id, "source_version": new_version,
            "rel_type": rel_type, "target_type": target_type,
            "target_id": target_id, "status": "active", "producer": producer,
            "producer_ref": producer_ref, "evidence_id": evidence_id,
            "evidence_kind": evidence_kind, "created_at": now,
            "updated_at": now, "last_verified_at": now,
            "verified_by": producer_ref, "stale_after_seconds": ttl,
            "invalidated_at": None, "invalidated_by": None,
            "invalidation_reason": None, "detail": detail,
        }
        dialect = db.bind.dialect.name if db.bind is not None else "sqlite"
        insert = (pg_insert if dialect == "postgresql" else sqlite_insert)(
            DomainRelationship.__table__)
        edge_string = (f"{source_type}:{source_id} -{rel_type}-> "
                       f"{target_type}:{target_id}")
        try:
            with db.begin_nested():
                # The returned primary key confirms the insert on both
                # dialects, even when the driver cannot report rowcount.
                db.execute(insert.values(**values).returning(DomainRelationship.id)).scalar_one()
        except IntegrityError as exc:
            if not _is_unique_violation(exc):
                raise
            continue
        restored.append(edge_string)
        audit(db, actor, "relationship.restored", evidence_id,
              {"edge": edge_string, "old_row_id": old_row.id,
               "old_source_version": old_row.source_version,
               "new_source_version": new_version,
               "old_invalidation_reason": old_row.invalidation_reason,
               "reason": reason})
    if refused:
        audit(db, actor, "relationship.restore.refused", evidence_id,
              {"edges": refused, "reason": "actor is not the workspace owner",
               "restoration_reason": reason})
    return restored


def _canonicalize_endpoint(raw: dict, side: str) -> str:
    entity_type = raw[f"{side}_type"]
    value = raw[f"{side}_id"]
    kind = raw.get(f"{side}_kind")
    if isinstance(value, dict):
        if entity_type != "RESOURCE":
            raise RelationshipError("Dict endpoints are only valid for RESOURCE")
        return canonical_resource_id(value)
    if entity_type == "RESOURCE":
        if kind:
            return canonical_resource_id(kind, value)
        return canonical_resource_id(value) if str(value).startswith("local://") else \
            canonical_resource_id(kind or "", value)
    return canonical_id(entity_type, value)


def supersede_edges(db, *, workspace_id: str = WORKSPACE_ID, source_type: str,
                    source_id: str, source_version: int | None = None,
                    rel_types=None, reason: str) -> int:
    """Mark matching active edges superseded (same transaction as the caller)."""
    query = select(DomainRelationship).where(
        DomainRelationship.workspace_id == workspace_id,
        DomainRelationship.source_type == source_type,
        DomainRelationship.source_id == source_id,
        DomainRelationship.status == "active")
    if source_version is not None:
        query = query.where(DomainRelationship.source_version == source_version)
    if rel_types:
        query = query.where(DomainRelationship.rel_type.in_(list(rel_types)))
    now = _now()
    count = 0
    for edge in db.scalars(query).all():
        edge.status = "superseded"
        edge.updated_at = now
        edge.invalidation_reason = reason
        count += 1
    return count


def supersede_edges_for_resource(db, canonical: str, *, reason: str,
                                 workspace_id: str = WORKSPACE_ID,
                                 service_source_id: str | None = None) -> int:
    """Supersede every active edge with this canonical resource id as
    either endpoint (a removed resource's links end by supersession)."""
    now = _now()
    count = 0
    if service_source_id is None:
        endpoints = or_(and_(DomainRelationship.source_type == "RESOURCE",
                             DomainRelationship.source_id == canonical),
                        and_(DomainRelationship.target_type == "RESOURCE",
                             DomainRelationship.target_id == canonical))
    else:
        endpoints = and_(DomainRelationship.source_type == "SERVICE_IDENTITY",
                         DomainRelationship.source_id == canonical,
                         DomainRelationship.target_type == "DATA_SOURCE",
                         DomainRelationship.target_id == service_source_id)
    rows = select(DomainRelationship).where(
        DomainRelationship.workspace_id == workspace_id,
        DomainRelationship.status == "active", endpoints)
    for edge in db.scalars(rows):
        edge.status = "superseded"
        edge.updated_at = now
        edge.invalidation_reason = reason
        count += 1
    return count


def invalidate_edges_by_evidence(db, *, evidence_ids, reason: str,
                                 invalidated_by: str, workspace_id: str = WORKSPACE_ID) -> int:
    """One-way invalidation: active edges whose evidence is in the set.

    Invalidated edges never return to active; only a new producer run with
    new evidence creates a fresh edge.
    """
    ids = list(evidence_ids)
    if not ids:
        return 0
    now = _now()
    count = 0
    for edge in db.scalars(select(DomainRelationship).where(
            DomainRelationship.workspace_id == workspace_id,
            DomainRelationship.evidence_id.in_(ids),
            DomainRelationship.status == "active")).all():
        edge.status = "invalidated"
        edge.invalidated_at = now
        edge.invalidated_by = invalidated_by
        edge.invalidation_reason = reason
        edge.updated_at = now
        count += 1
    return count


# ---------------------------------------------------------------- impact query

# For each entity type, the neighbour types a question about it implies,
# and the missing-link text reported when no edge to that neighbour exists.
_IMPLIED_NEIGHBOURS = {
    "SERVICE_IDENTITY": [("DATA_SOURCE", "COLLECTED_FROM", "service identity -> data source",
                          "A retained Mac service identity collection run")],
    "ADVISORY": [("COMPONENT", "AFFECTS", "advisory -> component",
                  "CONTAINS edge from a scan to this component, via an AFFECTS edge")],
    "COMPONENT": [("ADVISORY", "AFFECTS", "component -> advisory",
                   "AFFECTS edge from an advisory to this component"),
                  ("SBOM_SCAN", "CONTAINS", "component -> scan",
                   "CONTAINS edge from a scan to this component")],
    "SBOM_SCAN": [("COMPONENT", "CONTAINS", "scan -> component",
                   "CONTAINS edge from this scan to a component"),
                  ("RESOURCE", "HAS_SCAN", "scan -> release",
                   "HAS_SCAN edge from a release artifact to this scan")],
    "RESOURCE": [("RESOURCE", "CONTAINS", "release -> workload",
                  "CONTAINS or DEPENDS_ON edge from a workload to this release"),
                 ("SBOM_SCAN", "HAS_SCAN", "release -> scan",
                  "HAS_SCAN edge from this release to a scan"),
                 ("CONTRACT", "PROTECTS", "workload -> contract",
                  "PROTECTS edge from a contract to this workload")],
    "CONTRACT": [("ANALYSIS", "ASSESSES", "contract -> analysis",
                  "ASSESSES edge from an analysis to this contract"),
                 ("RESOURCE", "PROTECTS", "contract -> workload",
                  "PROTECTS edge from this contract to a workload")],
    "ANALYSIS": [("CONTRACT", "ASSESSES", "analysis -> contract",
                  "ASSESSES edge from this analysis to a contract")],
    "INVENTORY": [("ANALYSIS", "EVIDENCES", "inventory -> analysis",
                   "EVIDENCES edge from this inventory to an analysis"),
                  ("COLLECTION_RUN", "DERIVED_FROM", "inventory -> collection run",
                   "DERIVED_FROM edge from this inventory to its collection run")],
    "DATA_SOURCE": [("RESOURCE", "COLLECTED_FROM", "data source -> resource",
                     "COLLECTED_FROM edge from a resource to this data source")],
    "COLLECTION_RUN": [("INVENTORY", "DERIVED_FROM", "collection run -> inventory",
                        "DERIVED_FROM edge from an inventory promoted from this run")],
    "EVIDENCE_MONITOR": [("ANALYSIS", "MONITORS", "monitor -> analysis",
                          "MONITORS edge from this monitor to an analysis"),
                         ("EVIDENCE_SOURCE", "MONITORS", "monitor -> evidence source",
                          "MONITORS edge recorded when the monitor is created")],
    "EVIDENCE_SOURCE": [("EVIDENCE_MONITOR", "MONITORS", "evidence source -> monitor",
                         "MONITORS edge recorded when the monitor is created")],
    "EVIDENCE_REVIEW": [("INVENTORY", "EVIDENCES", "review -> inventory",
                         "EVIDENCES edge from an inventory to this review")],
    "PRINCIPAL": [("CONTRACT", "RECOVERS_VIA", "principal -> contract",
                   "RECOVERS_VIA edge from a contract to this principal")],
}

_AFFECTED_BUCKETS = ("components", "scans", "releases", "workloads",
                     "contracts", "analyses")


def _bucket_for(entity_type: str, entity_id: str) -> str | None:
    if entity_type == "COMPONENT":
        return "components"
    if entity_type == "SBOM_SCAN":
        return "scans"
    if entity_type == "RESOURCE":
        return "releases" if "/release_artifact/" in entity_id or entity_id.endswith("release_artifact") \
            else "workloads"
    if entity_type == "CONTRACT":
        return "contracts"
    if entity_type == "ANALYSIS":
        return "analyses"
    return None


def impact_for(db, entity_type: str, entity_id: str, *, include_stale: bool = False,
               workspace_id: str = WORKSPACE_ID, kind: str | None = None) -> dict:
    """Single-hop impact query. Depth is always 1; anything else is a 422
    at the route. Only stored edges are read; missing hops are `unknown`.
    A native resource id needs its kind to canonicalize (``i-payments``
    + kind ``ec2_instance`` reaches the same edges as the canonical form).

    Stale is not clean (design §7 rule 5, Phase 6 B6): a stale edge is
    ALWAYS reported, labelled ``"freshness": "stale"``, with its affected
    neighbour still listed — never silently dropped as "no link". A stale
    AFFECTS edge additionally sets top-level ``advisory_freshness`` to
    ``"stale"``. ``include_stale`` is retained for compatibility and no
    longer filters anything: stale edges are reported at default
    parameters too.
    """
    if entity_type not in ENTITY_TYPES:
        raise RelationshipError(f"Unknown entity type: {entity_type!r}")
    canonical = canonical_id(entity_type, entity_id, kind=kind)
    edges = db.scalars(select(DomainRelationship).where(
        DomainRelationship.workspace_id == workspace_id,
        or_(DomainRelationship.source_type == entity_type,
            DomainRelationship.target_type == entity_type),
        or_(DomainRelationship.source_id == canonical,
            DomainRelationship.target_id == canonical))).all()
    out_edges = []
    affected = {bucket: [] for bucket in _AFFECTED_BUCKETS}
    seen_neighbours = set()
    advisory_stale = False
    for edge in edges:
        if edge.status == "invalidated":
            freshness = "invalidated"
        elif edge.status == "superseded":
            freshness = "superseded"
        else:
            freshness = edge_freshness(edge)
        # B6: freshness is computed FIRST and the stale state is set
        # before any filtering — a stale edge is reported (labelled
        # stale), never skipped. The old order put the
        # ``advisory_stale`` assignment after a ``continue`` that dropped
        # stale edges, so ``advisory_freshness`` was dead code at default
        # parameters and a stale advisory rendered as "no link".
        if edge.rel_type == "AFFECTS" and freshness == "stale":
            advisory_stale = True
        if edge.source_type == entity_type and edge.source_id == canonical:
            direction = "outgoing"
            neighbour_type, neighbour_id = edge.target_type, edge.target_id
        elif edge.target_type == entity_type and edge.target_id == canonical:
            direction = "incoming"
            neighbour_type, neighbour_id = edge.source_type, edge.source_id
        else:
            continue
        seen_neighbours.add(neighbour_type)
        view = edge_view(edge, direction=direction)
        view["freshness"] = freshness
        out_edges.append(view)
        bucket = _bucket_for(neighbour_type, neighbour_id)
        if bucket and neighbour_id not in affected[bucket]:
            affected[bucket].append(neighbour_id)
    unknown = []
    for neighbour_type, _rel, missing_link, would_need in _IMPLIED_NEIGHBOURS.get(entity_type, []):
        if neighbour_type not in seen_neighbours:
            unknown.append({
                "missing_link": missing_link,
                "reason": f"No edge connects this {entity_type.lower()} to a {neighbour_type.lower()}; "
                          f"that leg cannot be determined from stored evidence.",
                "would_need": would_need})
    # The release -> workload leg is never evidenced (no producer links a
    # release to a workload); an advisory/component/scan question that
    # reaches a release must still name it as unknown.
    if entity_type in ("ADVISORY", "COMPONENT", "SBOM_SCAN") and not affected["workloads"]:
        if not any(u["missing_link"] == "release -> workload" for u in unknown):
            unknown.append({
                "missing_link": "release -> workload",
                "reason": "No edge connects this release to a workload; a release's blast radius "
                          "on workloads cannot be determined from stored evidence.",
                "would_need": "CONTAINS or DEPENDS_ON edge from a workload to this release"})
    if entity_type == "ADVISORY" and not affected["contracts"] and not affected["analyses"]:
        unknown.append({
            "missing_link": "advisory -> contract/analysis",
            "reason": "No stored edge links an advisory (or component, or release) to a contract "
                      "or an analysis; advisory changes do not flag analyses without that evidence.",
            "would_need": "An evidenced release -> workload edge, then contract PROTECTS / analysis ASSESSES edges"})
    result = {
        "entity": {"type": entity_type, "id": canonical},
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "edges": out_edges,
        "affected": affected,
        "unknown": unknown,
    }
    if advisory_stale:
        result["advisory_freshness"] = "stale"
    return result
