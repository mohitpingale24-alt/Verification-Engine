"""Data source lifecycle: creation, connection testing, scheduled and manual
collection, drift detection, inventory promotion and SBOM scanning."""
from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

logger = logging.getLogger("cloudsentinel.data_collection.service")

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError

from ..database import (AdvisoryCache, Analysis, CollectedResource, CollectionRun, DataSource, Incident, Inventory,
                        Job, RecoveryContract, ReleaseRebuild, ResourceObservation, SbomComponent,
                        SbomScan, TelemetryEvent, User, VulnerabilityFinding,
                        VulnerabilityFindingReview, Workspace, audit, iso)
from ..job_admission import reserve_job_admission
from ..gaps_notify import notify
from ..relationships import (canonical_component_id, is_service_identity, canonical_resource_id as _canonical_resource_id,
                             impact_for as _impact_for)
from ..relationships import (invalidate_edges_by_evidence, restore_invalidated_edges,
                             supersede_edges_for_resource, write_relationships)
from ..schemas import InventoryPayload
from ..secrets import seal, unseal
from ..worker import Cancelled
from . import adapters, destinations, sbom as sbom_module
from .boundaries import validate_filesystem_path
from .limits import MAX_TELEMETRY_EVENTS_PER_RUN
from .redact import redact_dsn, redact_obj, redact_text

KINDS = {"local_directory", "git_repo", "sqlite_db", "postgres_db", "container_env", "app_logs", "mac_listeners",
         "mac_process_identity", "mac_docker_network", "mac_interfaces", "mac_local_directory", "mac_service_identity",
         "release_artifacts", "backup_repo", "sbom_import", "cloud_import", "vuln_intel"}
ADVISORY_MAX_AGE_SECONDS = sbom_module.ADVISORY_MAX_AGE_SECONDS


def stable_id(kind: str, source_id: str, external_id: str) -> str:
    return hashlib.sha256(f"{kind}\n{source_id}\n{external_id}".encode()).hexdigest()


def content_hash(details: dict) -> str:
    canonical = json.dumps(details, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def _now() -> float:
    return time.time()


def config_for_source(source: DataSource, secret: str) -> dict:
    config = dict(source.config or {})
    if source.config_sealed:
        if source.kind == "postgres_db":
            config["dsn"] = unseal(source.config_sealed, secret)
        else:
            # F5: a secret-bearing path was sealed at creation; the stored
            # config copy holds only the redacted display value.
            config["path"] = unseal(source.config_sealed, secret)
    return config


def data_source_view(record: DataSource) -> dict:
    return {"id": record.id, "kind": record.kind, "name": record.name, "status": record.status,
            "enabled": record.enabled, "schedule_seconds": record.schedule_seconds,
            "last_success_at": iso(record.last_success_at), "last_error": record.last_error,
            "coverage": record.coverage, "config_summary": redact_obj(record.config or {}),
            # Migration 0014: True while a postgres source's destination
            # is not authorized by the allowlist (revoked after creation
            # or never allowlisted). Set by check_postgres_source on
            # every test/sync/connect; cleared when it authorizes again.
            "destination_revoked": bool(getattr(record, "destination_revoked", False)),
            "created_at": iso(record.created_at), "updated_at": iso(record.updated_at)}


def collection_run_view(record: CollectionRun) -> dict:
    return {"id": record.id, "source_id": record.source_id, "status": record.status,
            "started_at": iso(record.started_at), "finished_at": iso(record.finished_at),
            "discovered": record.discovered, "new_count": record.new_count,
            "changed_count": record.changed_count, "removed_count": record.removed_count,
            "inventory_id": record.inventory_id, "summary": record.summary, "error": record.error}


def collected_resource_view(record: CollectedResource) -> dict:
    return {"id": record.id, "source_id": record.source_id, "kind": record.kind,
            "external_id": record.external_id, "name": record.name,
            "content_sha256": record.content_sha256, "first_seen_at": iso(record.first_seen_at),
            "last_seen_at": iso(record.last_seen_at), "last_change": record.last_change,
            "details": record.details}


def telemetry_view(record: TelemetryEvent) -> dict:
    return {"id": record.id, "source_id": record.source_id, "kind": record.kind,
            "resource_id": record.resource_id, "message": record.message,
            "details": record.details, "created_at": iso(record.created_at)}


def canonical_resource_id(kind, external_id: str | None = None) -> str:
    """The single canonical identity for a collected resource.

    Step 2a (P1): the two G3 helpers are merged in
    ``backend.app.relationships`` — this function delegates to that one
    canonicalizer, which is also the writer of every resource edge
    endpoint. Stored snapshot ids are still NOT rewritten: cloud payloads
    keep their native ids because contract bodies reference snapshot
    resource ids verbatim and the engine/Twin key off the stored ids.
    The canonical form is the comparison key and the stored edge
    endpoint. Idempotent for ids that already carry the canonical prefix.
    """
    return _canonical_resource_id(kind, external_id)


def canonical_snapshot_resource_id(resource: dict) -> str:
    """Canonical identity of a resource as stored in a snapshot payload.

    Folded into ``canonical_resource_id`` (same function, dict form):
    local snapshots already store canonical ids; cloud snapshots store
    native ids, which canonicalise to local://{type}/{id}.
    """
    return _canonical_resource_id(resource)


def sbom_scan_view(record: SbomScan, findings=None) -> dict:
    result = {"id": record.id, "source_id": record.source_id, "target": redact_text(record.target or ""),
              "tool": record.tool, "tool_version": record.tool_version, "status": record.status,
              "component_count": record.component_count, "finding_count": record.finding_count,
              "advisory_fetched_at": iso(record.advisory_fetched_at), "advisory_stale": record.advisory_stale,
              "correction_notice": record.correction_notice,
              "sbom_sha256": record.sbom_sha256, "created_at": iso(record.created_at),
              "finished_at": iso(record.finished_at)}
    if findings is not None:
        result["findings"] = findings
    return result


def create_data_source(factory, body, user_id: str, secret: str, settings=None) -> DataSource:
    path = (body.path or "").strip() if body.path else None
    config, sealed = {}, None
    if body.kind == "postgres_db":
        try:
            adapters.validate_postgres_dsn(body.dsn or "")
        except ValueError as exc:
            # R4-L1: a create-time DSN shape rejection (forbidden keyword
            # host / hostaddr / target_session_attrs / sslmode=disable)
            # is a denied destination attempt like any allowlist
            # rejection — write the deny row, matching the approval-path
            # pattern (Task I02) and the allowlist path below. The helper
            # stores counts only, never a credential; an unparseable DSN
            # yields no host attribution instead of failing. The 422
            # itself is unchanged (same message, same status, 0 rows).
            destinations.record_destination_denial(factory, body.dsn or "", user_id, str(exc))
            raise
        # Migration 0014 (POLICY CHANGE): the r4 public-only check is
        # REPLACED by allowlist authorization — a DSN whose effective
        # destination is not in the allowlist is rejected here, before
        # any row is stored (422, 0 rows stored), even if it is public.
        # A denial audit row is written for the rejected attempt.
        try:
            destinations.validate_source_dsn(factory, body.dsn or "")
        except ValueError as exc:
            destinations.record_destination_denial(factory, body.dsn or "", user_id, str(exc))
            raise
        config = redact_dsn(body.dsn or "")
        sealed = seal(body.dsn or "", secret)
    elif body.kind == "mac_docker_network":
        config = {"docker_network_id": body.docker_network_id}
    elif path:
        validate_filesystem_path(path, settings=settings, factory=factory)
        # F5: follow the DSN precedent — if the path carries a detectable
        # secret, store only the redacted display copy in config and seal
        # the real path in config_sealed (unsealed by config_for_source).
        # Secret-free paths are stored raw exactly as before, so discover()
        # keeps working for real directories with token-like names.
        if redact_text(path) != path:
            config = {"path": redact_text(path)}
            sealed = seal(path, secret)
        else:
            config = {"path": path}
    source = DataSource(name=body.name, kind=body.kind, config=config, config_sealed=sealed,
                        status="never_synced", enabled=body.enabled, schedule_seconds=body.schedule_seconds,
                        next_due_at=_now() + body.schedule_seconds if body.schedule_seconds else None,
                        coverage={}, created_by=user_id)
    with factory() as db:
        db.add(source)
        db.flush()
        audit(db, user_id, "data_source.created", source.id, {"kind": body.kind})
        db.commit()
        return db.get(DataSource, source.id)


class SourceRemovalConflict(ValueError):
    pass


def remove_data_source(factory, source_id: str, user_id: str) -> dict | None:
    """Delete a source and everything it owns in one transaction.

    Inventories promoted from the source and all audit rows are preserved.
    Queued collection jobs for the source are cancelled; a running collection
    job refuses the removal with SourceRemovalConflict.
    """
    with factory() as db:
        source = db.get(DataSource, source_id)
        if source is None:
            return None
        running = [job for job in db.scalars(select(Job).where(
            Job.kind == "collection", Job.status == "running")).all()
            if (job.params or {}).get("source_id") == source_id]
        if running:
            raise SourceRemovalConflict("Data source has a running collection job")
        run_ids = [row[0] for row in db.execute(
            select(CollectionRun.id).where(CollectionRun.source_id == source_id)).all()]
        resource_ids = [row[0] for row in db.execute(
            select(CollectedResource.id).where(CollectedResource.source_id == source_id)).all()]
        scan_ids = [row[0] for row in db.execute(
            select(SbomScan.id).where(SbomScan.source_id == source_id)).all()]
        preserved = len({row[0] for row in db.execute(
            select(CollectionRun.inventory_id).where(
                CollectionRun.source_id == source_id,
                CollectionRun.inventory_id.is_not(None))).all()})
        cancelled = 0
        for job in db.scalars(select(Job).where(
                Job.kind == "collection", Job.status == "queued")).all():
            if (job.params or {}).get("source_id") == source_id:
                job.status = "cancelled"
                job.finished_at = _now()
                job.message = "Cancelled"
                audit(db, user_id, "job.collection.cancelled", job.id,
                      {"source_id": source_id, "reason": "data_source.removed"})
                cancelled += 1
        for job in db.scalars(select(Job).where(
                Job.kind == "sbom_scan", Job.status == "queued")).all():
            if (job.params or {}).get("scan_id") in scan_ids:
                job.status = "cancelled"
                job.finished_at = _now()
                job.message = "Cancelled"
                audit(db, user_id, "job.sbom_scan.cancelled", job.id,
                      {"source_id": source_id, "reason": "data_source.removed"})
                cancelled += 1
        removed = {}
        # Step 2a follow-up (1b): a deleted source leaves NO orphan
        # relationships. Design §8.1 supersedes COLLECTED_FROM edges for
        # the source; the resource-removed rule supersedes every other
        # active edge touching a deleted resource. Rows survive as
        # superseded history — nothing is deleted from the edge table.
        from ..database import DomainRelationship
        deleted_canonicals = {canonical_resource_id(row[0], row[1]) for row in db.execute(
            select(CollectedResource.kind, CollectedResource.external_id).where(
                CollectedResource.source_id == source_id)).all()}
        evidence_ids = set(run_ids) | set(scan_ids)
        orphan_count = 0
        for edge in db.scalars(select(DomainRelationship).where(
                DomainRelationship.status == "active")).all():
            touches_resource = (
                (edge.source_type == "RESOURCE" and edge.source_id in deleted_canonicals)
                or (edge.target_type == "RESOURCE" and edge.target_id in deleted_canonicals))
            # Edges whose endpoint IS a deleted run/scan/source (DERIVED_FROM
            # inventory -> run is evidenced by the inventory, so the
            # evidence check above misses it; COLLECTED_FROM run -> source
            # names the source itself).
            touches_deleted_endpoint = (
                (edge.source_type in ("COLLECTION_RUN", "SBOM_SCAN")
                 and edge.source_id in evidence_ids)
                or (edge.target_type in ("COLLECTION_RUN", "SBOM_SCAN")
                    and edge.target_id in evidence_ids)
                or (edge.source_type == "DATA_SOURCE" and edge.source_id == source_id)
                or (edge.target_type == "DATA_SOURCE" and edge.target_id == source_id))
            if edge.evidence_id in evidence_ids or touches_resource or touches_deleted_endpoint:
                edge.status = "superseded"
                edge.updated_at = _now()
                edge.invalidation_reason = "data_source_removed"
                orphan_count += 1
        if orphan_count:
            # Folded into the data_source.deleted audit below (not a
            # separate row: B.1 pins the removal to exactly one audit row).
            removed["edges_superseded"] = orphan_count
        # A1 (wave-2 item-6 fix): findings carry dependents the delete
        # below did not clear. A reviewed finding's review row
        # (vulnerability_finding_reviews.finding_id) and any incident
        # created from the finding (incidents.finding_id) both FK to the
        # finding, so the findings delete failed with a FK violation
        # (HTTP 500, transaction rolled back). Reviews are owned by the
        # finding and go with it. Incidents are investigation records
        # with their own lifecycle, so their nullable links are cleared
        # and the incident is kept — the same for incidents that name
        # the source itself (incidents.source_id, set by scan failures
        # and operator reports). A release rebuild keeps its row; only
        # its rescan link (release_rebuilds.sbom_scan_id) is cleared.
        finding_ids = [row[0] for row in db.execute(
            select(VulnerabilityFinding.id).where(
                VulnerabilityFinding.scan_id.in_(scan_ids))).all()]
        removed["vulnerability_finding_reviews"] = db.execute(
            delete(VulnerabilityFindingReview).where(
                VulnerabilityFindingReview.finding_id.in_(finding_ids))).rowcount
        removed["incidents_unlinked"] = db.execute(
            update(Incident).where(or_(
                Incident.finding_id.in_(finding_ids),
                Incident.source_id == source_id)).values(
                    finding_id=None, source_id=None)).rowcount
        removed["release_rebuilds_unlinked"] = db.execute(
            update(ReleaseRebuild).where(
                ReleaseRebuild.sbom_scan_id.in_(scan_ids)).values(
                    sbom_scan_id=None)).rowcount
        removed["vulnerability_findings"] = db.execute(delete(VulnerabilityFinding).where(
            VulnerabilityFinding.scan_id.in_(scan_ids))).rowcount
        removed["sbom_components"] = db.execute(delete(SbomComponent).where(
            SbomComponent.scan_id.in_(scan_ids))).rowcount
        removed["sbom_scans"] = db.execute(delete(SbomScan).where(
            SbomScan.source_id == source_id)).rowcount
        removed["telemetry_events"] = db.execute(delete(TelemetryEvent).where(
            TelemetryEvent.source_id == source_id)).rowcount
        removed["resource_observations"] = db.execute(delete(ResourceObservation).where(
            or_(ResourceObservation.run_id.in_(run_ids),
                ResourceObservation.resource_id.in_(resource_ids)))).rowcount
        removed["collected_resources"] = db.execute(delete(CollectedResource).where(
            CollectedResource.source_id == source_id)).rowcount
        removed["collection_runs"] = db.execute(delete(CollectionRun).where(
            CollectionRun.source_id == source_id)).rowcount
        db.delete(source)
        audit(db, user_id, "data_source.deleted", source_id,
              {"removed": removed, "inventories_preserved": preserved, "cancelled_jobs": cancelled})
        db.commit()
        return {"removed": removed, "inventories_preserved": preserved, "cancelled_jobs": cancelled}


def test_connection(factory, source_id: str, secret: str, settings=None, user_id: str | None = None) -> dict:
    with factory() as db:
        source = db.get(DataSource, source_id)
        if source is None:
            return {"status": "failed", "latency_ms": 0, "detail": "Data source not found", "discovered": None}
        config = config_for_source(source, secret)
        kind, name = source.kind, source.name
    if kind == "postgres_db":
        # Migration 0014: re-validate against the allowlist at test
        # time — a destination revoked after the source was created
        # refuses here, flags the source, and writes a denial audit
        # row. The connection itself re-validates again inside
        # _postgres_query (re-resolution at connect time).
        ok, reason = destinations.check_postgres_source(factory, source, secret, user_id)
        if not ok:
            return {"status": "failed", "latency_ms": 0, "detail": reason, "discovered": None}
    if kind != "postgres_db" and config.get("path"):
        try:
            validate_filesystem_path(config["path"], settings=settings, factory=factory)
        except ValueError as exc:
            return {"status": "failed", "latency_ms": 0, "detail": str(exc), "discovered": None}
    if kind == "vuln_intel":
        reachable, detail = sbom_module.osv_probe()
        return {"status": "ok" if reachable else "failed", "latency_ms": 0, "detail": detail, "discovered": None}
    result = adapters.discover(kind, config, probe=True, settings=settings, factory=factory)
    if kind == "postgres_db" and result["status"] == "ok":
        destinations.record_destination_use(factory, config.get("dsn") or "", user_id)
    return {"status": result["status"], "latency_ms": result["latency_ms"], "detail": result["detail"],
            "discovered": len(result["resources"]) if result["status"] == "ok" else None}


def _build_inventory_payload(result):
    """Build the inventory payload dict for a discovery result.

    Extracted from _promote_inventory so run_collection can validate the
    payload *before* persisting any discovered resources: if promotion
    would fail validation, the run fails with nothing committed (D2
    all-or-nothing), instead of leaving CollectedResource rows behind
    for a run that produced no inventory.
    """
    payload = result.get("inventory_payload")
    if payload is not None:
        return payload
    resources = []
    for item in result["resources"]:
        resources.append({"id": f"local://{item['kind']}/{item['external_id']}", "type": item["kind"],
                          "account_id": "local", "region": "local", "name": item["name"],
                          "properties": item.get("details", {}), "tags": {}, "evidence": {}})
    relationships = []
    seen = {r["id"] for r in resources}
    for item in result["resources"]:
        source_id_value = f"local://{item['kind']}/{item['external_id']}"
        for rel in item.get("relationships", []):
            target_id = f"local://{rel['target_kind']}/{rel['target_external_id']}"
            if target_id in seen:
                # L6: local adapters attach a "contains" entry to the CHILD
                # (a file names its directory, a table its database), so
                # the entry as written reads child -> parent. The design
                # (RELATIONSHIP_MODEL_DESIGN.md §4.2) and the Twin both
                # read CONTAINS as parent -> child (directory -> file,
                # db -> table), and the writer tests already pin that
                # direction — so flip "contains" here, in the one place
                # that turns adapter entries into payload relationships
                # (and, via promotion, into stored edges). Other kinds
                # (depends_on / encrypted_by / stored_in) are NOT flipped:
                # the engine reads them child -> dependency
                # (related(backup, "encrypted_by") -> keys).
                if rel["kind"] == "contains":
                    relationships.append({"source": target_id, "target": source_id_value,
                                          "kind": rel["kind"]})
                else:
                    relationships.append({"source": source_id_value, "target": target_id,
                                          "kind": rel["kind"]})
    return {"account_id": "local", "regions": ["local"],
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "source": "import", "resources": resources, "principals": [],
            "relationships": relationships, "gaps": result.get("gaps", [])}


def _promote_inventory(factory, source_id, run_id, result, user_id, db=None):
    """Promote discovered resources to an inventory snapshot.

    When `db` is given, the promotion joins the caller's transaction and
    does not commit — so a promotion failure rolls the persisted
    resources back with it, and a run that produces no inventory leaves
    no CollectedResource rows behind. Otherwise it runs in its own
    session and commits.
    """
    payload = InventoryPayload.model_validate(_build_inventory_payload(result)).model_dump(mode="json")
    if db is None:
        with factory() as session:
            record_id = _promote_inventory(factory, source_id, run_id, result, user_id, db=session)
            session.commit()
            return record_id
    source = db.get(DataSource, source_id)
    run = db.get(CollectionRun, run_id)
    if source is None or run is None:
        raise ValueError("Data source was removed")
    record = Inventory(name=f"{source.name} · {datetime.now(timezone.utc).date().isoformat()}",
                       account_id=payload["account_id"], regions=payload["regions"], source="collection",
                       collector_kind=source.kind, payload=payload, resource_count=len(payload["resources"]),
                       gap_count=len(payload["gaps"]), created_by=user_id)
    db.add(record)
    db.flush()
    run.inventory_id = record.id
    audit(db, user_id, "inventory.promoted", record.id, {"source_id": source_id, "run_id": run_id})
    # Step 2a (P1) — producer discovery_promotion / cloud_import:
    # declared relationships from the payload (closed kinds only;
    # unknown kinds are skipped and counted, never coerced),
    # DERIVED_FROM inventory -> run, SUPERSEDES inventory -> previous
    # inventory promoted from the same source. Same transaction as
    # the promotion; a writer rejection rolls the promotion back.
    known_ids = {canonical_resource_id(r) for r in payload["resources"]}
    kind_map = {"contains": "CONTAINS", "depends_on": "DEPENDS_ON",
                "encrypted_by": "ENCRYPTED_BY", "stored_in": "STORED_IN"}
    edges = []
    skipped_kinds = set()
    by_stored_id = {r["id"]: r for r in payload["resources"]}
    for rel in payload.get("relationships", []):
        mapped = kind_map.get(str(rel.get("kind") or ""))
        if mapped is None:
            skipped_kinds.add(str(rel.get("kind") or ""))
            continue
        src_res, tgt_res = by_stored_id.get(rel.get("source")), by_stored_id.get(rel.get("target"))
        if src_res is None or tgt_res is None:
            continue
        edges.append({"source_type": "RESOURCE", "source_id": rel["source"],
                      "source_kind": src_res["type"],
                      "rel_type": mapped, "target_type": "RESOURCE",
                      "target_id": rel["target"], "target_kind": tgt_res["type"],
                      "stale_after_seconds": 604800})
    edges.append({"source_type": "INVENTORY", "source_id": record.id,
                  "rel_type": "DERIVED_FROM", "target_type": "COLLECTION_RUN",
                  "target_id": run_id})
    previous = db.scalars(select(CollectionRun).where(
        CollectionRun.source_id == source_id,
        CollectionRun.inventory_id.is_not(None),
        CollectionRun.inventory_id != record.id).order_by(
        CollectionRun.created_at.desc(), CollectionRun.id.desc()).limit(1)).first()
    if previous is not None:
        edges.append({"source_type": "INVENTORY", "source_id": record.id,
                      "rel_type": "SUPERSEDES", "target_type": "INVENTORY",
                      "target_id": previous.inventory_id})
    write_relationships(db, producer="cloud_import" if payload.get("source") == "import"
                        else "discovery_promotion",
                        producer_ref=run_id, evidence_id=record.id,
                        evidence_kind="inventory", edges=edges,
                        known_resource_ids=known_ids, actor=user_id)
    if skipped_kinds:
        audit(db, user_id, "relationship.skipped_kinds", record.id,
              {"kinds": sorted(skipped_kinds)})
    return record.id


def _reassessment_contracts(factory, changed_ids):
    """Contracts whose assessed snapshot contains a changed resource.

    Step 2a (P1) NOTE — the payload intersection is the rule, NOT an
    edge query. An earlier draft derived the contract set from PROTECTS /
    BACKS_UP edges, but that is lossy: a contract also depends on
    resources with no contract edge (``required_key_ids`` such as the
    KMS key, the compromised principal, the restore destination), so a
    key change never flagged its contract and the G3 gate tests failed.
    The snapshot payload is the contract's assessed evidence, and the
    intersection over it is exact and complete. Edges remain the source
    for the impact query, eligibility, and invalidation — just not for
    finding which contracts a change touches.
    """
    if not changed_ids:
        return []
    with factory() as db:
        return _reassessment_contracts_legacy(db, changed_ids)


def _reassessment_contracts_legacy(db, changed_ids):
    contracts = db.scalars(select(RecoveryContract)).all()
    flagged = []
    for contract in contracts:
        snapshot = db.get(Inventory, contract.snapshot_id)
        if snapshot is None:
            continue
        resource_ids = {canonical_snapshot_resource_id(r)
                        for r in snapshot.payload.get("resources", [])}
        if resource_ids & changed_ids:
            flagged.append(contract.id)
    return flagged


def _mark_flagged_analyses_stale(db, contract_ids, run_id: str, user_id: str,
                                 reason: str | None = None) -> list[str]:
    """Mark analyses of flagged contracts stale without deleting evidence.

    The analysis row, its status, result and contract snapshot are left
    untouched (historical evidence is preserved); only summary gains an
    explicit reassessment_needed flag, the run that detected the drift,
    and a human-readable reason, so outdated results are never presented
    as current. A fresh assessment creates a new Analysis row. Returns
    the marked analysis ids.
    """
    if not contract_ids:
        return []
    marked = []
    for analysis in db.scalars(select(Analysis).where(
            Analysis.contract_id.in_(contract_ids))).all():
        summary = dict(analysis.summary or {})
        if summary.get("reassessment_needed") is True and summary.get("stale_as_of_run_id") == run_id:
            continue
        summary["reassessment_needed"] = True
        summary["stale_as_of_run_id"] = run_id
        summary["stale_reason"] = reason or (
            "A resource in the assessed snapshot changed after this assessment; "
            "reassess before relying on this result.")
        analysis.summary = summary
        marked.append(analysis.id)
        audit(db, user_id, "analysis.marked_stale", analysis.id,
              {"contract_id": analysis.contract_id, "run_id": run_id})
        # Final-gaps (worker C): a flagged-stale assessment is an
        # invalidated assessment — notify alongside the audit row,
        # once per (analysis, run).
        notify(db, kind="analysis_invalidated",
               title="Assessment flagged stale — reassessment needed",
               body=(summary["stale_reason"] +
                     " Reassess before relying on this result."),
               link=f"#/assessments/{analysis.id}", record_id=analysis.id,
               dedupe_key=f"analysis_invalidated:{analysis.id}:{run_id}",
               user_id=user_id or None)
    return marked


def _mark_run_removed(db, run_id: str) -> bool:
    """Mark a run failed because its source was removed; False if the run is gone too."""
    run = db.get(CollectionRun, run_id)
    if run is None:
        return False
    run.status = "failed"
    run.finished_at = _now()
    run.error = "Data source was removed"
    run.summary = {"errors": ["Data source was removed"], "unsupported": []}
    db.commit()
    return True


def _cancel_run(factory, run_id: str, user_id: str) -> None:
    """Mark a run cancelled (e.g. the job was cancelled mid-collection)."""
    with factory() as db:
        run = db.get(CollectionRun, run_id)
        if run is None:
            return
        run.status = "cancelled"
        run.finished_at = _now()
        run.error = "Cancelled"
        audit(db, user_id, "data_source.collection.cancelled", run.source_id, {"run_id": run_id})
        db.commit()


def _mark_scan_cancelled(db, scan_id: str, user_id: str) -> None:
    """Mark a scan cancelled in an already-open session (no commit).

    Split out of _cancel_scan so the queued-cancel path in main.cancel()
    can terminate the scan row in the same transaction that cancels the
    job: opening a second session there deadlocks on SQLite, because the
    uncommitted job update holds the write lock.
    """
    scan = db.get(SbomScan, scan_id)
    if scan is None:
        return
    scan.status = "cancelled"
    scan.finished_at = _now()
    scan.error = "Cancelled"
    audit(db, user_id, "sbom_scan.cancelled", scan_id, {})


def _cancel_scan(factory, scan_id: str, user_id: str) -> None:
    """Mark a scan cancelled (e.g. the job was cancelled mid-scan)."""
    with factory() as db:
        _mark_scan_cancelled(db, scan_id, user_id)
        db.commit()


def run_collection(factory, source_id: str, user_id: str, secret: str, progress=None, settings=None,
                   on_cancel=None) -> str:
    started = _now()
    try:
        with factory() as db:
            source = db.get(DataSource, source_id)
            if source is None:
                raise ValueError("Data source not found")
            run = CollectionRun(source_id=source_id, status="running", started_at=started, created_by=user_id)
            db.add(run)
            db.flush()
            run_id = run.id
            db.commit()
    except IntegrityError:
        raise ValueError("Data source was removed") from None
    if progress:
        try:
            progress(5, "Discovering resources")
        except Cancelled:
            _cancel_run(factory, run_id, user_id)
            raise
    try:
        with factory() as db:
            source = db.get(DataSource, source_id)
            if source is None:
                _mark_run_removed(db, run_id)
                return run_id
            if not source.enabled:
                # Paused after the job was queued: do not discover. The
                # Cancelled handler marks the run and its job cancelled.
                raise Cancelled()
            config = config_for_source(source, secret)
            kind, name = source.kind, source.name
        if kind == "postgres_db":
            # Migration 0014: re-validate at sync time, before any
            # discovery — a destination revoked after the source was
            # created refuses the sync (the run below fails via this
            # raise), flags the source, and writes a denial audit row.
            ok, reason = destinations.check_postgres_source(factory, source, secret, user_id)
            if not ok:
                raise ValueError(reason)
        if kind != "postgres_db" and config.get("path"):
            validate_filesystem_path(config["path"], settings=settings, factory=factory)
        if kind == "vuln_intel":
            result = _refresh_advisories_for_known_components(factory, source_id, user_id=user_id)
        else:
            result = adapters.discover(kind, config, settings=settings, factory=factory, on_cancel=on_cancel)
        if result["status"] != "ok":
            error = redact_text(result["detail"])[:500]
            with factory() as db:
                run = db.get(CollectionRun, run_id)
                if run is None:
                    return run_id
                run.status = "failed"
                run.finished_at = _now()
                run.error = error
                run.summary = {"errors": [error], "unsupported": [result["detail"]] if result["status"] == "unsupported" else []}
                source = db.get(DataSource, source_id)
                if source is not None:
                    source.status = "unsupported" if result["status"] == "unsupported" else "error"
                    source.last_error = error
                    source.updated_at = _now()
                audit(db, user_id, "data_source.collection.failed", source_id, {"run_id": run_id})
                db.commit()
            return run_id
        if progress:
            progress(50, "Comparing discovered resources with previous observations")
        # D2 all-or-nothing: validate the inventory payload that promotion
        # would store *before* persisting any discovered resource. If
        # validation fails here the run fails with zero CollectedResource
        # rows, zero observations and no inventory — a rejected import
        # never half-commits. (Promotion itself re-validates; this check
        # only moves the failure earlier, before the first commit.)
        if result["resources"]:
            InventoryPayload.model_validate(_build_inventory_payload(result))
        if result["resources"] and progress:
            # Pre-promotion checkpoint: fires before the persistence /
            # promotion transaction opens, so a cancel here leaves no
            # inventory and no resources. It must stay outside the session
            # — the worker's progress callback writes the Job row, which
            # would deadlock against this session's open write lock.
            progress(80, "Promoting discovered resources to an inventory snapshot")
        now = _now()
        seen_ids = set()
        new_count = changed_count = 0
        changed_resource_ids = set()
        removed_resource_ids = set()
        known_resource_ids = set()
        with factory() as db:
            source = db.get(DataSource, source_id)
            run = db.get(CollectionRun, run_id)
            if source is None or run is None:
                if run is not None:
                    _mark_run_removed(db, run_id)
                return run_id
            for item in result["resources"]:
                if on_cancel is not None and on_cancel():
                    raise Cancelled()
                resource_id = stable_id(item["kind"], source_id, item["external_id"])
                seen_ids.add(resource_id)
                details = redact_obj(item.get("details") or {})
                digest = content_hash(details)
                existing = db.get(CollectedResource, resource_id)
                if existing is None:
                    change = "new"
                    new_count += 1
                    db.add(CollectedResource(id=resource_id, source_id=source_id, kind=item["kind"],
                                             external_id=item["external_id"], name=item["name"],
                                             content_sha256=digest, first_seen_at=now, last_seen_at=now,
                                             last_change="new", details=details))
                elif existing.content_sha256 != digest:
                    change = "changed"
                    changed_count += 1
                    existing.content_sha256 = digest
                    existing.last_seen_at = now
                    existing.last_change = "changed"
                    existing.details = details
                    existing.name = item["name"]
                else:
                    change = "unchanged"
                    existing.last_seen_at = now
                if change in ("new", "changed"):
                    changed_resource_ids.add(canonical_resource_id(item["kind"], item["external_id"]))
                known_resource_ids.add(canonical_resource_id(item["kind"], item["external_id"]))
                db.add(ResourceObservation(resource_id=resource_id, run_id=run_id, change_kind=change,
                                           content_sha256=digest,
                                           payload={"kind": item["kind"], "external_id": item["external_id"],
                                                    "name": item["name"], "details": details},
                                           observed_at=now))
            previous = db.scalars(select(CollectedResource).where(
                CollectedResource.source_id == source_id)).all()
            removed_count = 0
            for old in previous:
                if old.id not in seen_ids and old.last_change != "removed":
                    old.last_change = "removed"
                    old.last_seen_at = now
                    removed_count += 1
                    removed_resource_ids.add(canonical_resource_id(old.kind, old.external_id))
                    changed_resource_ids.add(canonical_resource_id(old.kind, old.external_id))
                    db.add(ResourceObservation(resource_id=old.id, run_id=run_id, change_kind="removed",
                                               content_sha256=old.content_sha256,
                                               payload={"kind": old.kind, "external_id": old.external_id,
                                                        "name": old.name, "details": old.details},
                                               observed_at=now))
            for event in result.get("telemetry", [])[:MAX_TELEMETRY_EVENTS_PER_RUN]:
                db.add(TelemetryEvent(source_id=source_id, kind=event["kind"], resource_id=event.get("resource_id"),
                                      message=redact_text(event["message"]),
                                      details=redact_obj(event.get("details") or {})))
            # Step 2a (P1) — producer collection_persistence: COLLECTED_FROM
            # edges for every observed resource and for the run itself,
            # in the same transaction as the persistence loop.
            collected_edges = [
                {"source_type": "SERVICE_IDENTITY" if is_service_identity(cid, source.kind) else "RESOURCE",
                 "source_id": cid, "rel_type": "COLLECTED_FROM",
                 "target_type": "DATA_SOURCE", "target_id": source_id}
                for cid in sorted(known_resource_ids)]
            collected_edges.append({"source_type": "COLLECTION_RUN", "source_id": run_id,
                                    "rel_type": "COLLECTED_FROM", "target_type": "DATA_SOURCE",
                                    "target_id": source_id})
            if collected_edges:
                write_relationships(db, producer="collection_persistence",
                                    producer_ref=run_id, evidence_id=run_id,
                                    evidence_kind="collection_run", edges=collected_edges,
                                    known_resource_ids=known_resource_ids, actor=user_id)
            # Removed resources: their active edges end by supersession.
            for removed_id in sorted(removed_resource_ids):
                service_source = source_id if is_service_identity(removed_id, source.kind) else None
                supersede_edges_for_resource(db, removed_id, reason="resource_removed",
                                             service_source_id=service_source)
            run.discovered = len(result["resources"])
            run.new_count = new_count
            run.changed_count = changed_count
            run.removed_count = removed_count
            # Promotion shares this transaction: a promotion failure rolls
            # the persisted resources back with it, so a run that produces
            # no inventory leaves no CollectedResource rows behind. The
            # source was verified at the top of this session, so no second
            # existence check is needed here.
            inventory_id = None
            if result["resources"]:
                if on_cancel is not None and on_cancel():
                    raise Cancelled()
                inventory_id = _promote_inventory(factory, source_id, run_id, result, user_id, db=db)
            db.commit()
        flagged = _reassessment_contracts(factory, changed_resource_ids)
        with factory() as db:
            run = db.get(CollectionRun, run_id)
            source = db.get(DataSource, source_id)
            if run is None or source is None:
                if run is not None:
                    _mark_run_removed(db, run_id)
                return run_id
            run.status = "succeeded"
            run.finished_at = _now()
            run.inventory_id = inventory_id
            run.summary = {"reassessment_needed": bool(flagged), "contract_ids": flagged,
                           "errors": [], "unsupported": []}
            _mark_flagged_analyses_stale(db, flagged, run_id, user_id)
            source.status = "ok"
            source.last_success_at = _now()
            source.last_error = None
            source.updated_at = _now()
            kinds = sorted({item["kind"] for item in result["resources"]})
            source.coverage = {"resources": len(result["resources"]), "kinds": kinds,
                               "new": new_count, "changed": changed_count, "removed": removed_count,
                               "gaps": len(result.get("gaps", []))}
            audit(db, user_id, "data_source.collection.completed", source_id,
                  {"run_id": run_id, "discovered": len(result["resources"])})
            db.commit()
        if kind == "postgres_db":
            destinations.record_destination_use(factory, config.get("dsn") or "", user_id)
        return run_id
    except Cancelled:
        _cancel_run(factory, run_id, user_id)
        raise
    except Exception as exc:
        error = redact_text(f"{type(exc).__name__}: {exc}")[:500]
        with factory() as db:
            run = db.get(CollectionRun, run_id)
            if run is not None:
                run.status = "failed"
                run.finished_at = _now()
                run.error = error
                run.summary = {"errors": [error], "unsupported": []}
            source = db.get(DataSource, source_id)
            if source is not None:
                source.status = "error"
                source.last_error = error
                source.updated_at = _now()
            audit(db, user_id, "data_source.collection.failed", source_id, {"run_id": run_id})
            db.commit()
        return run_id


def _refresh_advisories_for_known_components(factory, source_id, user_id=None):
    with factory() as db:
        components = db.scalars(select(SbomComponent).order_by(SbomComponent.scan_id.desc()).limit(500)).all()
        known = {}
        for component in components:
            known[(component.ecosystem, component.name, component.version)] = {
                "name": component.name, "version": component.version, "ecosystem": component.ecosystem,
                "purl": component.purl, "digest": component.digest}
        rows = list(known.values())
    if not rows:
        return {"status": "ok", "detail": "No SBOM components are known yet; run an SBOM scan first",
                "resources": [], "gaps": [{"service": "vuln_intel", "operation": "coverage",
                                           "message": "No SBOM components are known yet; run an SBOM scan first",
                                           "region": None, "resource_id": None}], "telemetry": []}
    findings, fetched_at, stale = refresh_advisories(factory, rows)
    # Step 2a (P2): the refresh no longer ends at the cache. Findings are
    # propagated to VulnerabilityFinding rows on the latest scan that
    # evidences the component, AFFECTS edges are upserted, dependent
    # analyses are flagged stale where an evidenced chain exists, and a
    # reassessment is queued (deduped) for each flagged analysis.
    propagated = _propagate_refreshed_findings(factory, findings, user_id=user_id)
    detail = f"Advisory cache refreshed for {len(rows)} components; {len(findings)} findings" if not stale else \
        f"Advisory data is stale or unavailable for {len(rows)} components; findings are not reported as clean"
    return {"status": "ok", "detail": detail, "resources": [], "gaps": [],
            "telemetry": [{"kind": "log", "resource_id": None, "message": detail,
                           "details": {"components": len(rows), "findings": len(findings), "stale": stale,
                                       "propagated_findings": propagated}}]}


# B7 (Phase 6 verdict §2): the job-admission cap. main.save_job (the
# HTTP job-creation path) refuses new jobs with 429 once 50 jobs are
# queued/running; the same bound is honoured here so an advisory
# refresh can never saturate the queue — it queues what fits and
# records the rest as pending instead of 429-ing the refresh itself.
REASSESSMENT_QUEUE_CAP = 50


# Task 5 (NF1 verification): the reassessment dedup is check-then-insert
# (_existing_reassessment_job_id / queue_reassessment's triple check
# followed by an INSERT), and two concurrent refreshes could both miss
# and queue duplicate jobs for one analysis. This RLock serializes the
# check-and-insert in queue_reassessment, and _propagate holds it across
# each analysis's classify-and-queue step so the audit classification
# cannot go stale between the pre-check and the queue call either. An
# RLock (not a plain Lock) because _propagate's held section calls
# queue_reassessment, which acquires it again on the same thread.
# Task 5B: the lock is process-local — the cross-process arbitrator is
# the partial unique index on Job.dedupe_key (migration 0016), which
# queue_reassessment enforces via the IntegrityError path. The lock
# stays as the in-process fast path and the classification source.
_REASSESSMENT_QUEUE_LOCK = threading.RLock()


def _queued_or_running_job_count(factory) -> int:
    """Jobs currently occupying admission capacity (all kinds)."""
    with factory() as db:
        return db.scalar(select(func.count()).select_from(Job).where(
            Job.status.in_(["queued", "running"]))) or 0


def _existing_reassessment_job_id(factory, analysis_id: str):
    """Id of a queued/running reassessment for the analysis (any
    advisory/version), or None. The per-triple dedupe inside
    queue_reassessment cannot see this: a second advisory for the same
    analysis is a different triple and would queue a second job."""
    with factory() as db:
        for job in db.scalars(select(Job).where(
                Job.kind == "reassessment",
                Job.status.in_(["queued", "running"]))).all():
            if (job.params or {}).get("analysis_id") == analysis_id:
                return job.id
    return None


def _existing_reassessment_job_for_triple(factory, analysis_id: str,
                                          advisory_id: str, advisory_version: str):
    """(Job id, status) of a reassessment job for the exact (analysis,
    advisory, version) triple in any terminal-or-live status (queued /
    running / succeeded), or None.

    Task 5 (NF1 verification): queue_reassessment's triple dedup returns
    the existing job id for a SUCCEEDED job, and _propagate used to
    record that as a fresh queueing. The caller uses this to classify a
    dedup-to-a-completed-job (recorded as already_completed) before it
    ever calls queue_reassessment. Task 5B: the status is also what
    _propagate needs to classify a dedup that only resolves inside
    queue_reassessment (another process won the race) — queued/running
    vs succeeded.
    """
    with factory() as db:
        for job in db.scalars(select(Job).where(
                Job.kind == "reassessment")).all():
            existing = job.params or {}
            if (job.status in ("queued", "running", "succeeded")
                    and existing.get("analysis_id") == analysis_id
                    and existing.get("advisory_id") == advisory_id
                    and existing.get("advisory_version") == (advisory_version or "")):
                return (job.id, job.status)
    return None


def _existing_ambiguous_reassessment_job(factory, analysis_id: str,
                                         advisory_id: str, advisory_version: str):
    """(Job id, status) of a live reassessment job for the analysis whose
    advisory cannot be matched to a triple, or None.

    Task R05: legacy NULL-key rows whose params cannot be matched by
    triple (advisory_version missing or JSON null, advisory_id missing
    or null) are invisible to _existing_reassessment_job_for_triple, so
    the direct queue path could queue a second live job for the same
    analysis+advisory. A live row for this analysis whose advisory is
    unmatchable — its advisory_id is missing/null, or its advisory_id
    matches and its version is missing/null — might be this very
    triple, so it blocks the queue the same way an exact triple match
    does (fail-closed). Rows with no analysis_id at all cannot be tied
    to any analysis and never block; they fail at execution with a
    distinct error. Earliest (created_at, id) wins, so the result is
    deterministic.
    """
    with factory() as db:
        candidates = []
        for job in db.scalars(select(Job).where(
                Job.kind == "reassessment",
                Job.status.in_(["queued", "running", "succeeded"]))).all():
            params = job.params or {}
            if params.get("analysis_id") != analysis_id:
                continue
            adv = params.get("advisory_id")
            if adv is None:
                candidates.append(job)
            elif adv == advisory_id and params.get("advisory_version") is None:
                candidates.append(job)
        if not candidates:
            return None
        candidates.sort(key=lambda j: (j.created_at, j.id))
        first = candidates[0]
        return (first.id, first.status)


def _earlier_live_reassessment_twin(factory, job_id: str, params: dict):
    """Id of an EARLIER live reassessment job for the same triple, or None.

    Task R05: duplicate legacy rows for one triple both execute unless
    the later twin stands down. The triple is matched on params (keys
    and values alike — the twin may be NULL-keyed or keyed). "Earlier"
    by (created_at, id) is deterministic when two workers claim twins
    concurrently; a twin whose earlier row later fails is re-queued by
    the next refresh (failed never blocks), so standing down loses
    nothing. Rows with unmatchable params (missing advisory_version or
    advisory_id) are NOT twins by triple — the ambiguous pre-check in
    _queue_reassessment_detailed is what stops new jobs for those;
    here only exact-triple twins stand down.
    """
    params = params or {}
    analysis_id = params.get("analysis_id")
    advisory_id = params.get("advisory_id")
    advisory_version = params.get("advisory_version")
    if analysis_id is None or advisory_id is None or advisory_version is None:
        return None
    with factory() as db:
        self_row = db.get(Job, job_id)
        if self_row is None:
            return None
        self_key = (self_row.created_at, self_row.id)
        candidates = []
        for job in db.scalars(select(Job).where(
                Job.kind == "reassessment",
                Job.status.in_(["queued", "running", "succeeded"]))).all():
            if job.id == job_id:
                continue
            existing = job.params or {}
            if (existing.get("analysis_id") == analysis_id
                    and existing.get("advisory_id") == advisory_id
                    and existing.get("advisory_version") == advisory_version
                    and (job.created_at, job.id) < self_key):
                candidates.append(job)
        if not candidates:
            return None
        candidates.sort(key=lambda j: (j.created_at, j.id))
        return candidates[0].id


def _propagate_refreshed_findings(factory, findings, user_id=None) -> int:
    """Persist refreshed advisory findings and drive invalidation.

    For each finding, the latest scan with an SbomComponent matching on
    exact (name, version) equality is the evidence: the finding row is
    created on that scan (deduped), its AFFECTS edge is upserted, and
    analyses dependent on that scan's release are flagged stale and
    queued for reassessment. A finding with no matching scan component
    is dropped — it has no evidence in this workspace.
    Reassessment queueing is deduped per ANALYSIS (B7): one job per
    affected analysis per refresh, however many advisories surfaced,
    in deterministic (sorted analysis id) order and within the
    50-job admission cap. Analyses that do not fit are recorded in the
    audit trail as skipped-queue-full and stay flagged stale (pending),
    so a later refresh retries them — never silently dropped, and the
    refresh itself never 429s into a half-done state. Queueing is
    decoupled from the flag skip (NF1): an analysis already flagged
    stale at scan completion for one of the affected scans is queued
    on the same terms when it has no queued/running reassessment, and
    the ``advisory.refresh.reassessments`` audit row is written
    whenever findings reached an affected scan, even when nothing was
    queued (with the reason recorded).
    Returns the number of finding rows created.
    """
    from ..relationships import canonical_advisory_id, RelationshipError
    created = 0
    affected_scans = {}
    with factory() as db:
        for finding in findings or []:
            try:
                advisory_id = canonical_advisory_id(finding.get("advisory_id"))
            except RelationshipError:
                continue
            name, version = finding.get("component_name"), finding.get("component_version")
            component = db.scalars(select(SbomComponent).where(
                SbomComponent.name == name, SbomComponent.version == version).order_by(
                SbomComponent.created_at.desc()).limit(1)).first()
            if component is None:
                continue
            scan_id = component.scan_id
            existing = db.scalar(select(VulnerabilityFinding.id).where(
                VulnerabilityFinding.scan_id == scan_id,
                VulnerabilityFinding.advisory_id == advisory_id,
                VulnerabilityFinding.component_name == name,
                VulnerabilityFinding.component_version == version).limit(1))
            if existing is None:
                db.add(VulnerabilityFinding(
                    scan_id=scan_id, advisory_id=advisory_id, component_name=name,
                    component_version=version, severity=finding.get("severity", "unknown"),
                    fixed_version=finding.get("fixed_version"),
                    summary=finding.get("summary", "")))
                created += 1
            component_key = canonical_component_id(
                component.ecosystem, component.name, component.version, component.purl)
            try:
                write_relationships(db, producer="advisory_refresh", producer_ref=scan_id,
                                    evidence_id=scan_id, evidence_kind="sbom_scan",
                                    edges=[{"source_type": "ADVISORY", "source_id": advisory_id,
                                            "rel_type": "AFFECTS", "target_type": "COMPONENT",
                                            "target_id": component_key,
                                            "detail": {"fixed_version": finding.get("fixed_version")}
                                            if finding.get("fixed_version") else {}}],
                                    actor=user_id)
            except RelationshipError:
                continue
            affected_scans.setdefault(scan_id, []).append(
                (advisory_id, str((finding.get("payload") or {}).get("modified") or
                                  finding.get("modified") or "")))
        if created:
            audit(db, user_id, "advisory.refresh.propagated", None,
                  {"findings_created": created, "scans": sorted(affected_scans)})
        db.commit()
    # B7 (Phase 6 verdict §2): one deduped reassessment per affected
    # ANALYSIS per refresh, not one per advisory. This used to call
    # queue_reassessment once per advisory, so a refresh surfacing N
    # advisories queued N reassessment jobs for the same analysis —
    # each then queueing a duplicate analysis job and saturating the
    # 50-job cap. Collect the affected analyses first, then queue at
    # most one job per analysis (deterministically-first advisory as
    # the representative trigger; the queue-level dedupe in
    # queue_reassessment — identical (analysis, advisory, version)
    # triple -> same job id — still applies underneath, so a repeat
    # refresh returns the existing job instead of queueing another).
    #
    # NF1 (round-2 review §4): queueing was coupled to the flag step —
    # flag_analyses_for_scan only returns analyses it newly marks, and
    # _mark_flagged_analyses_stale skips an analysis already flagged
    # for the same run id. In the common production sequence a scan
    # completes WITH findings (flagging the analysis, queueing nothing
    # — scan completion never queues) and a later refresh then found
    # nothing newly flagged, queued zero jobs and wrote no audit row.
    # Queueing is therefore decoupled from the flag skip here: analyses
    # already flagged stale for one of the affected scans (flagged at
    # scan completion) are considered on the same terms — exactly one
    # reassessment per such analysis when it has no queued/running
    # reassessment — and the disposition audit row is written whenever
    # findings reached an affected scan, even when nothing is queued.
    # The alternative (queue at scan completion) was rejected on
    # evidence: scan completion is a pure flagging step with no job
    # admission interaction, and the refresh is the event that confirms
    # the advisory is still live; keeping the single queueing site in
    # this tail preserves that boundary.
    flagged_by_analysis: dict = {}
    # NF1: snapshot the already-flagged set BEFORE the fresh flagging
    # loop below — after flagging, a newly flagged analysis is
    # indistinguishable in its summary from one flagged at scan
    # completion, so the snapshot must predate the loop.
    already_flagged_map = _already_flagged_analyses_for_scans(
        factory, sorted(affected_scans))
    for scan_id in sorted(affected_scans):
        flagged = flag_analyses_for_scan(factory, scan_id, user_id, reason=(
            "A refreshed advisory affects a component in a release this assessment relies on; "
            "reassess before relying on this result."))
        for analysis_id in flagged:
            entry = flagged_by_analysis.setdefault(
                analysis_id, {"advisories": set(), "scans": set()})
            entry["advisories"].update(set(affected_scans[scan_id]))
            entry["scans"].add(scan_id)
    already_flagged: list[str] = []
    for analysis_id, flagged_scan_id in sorted(already_flagged_map.items()):
        already_flagged.append(analysis_id)
        if analysis_id in flagged_by_analysis:
            continue
        entry = flagged_by_analysis.setdefault(
            analysis_id, {"advisories": set(), "scans": set()})
        entry["advisories"].update(set(affected_scans[flagged_scan_id]))
        entry["scans"].add(flagged_scan_id)
    queued, already_queued, already_completed, skipped_full, unavailable = [], [], [], [], []
    for analysis_id in sorted(flagged_by_analysis):
        # Task 5: classify-and-queue is one atomic step per analysis
        # under the reassessment lock. Without it, two concurrent
        # refreshes could both pass the pre-checks before either inserts
        # (duplicate job), or the second thread's locked queue_reassessment
        # could return the first thread's id while this loop still
        # records the analysis as freshly queued (audit misrecord).
        # Task 5B: the lock is process-local — across processes the
        # partial unique index arbitrates, and the detailed return
        # carries the created-ness so this classification stays
        # accurate for the losing process too.
        with _REASSESSMENT_QUEUE_LOCK:
            if _existing_reassessment_job_id(factory, analysis_id) is not None:
                already_queued.append(analysis_id)
                continue
            advisory_id, advisory_version = sorted(
                flagged_by_analysis[analysis_id]["advisories"])[0]
            if _existing_reassessment_job_for_triple(
                    factory, analysis_id, advisory_id, advisory_version) is not None:
                # A reassessment for this exact advisory revision already
                # ran to completion; the loop guard in queue_reassessment
                # would only hand back that job id. Record the dedup,
                # do not record a fresh queueing.
                already_completed.append(analysis_id)
                continue
            if _queued_or_running_job_count(factory) >= REASSESSMENT_QUEUE_CAP:
                skipped_full.append(analysis_id)
                continue
            job_id, was_created, status = _queue_reassessment_detailed(
                factory, analysis_id, advisory_id, advisory_version,
                trigger_chain=[f"advisory_refresh:{s}" for s in
                               sorted(flagged_by_analysis[analysis_id]["scans"])],
                user_id=user_id)
            if job_id is None:
                # Analysis vanished (or the loop guard refused) between
                # flagging and queueing; it stays flagged stale, so a
                # later refresh retries it — never silently dropped.
                unavailable.append(analysis_id)
            elif was_created:
                queued.append(analysis_id)
            elif status in ("queued", "running"):
                # Task 5B: another process queued this triple in the
                # window between our pre-check and our insert (the
                # partial unique index arbitrated). Record the dedup,
                # not a fresh queueing.
                already_queued.append(analysis_id)
            elif status == "succeeded":
                already_completed.append(analysis_id)
            else:
                # The deduped-to job terminated (failed/cancelled)
                # between the dedup and this classification. Record it
                # as completed — the analysis stays flagged stale, so
                # a later refresh retries it.
                already_completed.append(analysis_id)
    if affected_scans:
        # Disposition is never silent (NF1): this row is written even
        # when nothing was queued, with the reason recorded.
        reason_nothing_queued = ""
        if not queued:
            if (already_queued and not skipped_full and not unavailable
                    and not already_completed):
                reason_nothing_queued = (
                    "Every affected analysis already has a queued/running "
                    "reassessment job; no duplicate queued.")
            elif (already_completed and not skipped_full and not unavailable
                    and not already_queued):
                reason_nothing_queued = (
                    "Every affected analysis already has a completed "
                    "reassessment for this advisory revision; no duplicate "
                    "queued.")
            elif not flagged_by_analysis:
                reason_nothing_queued = (
                    "No dependent analysis is flagged stale for the "
                    "affected scans.")
            elif skipped_full:
                reason_nothing_queued = (
                    "Job queue at capacity; analysis stays flagged stale "
                    "(pending) and is retried by a later advisory refresh.")
            elif unavailable:
                reason_nothing_queued = (
                    "Affected analysis is no longer available; nothing "
                    "was queued.")
        with factory() as db:
            audit(db, user_id, "advisory.refresh.reassessments", None,
                  {"queued": queued, "already_queued": already_queued,
                   "already_completed": already_completed,
                   "already_flagged": sorted(already_flagged),
                   "skipped_queue_full": skipped_full,
                   "skipped_unavailable": unavailable,
                   "cap": REASSESSMENT_QUEUE_CAP,
                   "queued_or_running_after": _queued_or_running_job_count(factory),
                   "reason_nothing_queued": reason_nothing_queued,
                   "reason_skipped_queue_full": (
                       "Job queue at capacity; analysis stays flagged stale (pending) "
                       "and is retried by a later advisory refresh") if skipped_full else ""})
            db.commit()
    return created


def _already_flagged_analyses_for_scans(factory, scan_ids: list) -> dict:
    """Analyses already flagged stale for one of the given scans.

    NF1 (round-2 review §4): scan completion flags a dependent analysis
    stale with ``stale_as_of_run_id == scan_id`` but queues no
    reassessment, and a later refresh's ``flag_analyses_for_scan`` then
    returns nothing for that analysis (the flag step skips it as
    already-flagged for the run). Returns ``{analysis_id:
    stale_as_of_run_id}`` for analyses whose summary still says
    ``reassessment_needed`` for one of these scans, so the
    ``_propagate`` tail can queue their reassessment on the same terms
    as a newly flagged analysis. Analyses flagged for any other run
    (e.g. ``contract-update:<id>``) are not returned.
    """
    wanted = set(scan_ids)
    out = {}
    with factory() as db:
        for analysis in db.scalars(select(Analysis)).all():
            summary = analysis.summary or {}
            if summary.get("reassessment_needed") is True:
                run_id = summary.get("stale_as_of_run_id")
                if run_id in wanted:
                    out[analysis.id] = run_id
    return out


def flag_analyses_for_scan(factory, scan_id: str, user_id: str | None, reason: str) -> list[str]:
    """Flag analyses dependent on a scan, through the evidenced chain only.

    Chain: scan -> HAS_SCAN edge -> release -> snapshot payload (exact
    canonical-id equality) -> contract -> analyses. If the scan has no
    HAS_SCAN edge, or the release appears in no assessment snapshot,
    nothing is flagged — flagging without that chain would fabricate a
    link. Returns the flagged analysis ids.
    """
    from ..database import DomainRelationship
    with factory() as db:
        edge = db.scalars(select(DomainRelationship).where(
            DomainRelationship.rel_type == "HAS_SCAN",
            DomainRelationship.target_type == "SBOM_SCAN",
            DomainRelationship.target_id == scan_id,
            DomainRelationship.status == "active").limit(1)).first()
        if edge is None:
            return []
        release_id = edge.source_id
        contract_ids = []
        for analysis in db.scalars(select(Analysis)).all():
            snapshot = db.get(Inventory, analysis.snapshot_id)
            if snapshot is None:
                continue
            resource_ids = {canonical_snapshot_resource_id(r)
                            for r in (snapshot.payload or {}).get("resources", [])}
            if release_id in resource_ids:
                contract_ids.append(analysis.contract_id)
        if not contract_ids:
            return []
        marked = _mark_flagged_analyses_stale(db, sorted(set(contract_ids)), scan_id,
                                              user_id or "", reason=reason)
        db.commit()
        return marked


REASSESSMENT_MAX_DEPTH = 3


def _reassessment_dedupe_key(analysis_id: str, advisory_id: str, advisory_version: str) -> str:
    """Stable dedupe key for a reassessment triple (Task 5B).

    Stored on the Job row so the partial unique index (migration 0016)
    can arbitrate concurrent inserts across processes. The version is
    normalised to "" exactly as in params, so a new evidence revision
    (different version) gets a different key and legitimately queues.
    """
    return f"reassessment:{analysis_id}:{advisory_id}:{advisory_version or ''}"


def _queue_reassessment_detailed(factory, analysis_id: str, advisory_id: str,
                                 advisory_version: str, trigger_chain=None,
                                 depth: int = 0, user_id: str | None = None):
    """Queue one reassessment job; return (job id, created, status).

    Same dedupe and loop rules as queue_reassessment, plus the
    created-ness signal _propagate needs for accurate audit
    classification: created True means this call inserted the job
    (status "queued"); created False means an identical triple already
    had a job, whose status at lookup time is returned. Returns
    (None, False, None) when refused (depth/chain guard, or the
    analysis no longer exists).

    Task 5B: the dedup SELECT and the INSERT are still serialised
    in-process by the RLock, but the durable cross-process arbitrator
    is the partial unique index on Job.dedupe_key. If two independent
    processes both SELECT-miss, the loser's INSERT raises
    IntegrityError; the session is rolled back and the winner is looked
    up by triple — if found, its id and status are returned; if NOT
    found, the error is re-raised rather than silently misclassified
    (the winner must have resolved by then: SQLite waits up to 30s on
    the write lock, Postgres on the speculative insert).
    """
    chain = list(trigger_chain or [])
    step = f"{analysis_id}:{advisory_id}"
    if depth > REASSESSMENT_MAX_DEPTH or step in chain:
        return (None, False, None)
    params = {"analysis_id": analysis_id, "advisory_id": advisory_id,
              "advisory_version": advisory_version or "", "depth": depth,
              "trigger_chain": chain + [step]}
    key = _reassessment_dedupe_key(analysis_id, advisory_id, advisory_version)
    # Task 5: the dedup SELECT and the INSERT + audit + commit are one
    # atomic step under the reassessment lock. Without it, two concurrent
    # callers could both miss the triple and insert duplicate jobs.
    # (An RLock: _propagate holds it across classify-and-queue and calls
    # this function from inside that section.)
    with _REASSESSMENT_QUEUE_LOCK:
        with factory() as db:
            existing = _existing_reassessment_job_for_triple(
                factory, analysis_id, advisory_id, advisory_version)
            if existing is not None:
                return (existing[0], False, existing[1])
            # Task R05: a live legacy row whose advisory cannot be
            # matched by triple (missing/null version or advisory) is
            # invisible to the check above; it might be this very
            # triple, so it blocks the queue the same way (fail-closed).
            ambiguous = _existing_ambiguous_reassessment_job(
                factory, analysis_id, advisory_id, advisory_version)
            if ambiguous is not None:
                return (ambiguous[0], False, ambiguous[1])
            analysis = db.get(Analysis, analysis_id)
            if analysis is None:
                return (None, False, None)
            job = Job(kind="reassessment", dedupe_key=key, params=params,
                      created_by=user_id or analysis.created_by)
            db.add(job)
            try:
                db.flush()
            except IntegrityError:
                # Cross-process race: another process inserted the same
                # triple between our SELECT and our INSERT; the partial
                # unique index arbitrated. Roll back (the failed INSERT
                # poisoned this transaction) and return the winner.
                db.rollback()
                winner = _existing_reassessment_job_for_triple(
                    factory, analysis_id, advisory_id, advisory_version)
                if winner is None:
                    raise
                return (winner[0], False, winner[1])
            audit(db, user_id, "reassessment.queued", job.id,
                  {"analysis_id": analysis_id, "advisory_id": advisory_id,
                   "advisory_version": params["advisory_version"], "depth": depth,
                   "trigger_chain": params["trigger_chain"]})
            db.commit()
            return (job.id, True, "queued")


def queue_reassessment(factory, analysis_id: str, advisory_id: str, advisory_version: str,
                       trigger_chain=None, depth: int = 0, user_id: str | None = None):
    """Queue one reassessment job for an analysis, deduped and loop-safe.

    Dedupe key: (analysis_id, advisory_id, advisory_version) across
    queued / running / succeeded jobs — a second identical trigger
    returns the existing job id instead of queueing another. Loop
    prevention: depth is capped at REASSESSMENT_MAX_DEPTH, and a trigger
    chain that already contains this (analysis, advisory) pair is
    refused. Returns the job id, or None when refused.
    """
    job_id, _created, _status = _queue_reassessment_detailed(
        factory, analysis_id, advisory_id, advisory_version,
        trigger_chain=trigger_chain, depth=depth, user_id=user_id)
    return job_id


def _advisory_cache_upsert_stmt(dialect_name, finding, fetched_at):
    """Single INSERT ... ON CONFLICT DO UPDATE for one advisory-cache row.

    Split out of _upsert_advisory_cache so the Postgres statement shape
    is unit-testable by compilation without a live Postgres server
    (none is available in this VM). `dialect_name` is "postgresql" or
    "sqlite"; anything else raises ValueError and the caller falls back
    to the old select-then-insert.
    """
    values = {"advisory_id": finding["advisory_id"],
              "ecosystem": finding.get("ecosystem", ""),
              "package": finding["component_name"],
              "version": finding["component_version"],
              "payload": finding,
              "fetched_at": fetched_at}
    if dialect_name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert as _insert
        stmt = _insert(AdvisoryCache).values(**values)
        return stmt.on_conflict_do_update(
            constraint="uq_advisory_cache_entry",
            set_={"payload": values["payload"], "fetched_at": values["fetched_at"]})
    if dialect_name == "sqlite":
        from sqlalchemy.dialects.sqlite import insert as _insert
        stmt = _insert(AdvisoryCache).values(**values)
        return stmt.on_conflict_do_update(
            index_elements=["advisory_id", "ecosystem", "package", "version"],
            set_={"payload": values["payload"], "fetched_at": values["fetched_at"]})
    raise ValueError(f"no advisory-cache upsert for dialect {dialect_name!r}")


def _upsert_advisory_cache(db, finding, fetched_at):
    """Insert-or-update one advisory-cache row, matched on the
    (advisory_id, ecosystem, package, version) unique constraint.

    S1: db.merge() matches on the PK only, and every freshly built
    AdvisoryCache carries a fresh uuid PK, so a repeat scan that
    re-found an already-cached advisory always INSERTed and violated
    the unique constraint. Look the row up by the constraint columns
    and update it in place; insert only when no row exists. The
    update is applied, never swallowed — a re-scan refreshes the
    cached payload and fetched_at.

    T1: the old select-then-insert was not atomic under concurrent
    writers — two writers could both SELECT-miss and both INSERT,
    colliding on the unique constraint (29 IntegrityErrors in 40
    two-thread rounds in the r4 re-verification). A single
    INSERT ... ON CONFLICT DO UPDATE is atomic on both supported
    dialects (SQLite >= 3.24, PostgreSQL >= 9.5), so the race closes
    with no lock and no retry loop. The worker is single-threaded, so
    this was theoretical here; the fix is small and dialect-checked.
    """
    try:
        stmt = _advisory_cache_upsert_stmt(db.get_bind().dialect.name, finding, fetched_at)
    except ValueError:
        # Unknown dialect: keep the old select-then-insert behaviour
        # rather than guessing at upsert syntax.
        existing = db.scalars(select(AdvisoryCache).where(
            AdvisoryCache.advisory_id == finding["advisory_id"],
            AdvisoryCache.ecosystem == finding.get("ecosystem", ""),
            AdvisoryCache.package == finding["component_name"],
            AdvisoryCache.version == finding["component_version"]).limit(1)).first()
        if existing is None:
            db.add(AdvisoryCache(advisory_id=finding["advisory_id"], ecosystem=finding.get("ecosystem", ""),
                                 package=finding["component_name"], version=finding["component_version"],
                                 payload=finding, fetched_at=fetched_at))
        else:
            existing.payload = finding
            existing.fetched_at = fetched_at
        return
    db.execute(stmt)


def refresh_advisories(factory, components, fetcher=None, offline=False, detail_fetcher=None):
    """Return (findings, fetched_at, stale). Findings come only from the OSV
    API response or from previously cached advisory payloads, never invented."""
    now = _now()
    if offline:
        # O2: a failing cache read used to escape raw. The offline path
        # has no live fetch to fall back to, so a cache failure is the
        # same terminal condition as the live-fetch failure below:
        # advisory data cannot be obtained — ConnectionError, never a
        # raw DB error leaking the caller's contract.
        try:
            return _findings_from_cache(_cached_for(factory, components), components)
        except ConnectionError:
            raise
        except Exception as exc:
            raise ConnectionError(f"Advisory cache unavailable: {exc}") from exc
    try:
        findings, fetched_at, _ = sbom_module.osv_query(components, fetcher=fetcher,
                                                        detail_fetcher=detail_fetcher)
    except ConnectionError:
        try:
            cached = _cached_for(factory, components)
        except ConnectionError:
            raise
        except Exception as exc:
            # O2: exceptions inside the fallback handler used to escape
            # raw (and, in the scan path, leave the scan queued). A
            # cache read that fails degrades to the same terminal
            # handling as the primary failure: advisory data cannot be
            # obtained.
            raise ConnectionError(f"Advisory cache unavailable: {exc}") from exc
        if not cached:
            raise
        return _findings_from_cache(cached, components)
    with factory() as db:
        for finding in findings:
            _upsert_advisory_cache(db, finding, now)
        db.commit()
    return findings, fetched_at, False


def _findings_from_cache(cached, components):
    wanted = {(c["name"], c["version"]) for c in components}
    findings = []
    fetched = []
    covered = set()
    for row in cached:
        payload = row.payload or {}
        name, version = payload.get("component_name"), payload.get("component_version")
        if (name, version) in wanted:
            findings.append(payload)
            fetched.append(row.fetched_at)
            covered.add((name, version))
    stale = not fetched or max(fetched) < _now() - ADVISORY_MAX_AGE_SECONDS or covered != wanted
    return findings, (max(fetched) if fetched else None), stale


def scan_target(scan: SbomScan, secret: str) -> str:
    """Real filesystem target for a scan row (R1).

    Secret-bearing targets are stored redacted in ``scan.target`` with
    the real path sealed in ``scan.target_sealed``; unseal it here, at
    run time only. Rows without a sealed copy (all secret-free targets,
    and rows created before migration 0011) use ``target`` as stored.
    """
    if scan.target_sealed:
        return unseal(scan.target_sealed, secret)
    return scan.target


def _refresh_restored_edge_provenance(db, edges, *, evidence_id: str, evidence_kind: str,
                                      producer: str, producer_ref: str, actor: str) -> int:
    """Task 8B Defect 1: refresh provenance of restored rows re-verified by this scan.

    A restored row lives under a bumped ``source_version`` while the
    scan's edges carry version 0, so ``write_relationships`` skips the
    invalidated v0 key and its B8 refresh never touches the restored
    row. Without this step the restored row keeps the restoring scan
    as its evidence, and the rescan-completion supersede step below
    supersedes it as a prior scan's edge — the link flickers dead on
    every second rescan. Refreshing the restored row's provenance to
    this scan (same field set as the B8 refresh) makes the supersede
    step leave it alone. A later scan that stops verifying the link
    never calls this (the edge is absent from its findings), so the
    row keeps the last verifying scan's evidence and is superseded
    correctly. Owner-gated like the restore itself: a non-owner actor
    refreshes nothing. Returns the number of rows refreshed.
    """
    from ..database import DomainRelationship, Workspace
    from ..relationships import STALE_AFTER_SECONDS, WORKSPACE_ID
    workspace = db.get(Workspace, "primary")
    if workspace is None or workspace.admin_id != actor:
        return 0
    now = _now()
    refreshed = 0
    for raw in edges:
        rows = db.scalars(select(DomainRelationship).where(
            DomainRelationship.workspace_id == WORKSPACE_ID,
            DomainRelationship.source_type == raw["source_type"],
            DomainRelationship.source_id == raw["source_id"],
            DomainRelationship.rel_type == raw["rel_type"],
            DomainRelationship.target_type == raw["target_type"],
            DomainRelationship.target_id == raw["target_id"])).all()
        if not any(r.status == "invalidated" for r in rows):
            continue
        if "stale_after_seconds" in raw:
            ttl = raw["stale_after_seconds"]
        else:
            ttl = STALE_AFTER_SECONDS.get(raw["rel_type"])
        detail = raw.get("detail") or {}
        for row in rows:
            if row.status != "active":
                continue
            row.evidence_id = evidence_id
            row.evidence_kind = evidence_kind
            row.producer = producer
            row.producer_ref = producer_ref
            row.last_verified_at = now
            row.verified_by = producer_ref
            row.updated_at = now
            row.stale_after_seconds = ttl
            row.detail = detail
            refreshed += 1
    return refreshed


def run_sbom_scan(factory, scan_id: str, user_id: str, secret: str = "", progress=None,
                  offline=False, fetcher=None, detail_fetcher=None, settings=None, on_cancel=None) -> str:
    return _run_sbom_scan(factory, scan_id, user_id, secret=secret, fetcher=fetcher, detail_fetcher=detail_fetcher,
                          offline=offline, progress=progress, settings=settings, on_cancel=on_cancel)


def _run_sbom_scan(factory, scan_id: str, user_id: str, secret: str = "", fetcher=None, detail_fetcher=None, offline=False, progress=None,
                   settings=None, on_cancel=None) -> str:
    with factory() as db:
        scan = db.get(SbomScan, scan_id)
        if scan is None:
            return scan_id
        target, source_id = scan_target(scan, secret), scan.source_id
    if progress:
        try:
            progress(10, "Generating SBOM")
        except Cancelled:
            _cancel_scan(factory, scan_id, user_id)
            raise
    try:
        return _run_sbom_scan_inner(factory, scan_id, user_id, target, source_id, fetcher=fetcher,
                                    detail_fetcher=detail_fetcher,
                                    offline=offline, progress=progress, settings=settings, on_cancel=on_cancel)
    except Cancelled:
        _cancel_scan(factory, scan_id, user_id)
        raise


def _run_sbom_scan_inner(factory, scan_id: str, user_id: str, target: str, source_id, fetcher=None,
                         offline=False, progress=None, settings=None, on_cancel=None, detail_fetcher=None) -> str:
    try:
        validate_filesystem_path(target, settings=settings, factory=factory)
        generated, components = sbom_module.generate_sbom(target, settings=settings, factory=factory)
    except ValueError as exc:
        return _fail_scan(factory, scan_id, user_id, redact_text(str(exc))[:500])
    digest = sbom_module.sbom_sha256(generated)
    tool, tool_version = sbom_module.detect_scanner()
    findings = []
    fetched_at = None
    stale = True
    status = "unknown"
    if offline:
        # O2: same as the OSV fallback below — a failing cache read must
        # end the scan failed, never escape and leave it queued.
        try:
            findings, fetched_at, stale = _findings_from_cache(_cached_for(factory, components), components)
        except Exception as exc:
            return _fail_scan(factory, scan_id, user_id,
                              redact_text(f"{type(exc).__name__}: {exc}")[:500])
        tool, tool_version = "advisory_cache", None
        status = "completed" if not stale else "unknown"
    elif tool in ("grype", "trivy", "pip-audit"):
        if progress:
            progress(50, f"Scanning with {tool}")
        try:
            import tempfile
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
                json.dump(generated, handle)
                sbom_path = Path(handle.name)
            try:
                findings, fetched_at = sbom_module.run_external_scan(tool, sbom_path, target, on_cancel=on_cancel)
            finally:
                sbom_path.unlink(missing_ok=True)
            stale = not sbom_module.external_advisory_is_fresh(fetched_at, now=_now())
            status = "completed" if not stale else "unknown"
        except Cancelled:
            raise
        except Exception as exc:
            return _fail_scan(factory, scan_id, user_id, redact_text(f"{tool}: {exc}")[:500])
    else:
        if progress:
            progress(50, "Querying OSV advisory service")
        try:
            findings, fetched_at, _ = sbom_module.osv_query(components, fetcher=fetcher,
                                                            detail_fetcher=detail_fetcher)
            stale = False
            status = "completed"
            tool, tool_version = "osv", None
            try:
                with factory() as db:
                    for finding in findings:
                        _upsert_advisory_cache(db, finding, _now())
                    db.commit()
            except Cancelled:
                raise
            except Exception as exc:
                # R3: the advisory-cache commit is a persistence commit
                # like the final one below (N5) — a failure here must
                # end the scan failed, never leave it queued while the
                # job is marked failed.
                return _fail_scan(factory, scan_id, user_id,
                                  redact_text(f"{type(exc).__name__}: {exc}")[:500])
        except Cancelled:
            raise
        except ConnectionError:
            # O2: the cache fallback itself can fail (a dead DB makes
            # _cached_for raise) — that used to escape _run_sbom_scan
            # and leave the scan queued. A failing cache read degrades
            # to the same terminal handling as the primary failure.
            # (When the DB itself is dead, _fail_scan cannot persist
            # either — that is O4, reconciled by the worker reaper once
            # the DB recovers; see Worker.claim.)
            try:
                findings, fetched_at, stale = _findings_from_cache(
                    _cached_for(factory, components), components)
            except Exception as exc:
                return _fail_scan(factory, scan_id, user_id,
                                  redact_text(f"{type(exc).__name__}: {exc}")[:500])
            status = "unknown"
            tool, tool_version = "osv", None
        except Exception as exc:
            # R2: an unexpected error from the OSV correlator (e.g. a
            # malformed response shape no guard anticipated) must end
            # the scan failed, never escape to the worker and leave the
            # scan row queued forever.
            return _fail_scan(factory, scan_id, user_id,
                              redact_text(f"{type(exc).__name__}: {exc}")[:500])
    if on_cancel is not None and on_cancel():
        raise Cancelled()
    # N5: the final persistence commit can throw (e.g. a DB error)
    # after the job has effectively finished; without this the scan
    # row stays queued forever while the worker marks the job failed.
    # A failure here is a failed scan, never a zombie row.
    try:
        with factory() as db:
            scan = db.get(SbomScan, scan_id)
            if scan is None:
                return scan_id
            scan.tool = tool or "osv"
            scan.tool_version = tool_version
            scan.status = status
            scan.component_count = len(components)
            scan.finding_count = len(findings)
            scan.advisory_fetched_at = fetched_at
            scan.advisory_stale = stale
            scan.sbom_sha256 = digest
            scan.sbom = generated
            scan.finished_at = _now()
            db.execute(VulnerabilityFinding.__table__.delete().where(VulnerabilityFinding.scan_id == scan_id))
            db.execute(SbomComponent.__table__.delete().where(SbomComponent.scan_id == scan_id))
            for component in components:
                db.add(SbomComponent(scan_id=scan_id, name=component["name"], version=component["version"],
                                     ecosystem=component["ecosystem"], purl=component.get("purl"),
                                     digest=component.get("digest")))
            for finding in findings:
                db.add(VulnerabilityFinding(scan_id=scan_id, advisory_id=finding["advisory_id"],
                                            component_name=finding["component_name"],
                                            component_version=finding["component_version"],
                                            severity=finding.get("severity", "unknown"),
                                            fixed_version=finding.get("fixed_version"),
                                            summary=finding.get("summary", "")))
            # Step 2a (P1) — producer scan_completion: CONTAINS scan ->
            # component, AFFECTS advisory -> component (only where a
            # same-scan component matches on exact (name, version)
            # equality; ecosystem comes from that component row), HAS_SCAN
            # release -> scan (only on an exact target match against a
            # collected release_artifact), HAS_SCAN non-release resource
            # -> scan (only when that resource has a stored active
            # CONTAINS edge to a release artifact — the followed-hop leg
            # the slice-1b correlator follows; the CONTAINS edge is
            # pre-existing stored evidence, read here, never created).
            # Prior scans for the same target have their CONTAINS /
            # AFFECTS / HAS_SCAN edges superseded (NF4: HAS_SCAN was
            # missing from this set, so every prior scan's release ->
            # scan edge stayed active and impact queries listed several
            # scans for one release).
            from ..relationships import canonical_advisory_id, RelationshipError
            external = tool in ("grype", "trivy", "pip-audit")
            advisory_edge_ttl = None
            if external and not stale:
                advisory_edge_ttl = max(0, int(fetched_at + ADVISORY_MAX_AGE_SECONDS - _now()))
            scan_edges = []
            for component in components:
                scan_edges.append({"source_type": "SBOM_SCAN", "source_id": scan_id,
                                   "rel_type": "CONTAINS", "target_type": "COMPONENT",
                                   "target_id": canonical_component_id(
                                       component["ecosystem"], component["name"],
                                       component["version"], component.get("purl")),
                                   "stale_after_seconds": None})
            skipped_advisories = []
            component_index = sbom_module.index_finding_components(components)
            for finding in findings if not (external and stale) else ():
                matched = sbom_module.component_for_finding(component_index, finding)
                if matched is None:
                    skipped_advisories.append(finding["advisory_id"])
                    continue
                try:
                    advisory_id = canonical_advisory_id(finding["advisory_id"])
                except RelationshipError:
                    skipped_advisories.append(finding["advisory_id"])
                    continue
                scan_edges.append({"source_type": "ADVISORY", "source_id": advisory_id,
                                   "rel_type": "AFFECTS", "target_type": "COMPONENT",
                                   "target_id": canonical_component_id(
                                       matched["ecosystem"], matched["name"],
                                       matched["version"], matched.get("purl")),
                                   **({"stale_after_seconds": advisory_edge_ttl} if external else {}),
                                   "detail": {"fixed_version": finding.get("fixed_version")}
                                   if finding.get("fixed_version") else {}})
            release = db.scalars(select(CollectedResource).where(
                CollectedResource.kind == "release_artifact",
                CollectedResource.external_id == target).limit(1)).first()
            if release is not None:
                scan_edges.append({"source_type": "RESOURCE",
                                   "source_id": canonical_resource_id(
                                       "release_artifact", release.external_id),
                                   "rel_type": "HAS_SCAN", "target_type": "SBOM_SCAN",
                                   "target_id": scan_id})
            else:
                # Followed-hop producer leg (P5 gap, Addendum 336 ruling
                # 1): a scan whose target is a collected non-release
                # resource that CONTAINS a release artifact writes the
                # same-shaped HAS_SCAN edge from that resource, so the
                # slice-1b correlator can follow the one stored CONTAINS
                # hop onto the release. One hop, CONTAINS only, to a
                # release artifact; no second hop, no workload hop, no
                # inferred edge. The gate is a stored ACTIVE CONTAINS
                # edge whose target is the canonical id of a collected
                # release_artifact row (a row check, not a string-prefix
                # check); a scanned resource with no such edge writes
                # nothing new, exactly as before.
                from ..database import DomainRelationship
                scanned_resources = db.scalars(select(CollectedResource).where(
                    CollectedResource.external_id == target,
                    CollectedResource.kind != "release_artifact")).all()
                release_ids = None
                for scanned in scanned_resources:
                    scanned_id = canonical_resource_id(scanned.kind, scanned.external_id)
                    contains_targets = [row.target_id for row in db.scalars(
                        select(DomainRelationship).where(
                            DomainRelationship.source_type == "RESOURCE",
                            DomainRelationship.source_id == scanned_id,
                            DomainRelationship.rel_type == "CONTAINS",
                            DomainRelationship.status == "active")).all()]
                    if not contains_targets:
                        continue
                    if release_ids is None:
                        release_ids = {canonical_resource_id(
                            "release_artifact", row.external_id) for row in db.scalars(
                            select(CollectedResource).where(
                                CollectedResource.kind == "release_artifact")).all()}
                    if not set(contains_targets) & release_ids:
                        continue
                    scan_edges.append({"source_type": "RESOURCE",
                                       "source_id": scanned_id,
                                       "rel_type": "HAS_SCAN", "target_type": "SBOM_SCAN",
                                       "target_id": scan_id})
            if scan_edges:
                write_relationships(db, producer="scan_completion", producer_ref=scan_id,
                                    evidence_id=scan_id, evidence_kind="sbom_scan",
                                    edges=scan_edges, actor=user_id)
                # §5a (round-2 review §5a): versioned restoration of
                # invalidated edges. A rescan that genuinely re-verifies
                # a link a g2 requalification invalidated restores it
                # under a bumped source_version (a NEW row/key — the
                # invalidated row is preserved as history, never
                # resurrected). Only AFFECTS edges can be restored in
                # practice: CONTAINS / HAS_SCAN keys embed the scan id,
                # so a rescan never re-verifies the same key. The
                # restore itself is owner-gated inside
                # restore_invalidated_edges (actor must be the workspace
                # owner); a collaborator rescan still records its
                # findings but leaves invalidated links untouched, and
                # the refusal is audited. Advisory-refresh propagation
                # deliberately does NOT restore: a refresh is
                # cache-derived, weaker evidence than a fresh scan, and
                # the owner rescan is the restoration trigger.
                affects_edges = [e for e in scan_edges if e["rel_type"] == "AFFECTS"]
                if affects_edges and user_id:
                    # Restoration is post-write bookkeeping: a failure
                    # here (e.g. a missing actor) must never turn a
                    # completed scan into a failed one — the findings
                    # and edges above are already written.
                    try:
                        restore_invalidated_edges(
                            db, producer="scan_completion", producer_ref=scan_id,
                            evidence_id=scan_id, evidence_kind="sbom_scan",
                            edges=affects_edges, actor=user_id,
                            reason="rescan_reverification_after_g2_requalification")
                    except Exception:
                        logger.exception(
                            "sbom_scan.completed: restore_invalidated_edges failed for scan %s",
                            scan_id)
                    # Task 8B Defect 1: refresh provenance of restored
                    # rows this scan re-verified, BEFORE the supersede
                    # step below. A restored row's evidence is the
                    # restoring scan; without the refresh the supersede
                    # step treats it as a prior scan's edge and kills
                    # the link on the next rescan. Same post-write
                    # bookkeeping treatment as the restore: a failure
                    # here is logged, never fails the scan.
                    try:
                        _refresh_restored_edge_provenance(
                            db, affects_edges, evidence_id=scan_id,
                            evidence_kind="sbom_scan", producer="scan_completion",
                            producer_ref=scan_id, actor=user_id)
                    except Exception:
                        logger.exception(
                            "sbom_scan.completed: restored-edge provenance refresh failed for scan %s",
                            scan_id)
            if skipped_advisories:
                audit(db, user_id, "relationship.skipped_findings", scan_id,
                      {"advisory_ids": sorted(set(skipped_advisories))})
            prior_scan_ids = [row[0] for row in db.execute(select(SbomScan.id).where(
                SbomScan.target == scan.target, SbomScan.id != scan_id,
                SbomScan.status.in_(("completed", "unknown")))).all()]
            if prior_scan_ids:
                from ..database import DomainRelationship
                superseded_types = ("CONTAINS", "HAS_SCAN") if external and stale else (
                    "CONTAINS", "AFFECTS", "HAS_SCAN")
                for edge in db.scalars(select(DomainRelationship).where(
                        DomainRelationship.evidence_id.in_(prior_scan_ids),
                        DomainRelationship.rel_type.in_(superseded_types),
                        DomainRelationship.status == "active")).all():
                    edge.status = "superseded"
                    edge.updated_at = _now()
                    edge.invalidation_reason = "superseded_by_new_scan"
            if source_id:
                source = db.get(DataSource, source_id)
                if source is not None:
                    source.coverage = {**(source.coverage or {}), "sbom_components": len(components),
                                       "vulnerability_findings": len(findings),
                                       "advisory_stale": stale}
            audit(db, user_id, "sbom_scan.completed", scan_id,
                  {"status": status, "components": len(components), "findings": len(findings)})
            # Final-gaps (worker C): notify alongside the audit row.
            # One notification per genuinely new (advisory, component,
            # version) — deduped across re-scans by that identity, so
            # a re-scan that finds the same vulnerability again does
            # not re-alert; capped per scan so a large scan cannot
            # storm the centre. Then one scan-completed notification.
            db.flush()
            _new_findings = 0
            for _finding in db.scalars(select(VulnerabilityFinding).where(
                    VulnerabilityFinding.scan_id == scan_id).order_by(
                    VulnerabilityFinding.created_at,
                    VulnerabilityFinding.id).limit(25)).all():
                if notify(db, kind="vulnerability_new",
                          title=f"New vulnerability: {_finding.advisory_id}",
                          body=(f"{_finding.component_name} "
                                f"{_finding.component_version} is affected "
                                f"({_finding.severity}); fixed in "
                                f"{_finding.fixed_version or 'no fixed version recorded'}."),
                          link="#/vulnerabilities", record_id=_finding.id,
                          dedupe_key=(f"vulnerability_new:{_finding.advisory_id}:"
                                      f"{_finding.component_name}:{_finding.component_version}"),
                          user_id=user_id):
                    _new_findings += 1
            notify(db, kind="scan_completed",
                   title="SBOM scan completed",
                   body=(f"Scan of {target[:120]} finished ({status}): "
                         f"{len(components)} components, {len(findings)} findings, "
                         f"{_new_findings} new."),
                   link="#/vulnerabilities", record_id=scan_id,
                   dedupe_key=f"scan_completed:{scan_id}", user_id=user_id)
            db.commit()
    except Cancelled:
        raise
    except Exception as exc:
        return _fail_scan(factory, scan_id, user_id,
                          redact_text(f"{type(exc).__name__}: {exc}")[:500])
    # Step 2a (P2): a completed scan with findings flags dependent
    # analyses stale through the evidenced release chain only (see
    # flag_analyses_for_scan). Flagging is post-commit bookkeeping: a
    # failure here must not turn a completed scan into a failed one.
    if findings:
        try:
            flag_analyses_for_scan(factory, scan_id, user_id, reason=(
                "A new advisory finding affects a component in a release this assessment "
                "relies on; reassess before relying on this result."))
        except Exception:
            # L5: this used to be a silent `except: pass` (bandit B110) —
            # a failed flagging left dependent analyses unflagged with no
            # trace. Log it; flagging is post-commit bookkeeping and must
            # still not turn a completed scan into a failed one.
            logger.exception(
                "sbom_scan.completed: flag_analyses_for_scan failed for scan %s",
                scan_id)
    return scan_id


def _cached_for(factory, components):
    """Cached advisories for the wanted components only, capped at
    MAX_ADVISORY_CACHE_ROWS; the cache table is never loaded whole."""
    from .boundaries import MAX_ADVISORY_CACHE_ROWS
    wanted = {(c["name"], c["version"]) for c in components}
    names = sorted({name for name, _version in wanted})
    if not names:
        return []
    with factory() as db:
        rows = db.scalars(select(AdvisoryCache).where(
            AdvisoryCache.package.in_(names)).limit(MAX_ADVISORY_CACHE_ROWS)).all()
    return [row for row in rows
            if (row.payload or {}).get("component_name") in names
            and ((row.payload or {}).get("component_name"),
                 (row.payload or {}).get("component_version")) in wanted]


def _fail_scan(factory, scan_id, user_id, error):
    with factory() as db:
        scan = db.get(SbomScan, scan_id)
        if scan is None:
            return scan_id
        scan.status = "failed"
        scan.finished_at = _now()
        scan.error = error
        target = scan.target
        source_id = scan.source_id
        audit(db, user_id, "sbom_scan.failed", scan_id, {"error": error})
        db.commit()
    # Step 2a (P2): a failed scan is a real incident record, not just
    # a row status — the incident table is the triage surface. Best
    # effort, in its own session AFTER the failed marking commits: the
    # incident write must never break the scan-failed marking itself
    # (e.g. a caller-supplied user id with no users row, as the D3
    # failure-injection tests use, or a source deleted since the scan).
    try:
        with factory() as db:
            db.add(Incident(
                source_id=source_id if source_id and db.get(DataSource, source_id) else None,
                kind="sbom_scan_failed", severity="medium", status="open",
                title=f"SBOM scan failed for {target[:120]}",
                message=error, resource_id=scan_id,
                created_by=user_id if db.get(User, user_id) else None))
            db.commit()
    except Exception:
        # L5: this used to be a silent `except: pass` (bandit B110) — a
        # failed incident insert left the scan failure with no triage row
        # and no trace. Log it; the incident write must still never break
        # the scan-failed marking itself.
        logger.exception(
            "sbom_scan.failed: incident row insert failed for scan %s", scan_id)
    return scan_id


G2_CORRECTION_NOTICE = (
    "G2 correction (2026-11-29): this OSV scan completed under the defective correlator, "
    "which matched vulnerabilities on an 'affected' block that real /v1/querybatch responses "
    "never carry, so every advisory was dropped and the scan could report 0 findings regardless "
    "of the components' real advisories. Its verdict is unqualified: status reset to unknown, "
    "advisory evidence cleared, original finding count preserved as history only. Re-run the scan "
    "to obtain a verified result.")

G2_CORRECTION_SQL_NOTICE = G2_CORRECTION_NOTICE


def requalify_osv_scans(factory, user_id: str | None = None) -> list[str]:
    """Re-evaluate stored OSV scans produced by the defective G2 correlator.

    A scan qualifies as defective when it claims a verified verdict: tool
    'osv', status 'completed', advisory_stale False. Such a scan's finding
    count (always 0 in practice — the correlator dropped everything) is
    not evidence of anything, so the scan is reset to status 'unknown'
    with advisory_stale True and advisory_fetched_at cleared, and the
    correction notice above is stored on the row. The original
    finding_count and VulnerabilityFinding rows are preserved untouched
    as history — nothing is silently rewritten or deleted.

    Recovery approvals: with migration 0012 the scan is linked to the
    rest of the workspace by domain_relationships edges, so requalifying
    a scan now also invalidates its AFFECTS / CONTAINS edges (reason
    g2_requalification) — the links that carried the defective verdict
    are invalidated, not just the scan row. The original finding_count
    and VulnerabilityFinding rows are preserved untouched as history.
    Returns the requalified scan ids.
    """
    requalified = []
    with factory() as db:
        scans = db.scalars(select(SbomScan).where(
            SbomScan.tool == "osv", SbomScan.status == "completed",
            SbomScan.advisory_stale.is_(False))).all()
        for scan in scans:
            original_findings = scan.finding_count
            scan.status = "unknown"
            scan.advisory_stale = True
            scan.advisory_fetched_at = None
            scan.correction_notice = (
                f"{G2_CORRECTION_NOTICE} Original finding_count preserved: {original_findings}.")
            requalified.append(scan.id)
            audit(db, user_id, "sbom_scan.requalified_g2", scan.id,
                  {"original_finding_count": original_findings})
        if requalified:
            invalidated = invalidate_edges_by_evidence(
                db, evidence_ids=requalified, reason="g2_requalification",
                invalidated_by=user_id or "requalification")
            audit(db, user_id, "relationship.invalidated_g2", None,
                  {"scan_ids": requalified, "edges_invalidated": invalidated})
        db.commit()
    return requalified


def queue_due_collections(factory, now=None, limit=100):
    """Queue one collection job per due scheduled source; missed periods coalesce."""
    instant = now if now is not None else _now()
    with factory() as db:
        due = db.scalars(select(DataSource).where(
            DataSource.enabled.is_(True), DataSource.schedule_seconds > 0,
            DataSource.next_due_at.is_not(None), DataSource.next_due_at <= instant).order_by(
            DataSource.next_due_at, DataSource.id).limit(limit)).all()
        due_ids = [source.id for source in due]
    queued = []
    for source_id in due_ids:
        with factory() as db:
            reserve_job_admission(db)
            source = db.get(DataSource, source_id)
            if source is None or not source.enabled or source.schedule_seconds <= 0:
                continue
            if source.next_due_at is None or source.next_due_at > instant:
                continue
            active = db.scalars(select(Job).where(Job.kind == "collection",
                                                  Job.status.in_(("queued", "running")))).all()
            if any(job.params.get("source_id") == source_id for job in active):
                continue
            job = Job(kind="collection", params={"source_id": source_id}, created_by=source.created_by)
            db.add(job)
            source.next_due_at = instant + source.schedule_seconds
            source.updated_at = instant
            db.commit()
            queued.append(job.id)
    return queued
