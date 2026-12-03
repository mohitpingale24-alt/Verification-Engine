"""Step 2a / P1: persistent typed relationship architecture + real records.

Creates ``domain_relationships`` (design doc RELATIONSHIP_MODEL_DESIGN.md —
note: the design doc says migration 0011, but 0011 was taken by the Step 1
R1 seal, so this revision is 0012), plus four real-record tables for
JSON-only domains: ``incidents``, ``containment_policies``,
``hardening_recommendations`` and ``release_rebuilds``.

Backfill (same revision, design §10.2): inserts exactly the edges that
are derivable with provenance from existing rows; everything else stays
absent and is counted as skipped (recomputable by re-running the backfill;
no audit row is written — see the note at the end of _Backfill.run).
Rules:

- Inventory payload relationships whose kind is in the closed enum and
  whose endpoints both exist in the same payload's resources.
- DERIVED_FROM inventory -> promoting run; COLLECTED_FROM run -> source
  and resource -> source (only with a ResourceObservation to attribute).
- Contract body: PROTECTS / BACKS_UP / RECOVERS_VIA (source_version =
  contract version). ENCRYPTED_BY is NOT derived from a contract body:
  required_key_ids and backup_ids are never paired (a cross product
  would fabricate pairings).
- Analysis: ASSESSES + EVIDENCES; EvidenceReview: EVIDENCES;
  EvidenceMonitor: MONITORS.
- Scan components: CONTAINS scan -> component; findings with an exact
  (name, version) same-scan component match: AFFECTS advisory ->
  component; unmatched findings produce no edge (ecosystem unknown).
- HAS_SCAN only when SbomScan.target exactly equals a collected
  release_artifact external_id (no prefix/substring matching).
- SUPERSEDES chains for analyses of one contract and inventories from
  one source, newer -> immediately previous only.
- Scans requalified by 0010 (correction_notice set) get their CONTAINS /
  AFFECTS edges backfilled as invalidated, reason g2_requalification.

Stays absent (counted skipped): unknown declared kinds; relationships
whose target is not in the payload; CONTAINS parents for collected
resources (no parent pointer; path-prefix inference is forbidden);
release -> workload, contract -> component, advisory -> contract/analysis
(no evidence anywhere); advisory-cache-only knowledge (no finding).

Downgrade drops three tables and renames `incidents` and
`containment_policies` aside to `*_0012_archive` (L10): incident and
containment-policy rows are operator-created and not derivable, so
dropping the tables destroyed them. The 0012 upgrade renames the
archives back, restoring the rows. Edges are derived data; dropping
the domain_relationships table loses no source evidence.
`hardening_recommendations` / `release_rebuilds` rows are re-derivable
by re-running the jobs that produced them.

Upgrade tolerates a pre-existing `incidents` table (0008 merge, path
b): a database that applied the Mac's 0008_incidents migration already
has a narrow incidents table, so creation — and the indexes on columns
it lacks — is skipped; 0013 widens it and 0015 merges it into final
form.
"""
import json
import re
import time
import uuid

from alembic import op
import sqlalchemy as sa

revision = '0012'
down_revision = '0011'
branch_labels = None
depends_on = None

REL_KIND_MAP = {"contains": "CONTAINS", "depends_on": "DEPENDS_ON",
                "encrypted_by": "ENCRYPTED_BY", "stored_in": "STORED_IN"}
ADVISORY_RE = re.compile(r"^(GHSA|CVE|OSV|PYSEC|RUSTSEC|GO)-")
RESOURCE_KINDS = {
    "ec2_instance", "ebs_volume", "recovery_point", "backup_vault", "kms_key",
    "iam_role", "ebs_snapshot", "local_directory", "local_file", "git_repository",
    "sqlite_database", "sqlite_table", "postgres_database", "postgres_table",
    "container", "container_image", "log_file", "release_artifact", "backup_file",
    "sbom_component", "service",
}

INSERT_EDGE = sa.text(
    "INSERT INTO domain_relationships (id, workspace_id, source_type, source_id, "
    "source_version, rel_type, target_type, target_id, status, producer, producer_ref, "
    "evidence_id, evidence_kind, created_at, updated_at, last_verified_at, verified_by, "
    "stale_after_seconds, invalidated_at, invalidated_by, invalidation_reason, detail) "
    "VALUES (:id, 'primary', :source_type, :source_id, :source_version, :rel_type, "
    ":target_type, :target_id, :status, :producer, :producer_ref, :evidence_id, "
    ":evidence_kind, :created_at, :updated_at, :last_verified_at, :verified_by, "
    ":stale_after_seconds, :invalidated_at, :invalidated_by, :invalidation_reason, :detail) "
    "ON CONFLICT (workspace_id, source_type, source_id, source_version, rel_type, "
    "target_type, target_id) DO NOTHING")


def _canonical(stored_id, kind):
    """§5.1: local:// ids pass through; native ids canonicalize."""
    stored_id = str(stored_id or "")
    if stored_id.startswith("local://"):
        return stored_id
    if not kind or kind not in RESOURCE_KINDS or not stored_id.strip() or "://" in stored_id:
        return None
    return f"local://{kind}/{stored_id}"


def _component_key(ecosystem, name, version, purl):
    if purl:
        return str(purl).strip()
    eco = str(ecosystem or "").strip().lower()
    if not eco or not str(name or "").strip() or not str(version or "").strip():
        return None
    return f"pkg:{eco}/{name}@{version}"


def _load_json(value):
    if value is None:
        return None
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return None


class _Backfill:
    def __init__(self, connection):
        self.conn = connection
        self.now = time.time()
        self.inserted = {}
        self.skipped = {}

    def _count(self, bucket, key, n=1):
        self.inserted[key] = self.inserted.get(key, 0) + n if bucket == "in" else self.inserted.get(key, 0)
        if bucket == "skip":
            self.skipped[key] = self.skipped.get(key, 0) + n

    def add(self, *, source_type, source_id, source_version=0, rel_type, target_type,
            target_id, producer, producer_ref, evidence_id, evidence_kind,
            verified_at, status="active", reason=None, ttl=None):
        if not source_id or not target_id:
            self._count("skip", f"{rel_type}:missing_endpoint")
            return
        if source_type == target_type and source_id == target_id:
            self._count("skip", f"{rel_type}:self_edge")
            return
        self.conn.execute(INSERT_EDGE, {
            "id": str(uuid.uuid4()), "source_type": source_type, "source_id": source_id,
            "source_version": source_version, "rel_type": rel_type,
            "target_type": target_type, "target_id": target_id, "status": status,
            "producer": producer, "producer_ref": producer_ref,
            "evidence_id": evidence_id, "evidence_kind": evidence_kind,
            "created_at": self.now, "updated_at": self.now,
            "last_verified_at": verified_at or self.now,
            "verified_by": producer_ref, "stale_after_seconds": ttl,
            "invalidated_at": self.now if status == "invalidated" else None,
            "invalidated_by": producer_ref if status == "invalidated" else None,
            "invalidation_reason": reason if status == "invalidated" else None,
            "detail": "{}"})
        self.inserted[rel_type] = self.inserted.get(rel_type, 0) + 1

    def run(self):
        conn = self.conn
        # --- inventories: declared relationships, DERIVED_FROM, SUPERSEDES
        inventories = conn.execute(sa.text(
            "SELECT id, source, payload, created_at FROM inventories")).fetchall()
        runs_by_inventory = {row[2]: row for row in conn.execute(sa.text(
            "SELECT id, source_id, inventory_id FROM collection_runs "
            "WHERE inventory_id IS NOT NULL")).fetchall()}
        prev_inventory_by_source = {}
        for inv_id, source, payload_raw, created_at in sorted(
                inventories, key=lambda r: (r[3] or 0, r[1])):
            payload = _load_json(payload_raw) or {}
            resources = payload.get("resources") or []
            by_id = {r.get("id"): r for r in resources if isinstance(r, dict)}
            for rel in payload.get("relationships") or []:
                kind = (rel.get("kind") or "").strip()
                mapped = REL_KIND_MAP.get(kind)
                if mapped is None:
                    self._count("skip", "declared:unknown_kind")
                    continue
                src, tgt = by_id.get(rel.get("source")), by_id.get(rel.get("target"))
                if src is None or tgt is None:
                    self._count("skip", "declared:target_not_in_payload")
                    continue
                s_id = _canonical(src.get("id"), src.get("type"))
                t_id = _canonical(tgt.get("id"), tgt.get("type"))
                if s_id is None or t_id is None:
                    self._count("skip", "declared:unc canonicalizable")
                    continue
                self.add(source_type="RESOURCE", source_id=s_id, rel_type=mapped,
                         target_type="RESOURCE", target_id=t_id,
                         producer="cloud_import" if source == "import" else "discovery_promotion",
                         producer_ref=inv_id, evidence_id=inv_id, evidence_kind="inventory",
                         verified_at=created_at, ttl=604800)
            run = runs_by_inventory.get(inv_id)
            if run is not None:
                self.add(source_type="INVENTORY", source_id=inv_id, rel_type="DERIVED_FROM",
                         target_type="COLLECTION_RUN", target_id=run[0],
                         producer="discovery_promotion", producer_ref=inv_id,
                         evidence_id=run[0], evidence_kind="collection_run",
                         verified_at=created_at)
                prev = prev_inventory_by_source.get(run[1])
                if prev is not None:
                    self.add(source_type="INVENTORY", source_id=inv_id, rel_type="SUPERSEDES",
                             target_type="INVENTORY", target_id=prev,
                             producer="discovery_promotion", producer_ref=inv_id,
                             evidence_id=inv_id, evidence_kind="inventory",
                             verified_at=created_at)
                prev_inventory_by_source[run[1]] = inv_id
        # --- collection runs -> data sources
        for run_id, source_id, created_at in conn.execute(sa.text(
                "SELECT id, source_id, created_at FROM collection_runs")).fetchall():
            self.add(source_type="COLLECTION_RUN", source_id=run_id, rel_type="COLLECTED_FROM",
                     target_type="DATA_SOURCE", target_id=source_id,
                     producer="collection_persistence", producer_ref=run_id,
                     evidence_id=run_id, evidence_kind="collection_run",
                     verified_at=created_at)
        # --- collected resources -> sources (only with an observation)
        latest_obs = {}
        for resource_id, run_id, observed_at in conn.execute(sa.text(
                "SELECT resource_id, run_id, observed_at FROM resource_observations "
                "ORDER BY observed_at")).fetchall():
            latest_obs[resource_id] = run_id
        for res_id, source_id, kind, external_id, created_at in conn.execute(sa.text(
                "SELECT id, source_id, kind, external_id, created_at FROM collected_resources")).fetchall():
            run_id = latest_obs.get(res_id)
            if run_id is None:
                self._count("skip", "COLLECTED_FROM:no_observation")
                continue
            self.add(source_type="RESOURCE", source_id=_canonical(external_id, kind),
                     rel_type="COLLECTED_FROM", target_type="DATA_SOURCE", target_id=source_id,
                     producer="collection_persistence", producer_ref=run_id,
                     evidence_id=run_id, evidence_kind="collection_run",
                     verified_at=created_at)
        # --- contracts
        inventories_by_id = {r[0]: r[1] for r in conn.execute(sa.text(
            "SELECT id, payload FROM inventories")).fetchall()}
        for cid, snapshot_id, body_raw, version, created_at in conn.execute(sa.text(
                "SELECT id, snapshot_id, body, version, created_at FROM recovery_contracts")).fetchall():
            body = _load_json(body_raw) or {}
            snapshot = _load_json(inventories_by_id.get(snapshot_id)) or {}
            by_id = {r.get("id"): r for r in snapshot.get("resources") or [] if isinstance(r, dict)}

            def snap_canonical(stored):
                stored = str(stored or "")
                if stored.startswith("local://"):
                    return stored
                res = by_id.get(stored)
                if res is None:
                    return None
                return _canonical(stored, res.get("type"))

            workload = snap_canonical(body.get("workload_id"))
            if workload is None:
                self._count("skip", "PROTECTS:workload_not_in_snapshot")
            else:
                self.add(source_type="CONTRACT", source_id=cid, source_version=version,
                         rel_type="PROTECTS", target_type="RESOURCE", target_id=workload,
                         producer="contract_creation", producer_ref=cid,
                         evidence_id=cid, evidence_kind="contract", verified_at=created_at)
                for backup in body.get("backup_ids") or []:
                    backup_id = snap_canonical(backup)
                    if backup_id is None:
                        self._count("skip", "BACKS_UP:backup_not_in_snapshot")
                        continue
                    self.add(source_type="RESOURCE", source_id=workload, source_version=version,
                             rel_type="BACKS_UP", target_type="RESOURCE", target_id=backup_id,
                             producer="contract_creation", producer_ref=cid,
                             evidence_id=cid, evidence_kind="contract", verified_at=created_at)
            for arn in (body.get("recovery_principal_arn"),
                        body.get("independent_recovery_principal_arn")):
                if not arn:
                    continue
                if not str(arn).startswith("arn:"):
                    self._count("skip", "RECOVERS_VIA:not_an_arn")
                    continue
                self.add(source_type="CONTRACT", source_id=cid, source_version=version,
                         rel_type="RECOVERS_VIA", target_type="PRINCIPAL", target_id=str(arn),
                         producer="contract_creation", producer_ref=cid,
                         evidence_id=cid, evidence_kind="contract", verified_at=created_at)
        # --- analyses: ASSESSES, EVIDENCES, SUPERSEDES
        prev_analysis_by_contract = {}
        for aid, contract_id, snapshot_id, created_at in conn.execute(sa.text(
                "SELECT id, contract_id, snapshot_id, created_at FROM analyses "
                "ORDER BY created_at, id")).fetchall():
            self.add(source_type="ANALYSIS", source_id=aid, rel_type="ASSESSES",
                     target_type="CONTRACT", target_id=contract_id,
                     producer="analysis_completion", producer_ref=aid,
                     evidence_id=aid, evidence_kind="analysis", verified_at=created_at)
            if snapshot_id:
                self.add(source_type="INVENTORY", source_id=snapshot_id, rel_type="EVIDENCES",
                         target_type="ANALYSIS", target_id=aid,
                         producer="analysis_completion", producer_ref=aid,
                         evidence_id=aid, evidence_kind="analysis", verified_at=created_at)
            prev = prev_analysis_by_contract.get(contract_id)
            if prev is not None:
                self.add(source_type="ANALYSIS", source_id=aid, rel_type="SUPERSEDES",
                         target_type="ANALYSIS", target_id=prev,
                         producer="analysis_completion", producer_ref=aid,
                         evidence_id=aid, evidence_kind="analysis", verified_at=created_at)
            prev_analysis_by_contract[contract_id] = aid
        # --- evidence reviews / monitors
        for rid, analysis_id, comp_id, created_at in conn.execute(sa.text(
                "SELECT id, analysis_id, comparison_snapshot_id, created_at FROM evidence_reviews")).fetchall():
            self.add(source_type="INVENTORY", source_id=comp_id, rel_type="EVIDENCES",
                     target_type="EVIDENCE_REVIEW", target_id=rid,
                     producer="evidence_review_creation", producer_ref=rid,
                     evidence_id=rid, evidence_kind="evidence_review", verified_at=created_at)
        for mid, analysis_id, source_id, created_at in conn.execute(sa.text(
                "SELECT id, analysis_id, source_id, created_at FROM evidence_monitors")).fetchall():
            self.add(source_type="EVIDENCE_MONITOR", source_id=mid, rel_type="MONITORS",
                     target_type="ANALYSIS", target_id=analysis_id,
                     producer="monitor_creation", producer_ref=mid,
                     evidence_id=mid, evidence_kind="evidence_monitor", verified_at=created_at)
            # No monitor -> source leg: EvidenceMonitor.source_id references
            # an EvidenceSource, which has no entity type in the closed
            # enum (same rule as the live writer).
        # --- scans: CONTAINS, AFFECTS, HAS_SCAN
        requalified = {row[0] for row in conn.execute(sa.text(
            "SELECT id FROM sbom_scans WHERE correction_notice IS NOT NULL")).fetchall()}
        release_ids = {row[0] for row in conn.execute(sa.text(
            "SELECT external_id FROM collected_resources WHERE kind = 'release_artifact'")).fetchall()}
        scans = conn.execute(sa.text(
            "SELECT id, target, created_at FROM sbom_scans")).fetchall()
        for scan_id, target, created_at in scans:
            invalid = scan_id in requalified
            status = "invalidated" if invalid else "active"
            reason = "g2_requalification" if invalid else None
            components = conn.execute(sa.text(
                "SELECT name, version, ecosystem, purl FROM sbom_components WHERE scan_id = :scan"),
                {"scan": scan_id}).fetchall()
            by_name_version = {}
            for name, version, eco, purl in components:
                key = _component_key(eco, name, version, purl)
                if key is None:
                    continue
                by_name_version[(name, version)] = (key, eco)
                self.add(source_type="SBOM_SCAN", source_id=scan_id, rel_type="CONTAINS",
                         target_type="COMPONENT", target_id=key,
                         producer="scan_completion", producer_ref=scan_id,
                         evidence_id=scan_id, evidence_kind="sbom_scan",
                         verified_at=created_at, status=status, reason=reason, ttl=None)
            for advisory_id, comp_name, comp_version, fixed in conn.execute(sa.text(
                    "SELECT advisory_id, component_name, component_version, fixed_version "
                    "FROM vulnerability_findings WHERE scan_id = :scan"), {"scan": scan_id}).fetchall():
                if not ADVISORY_RE.match(str(advisory_id or "")):
                    self._count("skip", "AFFECTS:unknown_advisory_shape")
                    continue
                matched = by_name_version.get((comp_name, comp_version))
                if matched is None:
                    self._count("skip", "AFFECTS:no_same_scan_component")
                    continue
                key, _eco = matched
                self.add(source_type="ADVISORY", source_id=str(advisory_id), rel_type="AFFECTS",
                         target_type="COMPONENT", target_id=key,
                         producer="scan_completion", producer_ref=scan_id,
                         evidence_id=scan_id, evidence_kind="sbom_scan",
                         verified_at=created_at, status=status, reason=reason, ttl=604800,
                         )
            if target in release_ids:
                rel_id = _canonical(target, "release_artifact")
                self.add(source_type="RESOURCE", source_id=rel_id, rel_type="HAS_SCAN",
                         target_type="SBOM_SCAN", target_id=scan_id,
                         producer="scan_completion", producer_ref=scan_id,
                         evidence_id=scan_id, evidence_kind="sbom_scan",
                         verified_at=created_at)
            else:
                self._count("skip", "HAS_SCAN:no_exact_release_match")
        # No audit row is written for the backfill itself: the migration
        # tests (test_evidence_monitoring_migration /
        # test_evidence_review_migration) pin EXACT preservation of every
        # prior row across an upgrade, and 0010/0011 add zero rows to
        # pre-existing tables. The backfill's result is fully derivable
        # afterwards from the domain_relationships table (edge counts by
        # type/status), and a re-run of _Backfill recomputes the same
        # skip counts deterministically without inserting anything.


def upgrade():
    op.create_table(
        "domain_relationships",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("workspace_id", sa.String(20), nullable=False, server_default="primary"),
        sa.Column("source_type", sa.String(32), nullable=False),
        sa.Column("source_id", sa.String(2048), nullable=False),
        sa.Column("source_version", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("rel_type", sa.String(32), nullable=False),
        sa.Column("target_type", sa.String(32), nullable=False),
        sa.Column("target_id", sa.String(2048), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="active"),
        sa.Column("producer", sa.String(32), nullable=False),
        sa.Column("producer_ref", sa.String(36), nullable=False),
        sa.Column("evidence_id", sa.String(36), nullable=False),
        sa.Column("evidence_kind", sa.String(32), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.Column("updated_at", sa.Float(), nullable=False),
        sa.Column("last_verified_at", sa.Float(), nullable=False),
        sa.Column("verified_by", sa.String(36), nullable=True),
        sa.Column("stale_after_seconds", sa.Integer(), nullable=True),
        sa.Column("invalidated_at", sa.Float(), nullable=True),
        sa.Column("invalidated_by", sa.String(36), nullable=True),
        sa.Column("invalidation_reason", sa.String(500), nullable=True),
        sa.Column("detail", sa.JSON(), nullable=False, server_default="{}"),
        sa.UniqueConstraint("workspace_id", "source_type", "source_id", "source_version",
                            "rel_type", "target_type", "target_id",
                            name="uq_domain_relationship"),
        sa.CheckConstraint("status IN ('active', 'superseded', 'invalidated')",
                           name="ck_domain_relationship_status"),
        sa.CheckConstraint(
            "source_type IN ('RESOURCE', 'PRINCIPAL', 'COMPONENT', 'ADVISORY', 'CONTRACT', "
            "'ANALYSIS', 'INVENTORY', 'SBOM_SCAN', 'DATA_SOURCE', 'COLLECTION_RUN', "
            "'EVIDENCE_REVIEW', 'EVIDENCE_MONITOR')",
            name="ck_domain_relationship_source_type"),
        sa.CheckConstraint(
            "target_type IN ('RESOURCE', 'PRINCIPAL', 'COMPONENT', 'ADVISORY', 'CONTRACT', "
            "'ANALYSIS', 'INVENTORY', 'SBOM_SCAN', 'DATA_SOURCE', 'COLLECTION_RUN', "
            "'EVIDENCE_REVIEW', 'EVIDENCE_MONITOR')",
            name="ck_domain_relationship_target_type"),
        sa.CheckConstraint(
            "rel_type IN ('CONTAINS', 'DEPENDS_ON', 'ENCRYPTED_BY', 'STORED_IN', 'BACKS_UP', "
            "'PROTECTS', 'RECOVERS_VIA', 'ASSESSES', 'EVIDENCES', 'AFFECTS', 'HAS_SCAN', "
            "'SUPERSEDES', 'MONITORS', 'COLLECTED_FROM', 'DERIVED_FROM')",
            name="ck_domain_relationship_rel_type"),
        sa.CheckConstraint(
            "producer IN ('discovery_promotion', 'cloud_import', 'collection_persistence', "
            "'contract_creation', 'analysis_completion', 'evidence_review_creation', "
            "'scan_completion', 'advisory_refresh', 'monitor_creation', 'requalification')",
            name="ck_domain_relationship_producer"),
        sa.CheckConstraint(
            "evidence_kind IN ('collection_run', 'sbom_scan', 'inventory', 'contract', "
            "'analysis', 'evidence_review', 'advisory_cache', 'evidence_monitor')",
            name="ck_domain_relationship_evidence_kind"),
        sa.CheckConstraint("NOT (source_type = target_type AND source_id = target_id)",
                           name="ck_domain_relationship_no_self_edge"),
    )
    # L10 (Phase 6 verdict §4): a previous 0012 -> 0011 downgrade
    # renames `incidents` aside to `incidents_0012_archive`
    # instead of dropping it, because incident rows are
    # operator-created and not derivable. If the archive exists,
    # rename it back — restoring the rows — instead of creating
    # an empty table. A renamed-back table keeps its indexes, so
    # the incidents indexes below are skipped in that case.
    # 0008 merge (0015, path b): a Mac database that applied the Mac's
    # 0008_incidents migration already HAS an incidents table (narrow
    # shape: no title/kind/severity/..., event_id NOT NULL UNIQUE).
    # Creating it again would fail ("table incidents already exists",
    # probe-verified), so skip creation — and skip its indexes, which
    # reference columns the narrow table lacks. 0013 widens the table
    # and 0015 merges it into final form; nothing is lost by skipping.
    restored_incidents = sa.inspect(op.get_bind()).has_table(
        "incidents_0012_archive")
    preexisting_incidents = sa.inspect(op.get_bind()).has_table("incidents")
    if restored_incidents:
        op.rename_table("incidents_0012_archive", "incidents")
    elif not preexisting_incidents:
        op.create_table(
            "incidents",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("source_id", sa.String(36), sa.ForeignKey("data_sources.id"), nullable=True),
            sa.Column("kind", sa.String(32), nullable=False),
            sa.Column("severity", sa.String(20), nullable=False, server_default="medium"),
            sa.Column("status", sa.String(20), nullable=False, server_default="open"),
            sa.Column("title", sa.String(500), nullable=False),
            sa.Column("message", sa.Text(), nullable=False, server_default=""),
            sa.Column("resource_id", sa.String(64), nullable=True),
            sa.Column("details", sa.JSON(), nullable=False, server_default="{}"),
            sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id"), nullable=True),
            sa.Column("created_at", sa.Float(), nullable=False),
            sa.Column("resolved_at", sa.Float(), nullable=True),
            sa.CheckConstraint("status IN ('open', 'investigating', 'resolved')",
                               name="ck_incident_status"),
            sa.CheckConstraint("severity IN ('low', 'medium', 'high', 'critical')",
                               name="ck_incident_severity"),
        )
    # L10 (consolidated fix round): the same rename-archive pattern as
    # incidents — containment-policy rows are operator-created (via
    # POST /api/containment-policies; the engine never invents one) and
    # not derivable. If the archive exists, rename it back — restoring
    # the rows — instead of creating an empty table. A renamed-back
    # table keeps its indexes, so the containment_policies indexes
    # below are skipped in that case.
    restored_policies = sa.inspect(op.get_bind()).has_table(
        "containment_policies_0012_archive")
    if restored_policies:
        op.rename_table("containment_policies_0012_archive", "containment_policies")
    else:
        op.create_table(
            "containment_policies",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("contract_id", sa.String(36), sa.ForeignKey("recovery_contracts.id"), nullable=False),
            sa.Column("name", sa.String(160), nullable=False),
            sa.Column("operations", sa.JSON(), nullable=False, server_default="[]"),
            sa.Column("status", sa.String(20), nullable=False, server_default="active"),
            sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("created_at", sa.Float(), nullable=False),
            sa.CheckConstraint("status IN ('active', 'superseded')",
                               name="ck_containment_policy_status"),
        )
    op.create_table(
        "hardening_recommendations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("analysis_id", sa.String(36), sa.ForeignKey("analyses.id"), nullable=False),
        sa.Column("control_id", sa.String(160), nullable=False),
        sa.Column("cost", sa.Float(), nullable=True),
        sa.Column("status", sa.String(20), nullable=False, server_default="proposed"),
        sa.Column("detail", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.CheckConstraint("status IN ('proposed', 'accepted', 'rejected')",
                           name="ck_hardening_recommendation_status"),
        sa.UniqueConstraint("analysis_id", "control_id",
                            name="uq_hardening_recommendation"),
    )
    op.create_table(
        "release_rebuilds",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("release_version", sa.String(40), nullable=False),
        sa.Column("source_digest", sa.String(64), nullable=True),
        sa.Column("artifact_digest", sa.String(64), nullable=True),
        sa.Column("image_id", sa.String(128), nullable=True),
        sa.Column("status", sa.String(20), nullable=False, server_default="pending"),
        sa.Column("sbom_scan_id", sa.String(36), sa.ForeignKey("sbom_scans.id"), nullable=True),
        sa.Column("approved", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("approved_by", sa.String(36), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("detail", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.Column("finished_at", sa.Float(), nullable=True),
        sa.CheckConstraint("status IN ('pending', 'running', 'succeeded', 'failed', 'unsupported')",
                           name="ck_release_rebuild_status"),
    )
    for table in ("domain_relationships", "incidents", "containment_policies",
                  "hardening_recommendations", "release_rebuilds"):
        # L10: a renamed-back incidents / containment_policies table
        # keeps its indexes; a pre-existing (Mac narrow) incidents table
        # keeps its own index and lacks the other columns.
        if table == "incidents" and (restored_incidents or preexisting_incidents):
            continue
        if table == "containment_policies" and restored_policies:
            continue
        op.create_index(f"ix_{table}_created_id", table, ["created_at", "id"])
    op.create_index("ix_domain_relationships_source", "domain_relationships",
                    ["workspace_id", "source_type", "source_id", "status"])
    op.create_index("ix_domain_relationships_target", "domain_relationships",
                    ["workspace_id", "target_type", "target_id", "status"])
    op.create_index("ix_domain_relationships_type_target", "domain_relationships",
                    ["workspace_id", "rel_type", "target_type", "target_id", "status"])
    op.create_index("ix_domain_relationships_evidence", "domain_relationships",
                    ["evidence_id", "evidence_kind"])
    op.create_index("ix_domain_relationships_freshness", "domain_relationships",
                    ["workspace_id", "rel_type", "last_verified_at"])
    if not (restored_incidents or preexisting_incidents):
        op.create_index("ix_incidents_source_id", "incidents", ["source_id"])
        op.create_index("ix_incidents_kind", "incidents", ["kind"])
        op.create_index("ix_incidents_status", "incidents", ["status"])
        op.create_index("ix_incidents_resource_id", "incidents", ["resource_id"])
        op.create_index("ix_incidents_created_at", "incidents", ["created_at"])
    if not restored_policies:
        op.create_index("ix_containment_policies_contract_id", "containment_policies", ["contract_id"])
        op.create_index("ix_containment_policies_status", "containment_policies", ["status"])
        op.create_index("ix_containment_policies_created_at", "containment_policies", ["created_at"])
    op.create_index("ix_hardening_recommendations_analysis_id", "hardening_recommendations", ["analysis_id"])
    op.create_index("ix_hardening_recommendations_status", "hardening_recommendations", ["status"])
    op.create_index("ix_hardening_recommendations_created_at", "hardening_recommendations", ["created_at"])
    op.create_index("ix_release_rebuilds_release_version", "release_rebuilds", ["release_version"])
    op.create_index("ix_release_rebuilds_status", "release_rebuilds", ["status"])
    op.create_index("ix_release_rebuilds_created_at", "release_rebuilds", ["created_at"])
    _Backfill(op.get_bind()).run()


def downgrade():
    # L10 (Phase 6 verdict §4; extended in the consolidated fix round):
    # `incidents` and `containment_policies` are NOT dropped. Their rows
    # are operator-created (manual reports, scan-failure triage;
    # operator-authored containment policies) and not derivable from any
    # other table, so dropping the tables destroyed them on a full
    # downgrade. Rename the tables aside instead; the 0012 upgrade
    # renames them back, restoring the rows. The other three tables are
    # dropped as before (domain_relationships rows are derived edges;
    # hardening_recommendations / release_rebuilds rows are re-derivable
    # by re-running the jobs that produced them).
    for table in ("release_rebuilds", "hardening_recommendations",
                  "domain_relationships"):
        op.drop_table(table)
    # Guarded: 0015's downgrade drops an EMPTY incidents table (its
    # create-path reverse), so by the time this downgrade runs the table
    # may already be gone — there is nothing to archive then, and the
    # rename must not fail the chain. Found by the coordinator's
    # step2a-migration-chain re-run (2026-12-01): the chain DB holds no
    # incident rows, 0015 dropped the empty table, and the unguarded
    # rename aborted the 0012→0011 downgrade. Same guard on
    # containment_policies for symmetry (nothing above 0012 drops it, but
    # the archive must never fail a downgrade for a missing table).
    insp = sa.inspect(op.get_bind())
    if insp.has_table("incidents"):
        op.rename_table("incidents", "incidents_0012_archive")
    if insp.has_table("containment_policies"):
        op.rename_table("containment_policies", "containment_policies_0012_archive")
