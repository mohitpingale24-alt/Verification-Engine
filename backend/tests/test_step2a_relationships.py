"""Step 2a / P1 — relationship architecture regression tests.

Covers the design doc §11 list (uniqueness, workspace isolation,
provenance, G3 canonical mapping, rejection, component identity, closed
enum, self-edge, contract edges, stale/invalidation propagation, impact
query, backfill, migration, no-string-matching) plus the follow-up
end-to-end properties: discovery -> Twin / eligibility visibility,
source-removal no-orphan rule, restart persistence, and discovery dedup.
"""
import importlib.util
import json
import time
from pathlib import Path

import pytest
from sqlalchemy import select, text

from backend.app.data_collection import service as service_module
from backend.app.data_collection.service import canonical_resource_id
from backend.app.database import (Analysis, CollectionRun, CollectedResource, DataSource,
                                  DomainRelationship, Inventory, Job, RecoveryContract,
                                  SbomComponent, SbomScan, User, VulnerabilityFinding)
from backend.app.relationships import (RelationshipError, invalidate_edges_by_evidence,
                                       supersede_edges, write_relationships)
from backend.tests.gate_helpers import (drain, make_source, sign_in, sync_and_drain,
                                        workspace)
from backend.tests.test_data_collection_g3_reassessment import (
    create_contract, write_cloud_inventory)

DEVOPS = "arn:aws:iam::123456789012:role/DevOpsRole"
RECOVERY = "arn:aws:iam::123456789012:role/RecoveryRole"


def _factory_user(app):
    with app.state.session_factory() as db:
        user = db.scalars(select(User)).first()
        return app.state.session_factory, user.id


def _seed_run(factory, user_id):
    """A data source + collection run to serve as writer evidence."""
    with factory() as db:
        source = DataSource(name="seed", kind="local_directory",
                            config={"path": "/tmp"}, created_by=user_id)
        db.add(source)
        db.flush()
        run = CollectionRun(source_id=source.id, status="succeeded", created_by=user_id)
        db.add(run)
        db.flush()
        db.commit()
        return source.id, run.id


def _resource_edge(source_external, target_external, rel_type="CONTAINS",
                   source_kind="local_directory", target_kind="local_file"):
    return {"source_type": "RESOURCE",
            "source_id": canonical_resource_id(source_kind, source_external),
            "rel_type": rel_type, "target_type": "RESOURCE",
            "target_id": canonical_resource_id(target_kind, target_external)}


def test_writer_uniqueness_upsert_and_version(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    source_id, run_id = _seed_run(factory, user_id)
    with factory() as db:
        db.add(CollectedResource(id="r-dir", source_id=source_id, kind="local_directory",
                                 external_id="/proj", name="proj", content_sha256="a" * 64,
                                 details={}))
        db.add(CollectedResource(id="r-file", source_id=source_id, kind="local_file",
                                 external_id="/proj/app.py", name="app.py",
                                 content_sha256="b" * 64, details={}))
        db.commit()
    edges = [_resource_edge("/proj", "/proj/app.py")]
    with factory() as db:
        write_relationships(db, producer="discovery_promotion", producer_ref=run_id,
                            evidence_id=run_id, evidence_kind="collection_run",
                            edges=edges, actor=user_id)
        db.commit()
    with factory() as db:
        rows = db.scalars(select(DomainRelationship)).all()
        assert len(rows) == 1
        first_verified = rows[0].last_verified_at
    time.sleep(0.01)
    with factory() as db:
        write_relationships(db, producer="discovery_promotion", producer_ref=run_id,
                            evidence_id=run_id, evidence_kind="collection_run",
                            edges=edges, actor=user_id)
        db.commit()
        rows = db.scalars(select(DomainRelationship)).all()
        assert len(rows) == 1, "second write must upsert, not duplicate"
        assert rows[0].status == "active"
        assert rows[0].last_verified_at >= first_verified
    # Same endpoints with a different source_version is a second row.
    with factory() as db:
        write_relationships(db, producer="contract_creation", producer_ref=run_id,
                            evidence_id=run_id, evidence_kind="collection_run",
                            edges=[{**edges[0], "source_version": 2}], actor=user_id)
        db.commit()
        assert len(db.scalars(select(DomainRelationship)).all()) == 2


def test_writer_rejects_other_workspace_and_queries_hide_it(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    source_id, run_id = _seed_run(factory, user_id)
    with factory() as db:
        db.add(CollectedResource(id="r-dir", source_id=source_id, kind="local_directory",
                                 external_id="/proj", name="proj", content_sha256="a" * 64,
                                 details={}))
        db.add(CollectedResource(id="r-file", source_id=source_id, kind="local_file",
                                 external_id="/proj/app.py", name="app.py",
                                 content_sha256="b" * 64, details={}))
        db.commit()
    with factory() as db:
        write_relationships(db, producer="discovery_promotion", producer_ref=run_id,
                            evidence_id=run_id, evidence_kind="collection_run",
                            edges=[_resource_edge("/proj", "/proj/app.py")],
                            workspace_id="primary", actor=user_id)
        db.commit()
        with pytest.raises(RelationshipError):
            write_relationships(db, producer="discovery_promotion", producer_ref=run_id,
                                evidence_id=run_id, evidence_kind="collection_run",
                                edges=[_resource_edge("/proj", "/proj/app.py")],
                                workspace_id="other", actor=user_id)
        db.rollback()
    # An edge row in another workspace (inserted directly, simulating a
    # second tenant's data) is invisible to primary-scoped reads.
    with factory() as db:
        db.execute(text(
            "INSERT INTO domain_relationships (id, workspace_id, source_type, source_id, "
            "source_version, rel_type, target_type, target_id, status, producer, producer_ref, "
            "evidence_id, evidence_kind, created_at, updated_at, last_verified_at, detail) "
            "VALUES ('other-edge', 'other', 'RESOURCE', 'local://local_directory/other', 0, "
            "'CONTAINS', 'RESOURCE', 'local://local_file/other/x.py', 'active', "
            "'discovery_promotion', 'run-x', 'run-x', 'collection_run', 1, 1, 1, '{}')"))
        db.commit()
    listed = client.get("/api/relationships").json()["items"]
    assert all(e["id"] != "other-edge" for e in listed)
    assert all(e["source"]["id"] != "local://local_directory/other" for e in listed)
    impact = client.get("/api/impact", params={"entity_type": "RESOURCE",
                                               "entity_id": "local://local_directory/other"})
    assert impact.status_code == 200
    assert impact.json()["edges"] == []


def test_writer_requires_provenance(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    source_id, run_id = _seed_run(factory, user_id)
    with factory() as db:
        for bad_evidence in (None, "", "missing-row"):
            with pytest.raises(RelationshipError):
                write_relationships(db, producer="discovery_promotion", producer_ref=run_id,
                                    evidence_id=bad_evidence, evidence_kind="collection_run",
                                    edges=[_resource_edge("/proj", "/proj/app.py")],
                                    actor=user_id)
            db.rollback()
        with pytest.raises(RelationshipError):
            write_relationships(db, producer="discovery_promotion", producer_ref=run_id,
                                evidence_id=run_id, evidence_kind="bogus_kind",
                                edges=[_resource_edge("/proj", "/proj/app.py")],
                                actor=user_id)
        db.rollback()


def test_canonical_g3_impact_both_spellings(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    payload = {"account_id": "123456789012", "regions": ["ap-south-1"],
               "collected_at": "2026-11-29T00:00:00Z", "source": "import",
               "resources": [
                   {"id": "i-payments", "type": "ec2_instance", "account_id": "123456789012",
                    "region": "ap-south-1", "name": "i-payments", "properties": {}, "tags": {}, "evidence": {}},
                   {"id": "vol-1", "type": "ebs_volume", "account_id": "123456789012",
                    "region": "ap-south-1", "name": "vol-1", "properties": {}, "tags": {}, "evidence": {}}],
               "principals": [],
               "relationships": [{"source": "i-payments", "target": "vol-1", "kind": "depends_on"}],
               "gaps": []}
    path = tmp_path / "cloud.json"
    path.write_text(json.dumps(payload))
    source = make_source(client, "cloud_import", "Cloud", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    native = client.get("/api/impact", params={"entity_type": "RESOURCE",
                                               "entity_id": "i-payments",
                                               "kind": "ec2_instance"}).json()
    canonical = client.get("/api/impact", params={
        "entity_type": "RESOURCE", "entity_id": "local://ec2_instance/i-payments"}).json()
    assert native["entity"]["id"] == canonical["entity"]["id"] == "local://ec2_instance/i-payments"
    # Both spellings resolve to the same two edges: the declared
    # DEPENDS_ON plus the COLLECTED_FROM the persistence loop writes
    # for the same resource.
    assert native["edges"] == canonical["edges"] and len(native["edges"]) == 2
    assert {e["rel_type"] for e in native["edges"]} == {"DEPENDS_ON", "COLLECTED_FROM"}
    depends = [e for e in native["edges"] if e["rel_type"] == "DEPENDS_ON"]
    assert len(depends) == 1
    assert depends[0]["target"]["id"] == "local://ebs_volume/vol-1"
    assert "local://ec2_instance/local://" not in json.dumps(native)


def test_canonical_rejection(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    with pytest.raises(RelationshipError):
        canonical_resource_id("ec2_instance", "  ")
    # Any non-empty kind canonicalizes (the G3 test pins aws_s3_bucket);
    # kind validation is the writer's endpoint-resolution job, not the
    # canonicalizer's.
    assert canonical_resource_id("aws_s3_bucket", "bucket-1") == "local://aws_s3_bucket/bucket-1"
    with pytest.raises(RelationshipError):
        canonical_resource_id("ec2_instance", "s3://bucket/key")
    # The writer rejects the same malformed endpoints.
    factory, user_id = _factory_user(app)
    source_id, run_id = _seed_run(factory, user_id)
    with factory() as db:
        with pytest.raises(RelationshipError):
            write_relationships(db, producer="discovery_promotion", producer_ref=run_id,
                                evidence_id=run_id, evidence_kind="collection_run",
                                edges=[_resource_edge("s3://bucket", "/proj/app.py")],
                                actor=user_id)


def test_component_identity_across_scans(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    _source_id, run_id = _seed_run(factory, user_id)
    with factory() as db:
        scans = []
        for i in range(2):
            scan = SbomScan(target="/proj", tool="osv", status="completed",
                            advisory_stale=False, created_by=user_id)
            db.add(scan)
            db.flush()
            db.add(SbomComponent(scan_id=scan.id, name="requests", version="2.31.0",
                                 ecosystem="PyPI", purl="pkg:pypi/requests@2.31.0"))
            scans.append(scan.id)
        db.commit()
    with factory() as db:
        for scan_id in scans:
            write_relationships(db, producer="scan_completion", producer_ref=scan_id,
                                evidence_id=scan_id, evidence_kind="sbom_scan",
                                edges=[{"source_type": "SBOM_SCAN", "source_id": scan_id,
                                        "rel_type": "CONTAINS", "target_type": "COMPONENT",
                                        "target_id": "pkg:pypi/requests@2.31.0",
                                        "stale_after_seconds": None}],
                                actor=user_id)
        db.commit()
        rows = db.scalars(select(DomainRelationship).where(
            DomainRelationship.rel_type == "CONTAINS")).all()
        assert {r.target_id for r in rows} == {"pkg:pypi/requests@2.31.0"}
        assert len(rows) == 2  # one per scan, same component endpoint


def test_closed_enum_and_triples(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    _source_id, run_id = _seed_run(factory, user_id)
    with factory() as db:
        base = {"source_type": "RESOURCE", "source_id": "/proj",
                "rel_type": "CONTAINS", "target_type": "RESOURCE", "target_id": "/proj/x"}
        for bad in ({"rel_type": "LOVES"}, {"source_type": "UNICORN"},
                    {"target_type": "UNICORN"},
                    {"source_type": "ADVISORY", "rel_type": "CONTAINS",
                     "target_type": "RESOURCE"},
                    {"source_type": "RESOURCE", "rel_type": "AFFECTS",
                     "target_type": "COMPONENT"}):
            with pytest.raises(RelationshipError):
                write_relationships(db, producer="discovery_promotion", producer_ref=run_id,
                                    evidence_id=run_id, evidence_kind="collection_run",
                                    edges=[{**base, **bad}], actor=user_id)
            db.rollback()


def test_self_edge_rejected(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    _source_id, run_id = _seed_run(factory, user_id)
    with factory() as db:
        with pytest.raises(RelationshipError):
            write_relationships(db, producer="discovery_promotion", producer_ref=run_id,
                                evidence_id=run_id, evidence_kind="collection_run",
                                edges=[_resource_edge("/proj", "/proj")], actor=user_id)


def test_contract_edges_create_update_supersede_and_eligibility(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    path = write_cloud_inventory(tmp_path, "inventory.json")
    source = make_source(client, "cloud_import", "Cloud", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    contract = create_contract(client, run["inventory_id"])
    edges = client.get("/api/relationships", params={"rel_type": "PROTECTS"}).json()["items"]
    assert len(edges) == 1
    assert edges[0]["source"]["id"] == contract["id"]
    assert edges[0]["target"]["id"] == "local://ec2_instance/i-payments"
    assert edges[0]["source_version"] == 1
    backs_up = client.get("/api/relationships", params={"rel_type": "BACKS_UP"}).json()["items"]
    assert len(backs_up) == 1 and backs_up[0]["target"]["id"] == "local://recovery_point/rp-a"
    recovers = client.get("/api/relationships", params={"rel_type": "RECOVERS_VIA"}).json()["items"]
    assert len(recovers) == 1 and recovers[0]["target"]["id"] == RECOVERY
    eligibility = client.get(f"/api/contracts/{contract['id']}/eligibility").json()
    assert eligibility["decision"] == "eligible", eligibility
    assert eligibility["workload"] == "local://ec2_instance/i-payments"
    # Update (version bump) supersedes the old-version edges.
    body = dict(contract)
    body.pop("id"); body.pop("version"); body.pop("created_at"); body.pop("updated_at")
    updated = client.put(f"/api/contracts/{contract['id']}", json=body,
                         headers={"If-Match": '"1"'})
    assert updated.status_code == 200, updated.text
    assert updated.json()["version"] == 2
    old = client.get("/api/relationships", params={"status": "superseded"}).json()["items"]
    assert len(old) == 3, old  # PROTECTS + BACKS_UP + RECOVERS_VIA, version 1
    current = client.get("/api/relationships", params={"status": "active"}).json()["items"]
    # The discovery run also wrote non-contract edges (COLLECTED_FROM,
    # DERIVED_FROM, DEPENDS_ON); only the three contract legs are
    # expected to be exactly three after the version bump.
    contract_legs = [e for e in current
                     if e["rel_type"] in ("PROTECTS", "BACKS_UP", "RECOVERS_VIA")]
    assert len(contract_legs) == 3, contract_legs
    assert {e["source_version"] for e in contract_legs} == {2}


def test_affects_edge_freshness_stale_after_ttl(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    _source_id, run_id = _seed_run(factory, user_id)
    with factory() as db:
        scan = SbomScan(target="/proj", tool="osv", status="completed",
                        advisory_stale=False, created_by=user_id)
        db.add(scan)
        db.flush()
        db.add(SbomComponent(scan_id=scan.id, name="requests", version="2.28.0",
                             ecosystem="PyPI", purl="pkg:pypi/requests@2.28.0"))
        from backend.app.database import AdvisoryCache
        db.add(AdvisoryCache(advisory_id="GHSA-9hjg-9r4m-mvj7", ecosystem="PyPI",
                             package="requests", version="2.28.0", payload={}))
        db.commit()
        write_relationships(db, producer="scan_completion", producer_ref=scan.id,
                            evidence_id=scan.id, evidence_kind="sbom_scan",
                            edges=[{"source_type": "ADVISORY", "source_id": "GHSA-9hjg-9r4m-mvj7",
                                    "rel_type": "AFFECTS", "target_type": "COMPONENT",
                                    "target_id": "pkg:pypi/requests@2.28.0"}],
                            actor=user_id)
        db.commit()
    fresh = client.get("/api/impact", params={"entity_type": "ADVISORY",
                                              "entity_id": "GHSA-9hjg-9r4m-mvj7"}).json()
    assert fresh["edges"][0]["freshness"] == "fresh"
    assert "advisory_freshness" not in fresh
    with factory() as db:
        edge = db.scalars(select(DomainRelationship)).first()
        edge.last_verified_at = time.time() - 8 * 24 * 3600
        db.commit()
    stale = client.get("/api/impact", params={"entity_type": "ADVISORY",
                                              "entity_id": "GHSA-9hjg-9r4m-mvj7",
                                              "include_stale": "true"}).json()
    assert stale["edges"][0]["freshness"] == "stale"
    assert stale["advisory_freshness"] == "stale"
    hidden = client.get("/api/impact", params={"entity_type": "ADVISORY",
                                               "entity_id": "GHSA-9hjg-9r4m-mvj7"}).json()
    # B6 fix (Phase 6 verdict): a stale advisory edge is reported at
    # DEFAULT parameters, labelled stale — never silently dropped as
    # "no link" (design §7 rule 5). The old assertion here (default ->
    # no edges) pinned the dropped behaviour the verdict found; it is
    # replaced by the new contract, not weakened: the stale state must
    # be visible without asking for it.
    assert len(hidden["edges"]) == 1
    assert hidden["edges"][0]["freshness"] == "stale"
    assert hidden["advisory_freshness"] == "stale"
    assert hidden["affected"]["components"] == ["pkg:pypi/requests@2.28.0"]


def test_b5_invalidated_edge_not_resurrected_by_identical_rewrite(workspace):
    """B5 (Phase 6 verdict §2): invalidation is one-way. Reproduces the
    qualifier's case exactly — active -> invalidated (g2_requalification)
    -> identical re-write -> must still be invalidated, with
    invalidated_at/reason preserved and the evidence untouched. The
    contrast half pins the evidence gate: a superseded edge re-written
    with the SAME evidence stays superseded, while genuinely new
    evidence (a second scan) reactivates it — the B8 mechanism."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    _source_id, run_id = _seed_run(factory, user_id)
    with factory() as db:
        scans = []
        for _ in range(2):
            scan = SbomScan(target="/proj", tool="osv", status="completed",
                            advisory_stale=False, created_by=user_id)
            db.add(scan)
            db.flush()
            db.add(SbomComponent(scan_id=scan.id, name="requests", version="2.28.0",
                                 ecosystem="PyPI", purl="pkg:pypi/requests@2.28.0"))
            scans.append(scan.id)
        from backend.app.database import AdvisoryCache
        for advisory_id in ("GHSA-9hjg-9r4m-mvj7", "GHSA-9wx4-h78v-vm56"):
            db.add(AdvisoryCache(advisory_id=advisory_id, ecosystem="PyPI",
                                 package="requests", version="2.28.0", payload={}))
        db.commit()
        scan_id, scan2_id = scans
    edge1 = {"source_type": "ADVISORY", "source_id": "GHSA-9hjg-9r4m-mvj7",
             "rel_type": "AFFECTS", "target_type": "COMPONENT",
             "target_id": "pkg:pypi/requests@2.28.0"}
    edge2 = dict(edge1, source_id="GHSA-9wx4-h78v-vm56")
    with factory() as db:
        written = write_relationships(db, producer="scan_completion", producer_ref=scan_id,
                                      evidence_id=scan_id, evidence_kind="sbom_scan",
                                      edges=[edge1], actor=user_id)
        assert len(written) == 1
        written = write_relationships(db, producer="scan_completion", producer_ref=scan2_id,
                                      evidence_id=scan2_id, evidence_kind="sbom_scan",
                                      edges=[edge2], actor=user_id)
        assert len(written) == 1
        db.commit()
        rows = db.scalars(select(DomainRelationship)).all()
        assert all(r.status == "active" for r in rows)
        invalidated = invalidate_edges_by_evidence(
            db, evidence_ids=[scan_id], reason="g2_requalification",
            invalidated_by="requalification")
        assert invalidated == 1
        db.commit()
        row1 = db.scalars(select(DomainRelationship).where(
            DomainRelationship.source_id == "GHSA-9hjg-9r4m-mvj7")).one()
        assert row1.status == "invalidated"
        assert row1.invalidation_reason == "g2_requalification"
        invalidated_at = row1.invalidated_at
        assert invalidated_at is not None
    # Identical re-write of the invalidated edge: same producer, same
    # evidence, same edge. Must write nothing and change nothing.
    with factory() as db:
        written = write_relationships(db, producer="scan_completion", producer_ref=scan_id,
                                      evidence_id=scan_id, evidence_kind="sbom_scan",
                                      edges=[edge1], actor=user_id)
        assert written == [], "identical re-write must not write an invalidated edge"
        db.commit()
        row1 = db.scalars(select(DomainRelationship).where(
            DomainRelationship.source_id == "GHSA-9hjg-9r4m-mvj7")).one()
        assert row1.status == "invalidated", "identical re-write resurrected an invalidated edge"
        assert row1.invalidated_at == invalidated_at
        assert row1.invalidation_reason == "g2_requalification"
        assert row1.evidence_id == scan_id
    # Contrast: superseded + same evidence stays superseded; superseded
    # + genuinely new evidence reactivates with refreshed provenance.
    # NOTE: every state check below runs in a FRESH session. The
    # factory uses expire_on_commit=False, so a row loaded into a
    # session keeps its in-memory state after a Core upsert in the same
    # session — re-querying it there would read stale data, not the
    # database row.
    with factory() as db:
        scan3 = SbomScan(target="/proj", tool="osv", status="completed",
                         advisory_stale=False, created_by=user_id)
        db.add(scan3)
        db.flush()
        db.add(SbomComponent(scan_id=scan3.id, name="requests", version="2.28.0",
                             ecosystem="PyPI", purl="pkg:pypi/requests@2.28.0"))
        db.commit()
        scan3_id = scan3.id
    with factory() as db:
        superseded = supersede_edges(db, source_type="ADVISORY",
                                     source_id="GHSA-9wx4-h78v-vm56",
                                     rel_types=["AFFECTS"],
                                     reason="superseded_by_new_scan")
        assert superseded == 1
        db.commit()
    with factory() as db:
        # Same-evidence re-write cannot resurrect a superseded edge.
        written = write_relationships(db, producer="scan_completion", producer_ref=scan2_id,
                                      evidence_id=scan2_id, evidence_kind="sbom_scan",
                                      edges=[edge2], actor=user_id)
        assert written == []
        db.commit()
    with factory() as db:
        row2 = db.scalars(select(DomainRelationship).where(
            DomainRelationship.source_id == "GHSA-9wx4-h78v-vm56")).one()
        assert row2.status == "superseded"
        assert row2.evidence_id == scan2_id
    with factory() as db:
        # New evidence (a third scan) reactivates it, with the
        # evidence refreshed to the re-verifying scan.
        written = write_relationships(db, producer="scan_completion", producer_ref=scan3_id,
                                      evidence_id=scan3_id, evidence_kind="sbom_scan",
                                      edges=[edge2], actor=user_id)
        assert len(written) == 1
        db.commit()
    with factory() as db:
        row2 = db.scalars(select(DomainRelationship).where(
            DomainRelationship.source_id == "GHSA-9wx4-h78v-vm56")).one()
        assert row2.status == "active"
        assert row2.evidence_id == scan3_id
        assert row2.producer == "scan_completion"
        assert row2.invalidation_reason is None


def test_b6_stale_advisory_visible_at_default_impact(workspace):
    """B6 (Phase 6 verdict §2): reproduces the qualifier's case — a
    stale AFFECTS edge at DEFAULT impact parameters must be present,
    labelled stale, with top-level advisory_freshness == "stale" and
    the component still listed (design §7 rule 5, 7-day advisory TTL).
    include_stale=true still works and returns the same edge."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    _source_id, run_id = _seed_run(factory, user_id)
    with factory() as db:
        scan = SbomScan(target="/proj", tool="osv", status="completed",
                        advisory_stale=False, created_by=user_id)
        db.add(scan)
        db.flush()
        db.add(SbomComponent(scan_id=scan.id, name="requests", version="2.28.0",
                             ecosystem="PyPI", purl="pkg:pypi/requests@2.28.0"))
        from backend.app.database import AdvisoryCache
        db.add(AdvisoryCache(advisory_id="GHSA-9hjg-9r4m-mvj7", ecosystem="PyPI",
                             package="requests", version="2.28.0", payload={}))
        db.commit()
        write_relationships(db, producer="scan_completion", producer_ref=scan.id,
                            evidence_id=scan.id, evidence_kind="sbom_scan",
                            edges=[{"source_type": "ADVISORY", "source_id": "GHSA-9hjg-9r4m-mvj7",
                                    "rel_type": "AFFECTS", "target_type": "COMPONENT",
                                    "target_id": "pkg:pypi/requests@2.28.0"}],
                            actor=user_id)
        db.commit()
        edge = db.scalars(select(DomainRelationship)).first()
        edge.last_verified_at = time.time() - 8 * 24 * 3600  # past the 7-day TTL
        db.commit()
    default = client.get("/api/impact", params={"entity_type": "ADVISORY",
                                                "entity_id": "GHSA-9hjg-9r4m-mvj7"}).json()
    assert len(default["edges"]) == 1, default
    assert default["edges"][0]["rel_type"] == "AFFECTS"
    assert default["edges"][0]["freshness"] == "stale"
    assert default["advisory_freshness"] == "stale"
    assert default["affected"]["components"] == ["pkg:pypi/requests@2.28.0"]
    with_stale = client.get("/api/impact", params={"entity_type": "ADVISORY",
                                                   "entity_id": "GHSA-9hjg-9r4m-mvj7",
                                                   "include_stale": "true"}).json()
    assert with_stale["edges"] == default["edges"]
    assert with_stale["advisory_freshness"] == "stale"


def test_impact_single_hop_unknown_legs(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    _source_id, run_id = _seed_run(factory, user_id)
    with factory() as db:
        scan = SbomScan(target="/proj", tool="osv", status="completed",
                        advisory_stale=False, created_by=user_id)
        db.add(scan)
        db.flush()
        db.add(SbomComponent(scan_id=scan.id, name="requests", version="2.28.0",
                             ecosystem="PyPI", purl="pkg:pypi/requests@2.28.0"))
        from backend.app.database import AdvisoryCache
        db.add(AdvisoryCache(advisory_id="GHSA-9hjg-9r4m-mvj7", ecosystem="PyPI",
                             package="requests", version="2.28.0", payload={}))
        db.commit()
        write_relationships(db, producer="scan_completion", producer_ref=scan.id,
                            evidence_id=scan.id, evidence_kind="sbom_scan",
                            edges=[
                                {"source_type": "SBOM_SCAN", "source_id": scan.id,
                                 "rel_type": "CONTAINS", "target_type": "COMPONENT",
                                 "target_id": "pkg:pypi/requests@2.28.0",
                                 "stale_after_seconds": None},
                                {"source_type": "ADVISORY", "source_id": "GHSA-9hjg-9r4m-mvj7",
                                 "rel_type": "AFFECTS", "target_type": "COMPONENT",
                                 "target_id": "pkg:pypi/requests@2.28.0"}],
                            actor=user_id)
        db.commit()
    result = client.get("/api/impact", params={"entity_type": "ADVISORY",
                                               "entity_id": "GHSA-9hjg-9r4m-mvj7"}).json()
    assert result["affected"]["components"] == ["pkg:pypi/requests@2.28.0"]
    # Single hop only: no synthetic advisory -> scan / release edge, and
    # the scan bucket stays empty even though a scan evidences the component.
    assert result["affected"]["scans"] == []
    assert all(e["rel_type"] == "AFFECTS" for e in result["edges"])
    assert any(u["missing_link"] == "release -> workload" for u in result["unknown"])
    assert any(u["missing_link"] == "advisory -> contract/analysis" for u in result["unknown"])
    bad_depth = client.get("/api/impact", params={"entity_type": "ADVISORY",
                                                  "entity_id": "GHSA-9hjg-9r4m-mvj7", "depth": 2})
    assert bad_depth.status_code == 422


def test_impact_unknown_entity(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    result = client.get("/api/impact", params={"entity_type": "COMPONENT",
                                               "entity_id": "pkg:pypi/nothing-here@9.9.9"}).json()
    assert result["affected"] == {"components": [], "scans": [], "releases": [],
                                  "workloads": [], "contracts": [], "analyses": []}
    assert result["unknown"], "an entity with no edges must name the missing hops"
    assert any("HAS_SCAN" in u["would_need"] or "CONTAINS" in u["would_need"]
               for u in result["unknown"])


def test_no_string_matching_prefix_has_scan(workspace, tmp_path):
    """A release path that is a prefix of another release's path must
    never match the sibling (design §11.16)."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    releases = tmp_path / "releases"
    target_dir = releases / "app-2.3.1.zip"
    target_dir.mkdir(parents=True)
    (target_dir / "requirements.txt").write_text("requests==2.31.0\n")
    (releases / "app").mkdir()
    source = make_source(client, "local_directory", "Release source", path=str(releases))
    factory, user_id = _factory_user(app)
    with factory() as db:
        for external in (str(target_dir), str(releases / "app")):
            db.add(CollectedResource(
                id=f"rel-{abs(hash(external)) % 10**8}", source_id=source["id"],
                kind="release_artifact", external_id=external, name=external,
                content_sha256="c" * 64, details={}))
        db.commit()
    body = {"target": str(target_dir), "offline": True}
    created = client.post("/api/sbom-scans", json=body)
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    # settings= mirrors the production worker call (see _scan_with_finding
    # in test_step2a_invalidation_requalify.py): without it the scan fails
    # as "outside the approved collection roots" — verdict §4 root cause.
    service_module._run_sbom_scan(app.state.session_factory, scan_id, user_id, offline=True,
                                  settings=settings, secret=settings.secret)
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] in ("completed", "unknown"), scan
    has_scan = client.get("/api/relationships", params={"rel_type": "HAS_SCAN"}).json()["items"]
    assert len(has_scan) == 1, has_scan
    assert has_scan[0]["source"]["id"] == canonical_resource_id("release_artifact", str(target_dir))
    assert has_scan[0]["target"]["id"] == scan_id


def test_discovery_dedup_no_duplicate_edges(workspace, tmp_path):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = tmp_path / "project"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("print('hello')\n")
    (root / "requirements.txt").write_text("requests==2.31.0\n")
    source = make_source(client, "local_directory", "Project", path=str(root))
    run1 = sync_and_drain(client, app, source["id"])
    assert run1["status"] == "succeeded", run1
    count1 = len(client.get("/api/relationships", params={"limit": 500}).json()["items"])
    assert count1 > 0
    run2 = sync_and_drain(client, app, source["id"])
    assert run2["status"] == "succeeded", run2
    count2 = len(client.get("/api/relationships", params={"limit": 500}).json()["items"])
    # Re-running the same discovery re-verifies edges; it must not mint
    # duplicates. The second run adds exactly three new edges:
    # COLLECTED_FROM for the new run -> source, DERIVED_FROM for the
    # new inventory, SUPERSEDES new -> previous inventory. The
    # per-resource COLLECTED_FROM edges upsert onto the same unique key
    # (re-verified, latest run as provenance) instead of duplicating.
    assert count2 - count1 == 3, (count1, count2)
    keys = [(e["source"]["id"], e["rel_type"], e["target"]["id"])
            for e in client.get("/api/relationships", params={"limit": 500}).json()["items"]]
    assert len(keys) == len(set(keys))
    with app.state.session_factory() as db:
        rows = db.scalars(select(DomainRelationship)).all()
        keys = [(r.workspace_id, r.source_type, r.source_id, r.source_version,
                 r.rel_type, r.target_type, r.target_id) for r in rows]
        assert len(keys) == len(set(keys))


def test_edges_persist_across_restart(workspace, tmp_path):
    """Create edges, restart the app against the same DB file, verify the
    edges are still present with identical provenance."""
    from fastapi.testclient import TestClient
    from backend.app.config import Settings
    from backend.app.main import create_app
    client, app, settings, tmp_path = workspace
    sign_in(client)
    path = write_cloud_inventory(tmp_path, "inventory.json")
    source = make_source(client, "cloud_import", "Cloud", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    contract = create_contract(client, run["inventory_id"])
    before = client.get("/api/relationships", params={"limit": 500}).json()["items"]
    assert len(before) >= 3
    before_keys = sorted((e["id"], e["producer"], e["evidence_id"], e["evidence_kind"],
                          e["rel_type"], e["source"]["id"], e["target"]["id"]) for e in before)
    # Restart: a brand-new app + worker against the same DB file.
    settings2 = Settings(tmp_path, settings.database_url, settings.secret,
                         ("http://testserver",), frontend_dist=tmp_path / "frontend",
                         cloud_access_enabled=True)
    app2 = create_app(settings2, worker_enabled=False)
    with TestClient(app2) as client2:
        login = client2.post("/api/auth/login", json={"email": "admin@example.test",
                                                      "password": "Strong test passphrase 42"})
        assert login.status_code == 200, login.text
        client2.headers["X-CSRF-Token"] = login.json()["csrf_token"]
        after = client2.get("/api/relationships", params={"limit": 500}).json()["items"]
    after_keys = sorted((e["id"], e["producer"], e["evidence_id"], e["evidence_kind"],
                         e["rel_type"], e["source"]["id"], e["target"]["id"]) for e in after)
    assert after_keys == before_keys


def test_source_removal_supersedes_edges_no_orphans(workspace, tmp_path):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = tmp_path / "project"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("print('hello')\n")
    source = make_source(client, "local_directory", "Project", path=str(root))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    assert len(client.get("/api/relationships", params={"status": "active"}).json()["items"]) > 0
    inventory_id = run["inventory_id"]
    deleted = client.delete(f"/api/data-sources/{source['id']}")
    assert deleted.status_code == 204, deleted.text
    active = client.get("/api/relationships", params={"status": "active"}).json()["items"]
    assert active == [], "no active edge may dangle at a deleted source's resources"
    superseded = client.get("/api/relationships", params={"status": "superseded"}).json()["items"]
    assert superseded, "supersession preserves the history"
    assert all(e["invalidation_reason"] == "data_source_removed" for e in superseded)
    # The promoted inventory itself is preserved, as before.
    assert client.get(f"/api/inventories/{inventory_id}").status_code == 200


def test_twin_shows_discovery_edges(workspace, tmp_path):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = tmp_path / "project"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("print('hello')\n")
    (root / "sub").mkdir()
    (root / "sub" / "lib.py").write_text("x = 1\n")
    source = make_source(client, "local_directory", "Project", path=str(root))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    twin = client.get(f"/api/inventories/{run['inventory_id']}/twin").json()
    assert twin["stored_relationship_count"] > 0, twin
    kinds = {e["rel_type"] for e in twin["edges"]}
    assert "CONTAINS" in kinds or "COLLECTED_FROM" in kinds
    assert all(e["freshness"] in ("fresh", "stale") for e in twin["edges"])
    assert twin["nodes"], "twin nodes come from the saved snapshot"


def _load_migration_0012():
    path = Path("backend/migrations/versions/0012_domain_relationships.py").resolve()
    spec = importlib.util.spec_from_file_location("migration_0012", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_backfill_counts_and_idempotent(tmp_path):
    """Design §11.14: backfill on a fixture DB at 0011 inserts exactly
    the derivable edges, skips the rest, and re-running inserts zero."""
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import MetaData, create_engine
    root = Path("backend").resolve().parents[0]
    url = f"sqlite:///{tmp_path / 'backfill.db'}"
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "backend/migrations"))
    cfg.attributes["database_url"] = url
    command.upgrade(cfg, "0011")
    engine = create_engine(url)
    metadata = MetaData()
    metadata.reflect(engine)
    payload = {"account_id": "1", "regions": ["local"], "collected_at": "2026-11-29T00:00:00Z",
               "source": "import",
               "resources": [
                   {"id": "i-payments", "type": "ec2_instance", "account_id": "1", "region": "local",
                    "name": "i-payments", "properties": {}, "tags": {}, "evidence": {}},
                   {"id": "rp-a", "type": "recovery_point", "account_id": "1", "region": "local",
                    "name": "rp-a", "properties": {}, "tags": {}, "evidence": {}},
                   {"id": "key-x", "type": "kms_key", "account_id": "1", "region": "local",
                    "name": "key-x", "properties": {}, "tags": {}, "evidence": {}}],
               "principals": [{"arn": RECOVERY, "account_id": "1", "name": "RecoveryRole"}],
               "relationships": [
                   {"source": "i-payments", "target": "rp-a", "kind": "depends_on"},
                   {"source": "i-payments", "target": "rp-a", "kind": "mystery_kind"},
                   {"source": "i-payments", "target": "ghost", "kind": "depends_on"}],
               "gaps": []}
    with engine.begin() as conn:
        conn.execute(metadata.tables["users"].insert(), [
            {"id": "u1", "email": "a@b.c", "name": "n", "password_hash": "h", "created_at": 1.0}])
        conn.execute(metadata.tables["data_sources"].insert(), [
            {"id": "ds1", "name": "Cloud", "kind": "cloud_import", "config": {},
             "status": "ok", "enabled": True, "schedule_seconds": 0,
             "coverage": {}, "created_by": "u1", "created_at": 1.0, "updated_at": 1.0}])
        conn.execute(metadata.tables["collection_runs"].insert(), [
            {"id": "run1", "source_id": "ds1", "status": "succeeded", "started_at": 1.0,
             "finished_at": 2.0, "discovered": 3, "new_count": 3, "changed_count": 0,
             "removed_count": 0, "inventory_id": "inv1", "summary": {},
             "created_by": "u1", "created_at": 1.0}])
        conn.execute(metadata.tables["inventories"].insert(), [
            {"id": "inv1", "name": "Inv", "account_id": "1", "regions": ["local"],
             "source": "import", "payload": payload, "resource_count": 3, "gap_count": 0,
             "created_by": "u1", "created_at": 1.0}])
        conn.execute(metadata.tables["collected_resources"].insert(), [
            {"id": "res-rel", "source_id": "ds1", "kind": "release_artifact",
             "external_id": "/srv/releases/app-2.3.1.zip", "name": "app", "content_sha256": "d" * 64,
             "first_seen_at": 1.0, "last_seen_at": 1.0, "last_change": "new", "details": {},
             "created_at": 1.0}])
        conn.execute(metadata.tables["resource_observations"].insert(), [
            {"id": "obs1", "resource_id": "res-rel", "run_id": "run1", "change_kind": "new",
             "content_sha256": "d" * 64, "payload": {}, "observed_at": 1.0, "created_at": 1.0}])
        conn.execute(metadata.tables["recovery_contracts"].insert(), [
            {"id": "ct1", "name": "C", "snapshot_id": "inv1",
             "body": {"workload_id": "i-payments", "backup_ids": ["rp-a"],
                      "recovery_principal_arn": RECOVERY,
                      "independent_recovery_principal_arn": None},
             "version": 1, "created_by": "u1", "created_at": 1.0, "updated_at": 1.0}])
        conn.execute(metadata.tables["analyses"].insert(), [
            {"id": "an1", "contract_id": "ct1", "snapshot_id": "inv1", "contract_version": 1,
             "contract_snapshot": {}, "bounds": {}, "status": "holds_within_bounds",
             "result": {}, "summary": {}, "coverage": [], "finding_count": 0,
             "created_by": "u1", "created_at": 1.0}])
        conn.execute(metadata.tables["sbom_scans"].insert(), [
            {"id": "scan1", "target": "/srv/releases/app-2.3.1.zip", "tool": "osv",
             "status": "completed", "component_count": 1, "finding_count": 1,
             "advisory_stale": False, "correction_notice": None,
             "created_by": "u1", "created_at": 1.0},
            {"id": "scan-old", "target": "/srv/releases/app-1.0.zip", "tool": "osv",
             "status": "unknown", "component_count": 1, "finding_count": 0,
             "advisory_stale": True, "correction_notice": "G2 correction (2026-11-29): requalified.",
             "created_by": "u1", "created_at": 1.0}])
        conn.execute(metadata.tables["sbom_components"].insert(), [
            {"id": "comp1", "scan_id": "scan1", "name": "requests", "version": "2.28.0",
             "ecosystem": "PyPI", "purl": "pkg:pypi/requests@2.28.0", "created_at": 1.0},
            {"id": "comp-old", "scan_id": "scan-old", "name": "requests", "version": "2.28.0",
             "ecosystem": "PyPI", "purl": "pkg:pypi/requests@2.28.0", "created_at": 1.0}])
        conn.execute(metadata.tables["vulnerability_findings"].insert(), [
            {"id": "f1", "scan_id": "scan1", "advisory_id": "GHSA-9hjg-9r4m-mvj7",
             "component_name": "requests", "component_version": "2.28.0",
             "severity": "high", "summary": "", "created_at": 1.0},
            {"id": "f2", "scan_id": "scan1", "advisory_id": "GHSA-9hjg-9r4m-mvj7",
             "component_name": "requests-oauthlib", "component_version": "1.0.0",
             "severity": "high", "summary": "", "created_at": 1.0},
            # f3 uses a DIFFERENT advisory than f1 on purpose: AFFECTS edges
            # are keyed (advisory, component) without the scan id, so the
            # same advisory+component in two scans dedupes to one edge;
            # a distinct advisory exercises the invalidated backfill path.
            {"id": "f3", "scan_id": "scan-old", "advisory_id": "GHSA-aaaa-bbbb-cccc",
             "component_name": "requests", "component_version": "2.28.0",
             "severity": "high", "summary": "", "created_at": 1.0}])
    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0028"
        rows = conn.execute(text("SELECT rel_type, status FROM domain_relationships")).fetchall()
        by_type = {}
        for rel_type, status in rows:
            by_type.setdefault((rel_type, status), 0)
            by_type[(rel_type, status)] += 1
        assert by_type.get(("DEPENDS_ON", "active")) == 1
        assert by_type.get(("DERIVED_FROM", "active")) == 1
        assert by_type.get(("COLLECTED_FROM", "active")) == 2  # run->source + resource->source
        assert by_type.get(("PROTECTS", "active")) == 1
        assert by_type.get(("BACKS_UP", "active")) == 1
        assert by_type.get(("RECOVERS_VIA", "active")) == 1
        assert by_type.get(("ASSESSES", "active")) == 1
        assert by_type.get(("EVIDENCES", "active")) == 1
        assert by_type.get(("CONTAINS", "active")) == 1  # scan1 only
        assert by_type.get(("CONTAINS", "invalidated")) == 1  # scan-old (G2)
        assert by_type.get(("AFFECTS", "active")) == 1
        assert by_type.get(("AFFECTS", "invalidated")) == 1
        assert by_type.get(("HAS_SCAN", "active")) == 1
        assert ("ENCRYPTED_BY", "active") not in by_type, "no ENCRYPTED_BY from a contract body"
        assert sum(by_type.values()) == 14, by_type  # 13 + the distinct-advisory AFFECTS
        total_before = sum(by_type.values())
    # Re-running the backfill inserts zero rows — and the re-run
    # recomputes the same skip counts deterministically (the backfill
    # writes no audit row, by the exact-preservation contract the
    # evidence-migration tests pin).
    module = _load_migration_0012()
    with engine.begin() as conn:
        rerun = module._Backfill(conn)
        rerun.run()
    assert rerun.skipped.get("declared:unknown_kind") == 1
    assert rerun.skipped.get("declared:target_not_in_payload") == 1
    assert rerun.skipped.get("AFFECTS:no_same_scan_component") == 1
    # (inserted counts attempts, not rows — ON CONFLICT DO NOTHING
    # swallows duplicates — so the zero-new-rows proof is the count
    # comparison below, not the inserted dict.)
    with engine.connect() as conn:
        total_after = conn.execute(text("SELECT COUNT(*) FROM domain_relationships")).scalar_one()
    assert total_after == total_before


def test_fresh_head_0022_schema(tmp_path):
    from alembic import command
    from alembic.autogenerate import compare_metadata
    from alembic.config import Config
    from alembic.migration import MigrationContext
    from sqlalchemy import create_engine, text
    from backend.app.database import Base
    root = Path("backend").resolve().parents[0]
    url = f"sqlite:///{tmp_path / 'fresh.db'}"
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "backend/migrations"))
    cfg.attributes["database_url"] = url
    command.upgrade(cfg, "head")
    engine = create_engine(url)
    with engine.connect() as conn:
        assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0028"
        assert conn.execute(text(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='domain_relationships'")).scalar_one() == 1
        # Step 3 tables ride the same fresh install.
        assert conn.execute(text(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='vulnerability_finding_reviews'")).scalar_one() == 1
        assert conn.execute(text(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='recovery_selections'")).scalar_one() == 1
        diffs = compare_metadata(
            MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata)
        assert diffs == [], diffs
