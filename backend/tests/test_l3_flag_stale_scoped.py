"""L3 (Phase 6 verdict §4) — flag_component_stale is scoped to this scan.

The old query invalidated every active AFFECTS edge for the component
across ALL scans. Two scans share one component (requests 2.31.0) with
a different advisory each, so their AFFECTS rows are distinct rows
owned by different scans via evidence_id. Flagging the component stale
on scan 1 must invalidate scan 1's edge only; scan 2's edge stays
active.
"""
import time

from sqlalchemy import select

from backend.app.database import (
    DomainRelationship, SbomComponent, SbomScan, User, VulnerabilityFinding,
)
from backend.app.relationships import (
    canonical_advisory_id, canonical_component_id, write_relationships,
)
from backend.tests.gate_helpers import sign_in, workspace


def _factory_user(app):
    with app.state.session_factory() as db:
        user = db.scalars(select(User)).first()
        return app.state.session_factory, user.id


def _seed_scan(factory, user_id, target, advisory_id):
    """A completed scan with one requests component + one finding."""
    with factory() as db:
        scan = SbomScan(target=target, tool="osv", status="completed",
                        component_count=1, finding_count=1,
                        advisory_fetched_at=time.time(), advisory_stale=False,
                        finished_at=time.time(), created_by=user_id)
        db.add(scan)
        db.flush()
        db.add(SbomComponent(scan_id=scan.id, name="requests", version="2.31.0",
                             ecosystem="PyPI", purl="pkg:pypi/requests@2.31.0"))
        db.add(VulnerabilityFinding(
            scan_id=scan.id, advisory_id=advisory_id,
            component_name="requests", component_version="2.31.0",
            severity="high", fixed_version="2.32.0",
            summary="Test advisory for requests"))
        db.commit()
        component_id = db.scalars(select(SbomComponent.id).where(
            SbomComponent.scan_id == scan.id)).one()
        return scan.id, component_id


def _seed_edges(factory, user_id, scan_id, advisory_id):
    with factory() as db:
        write_relationships(
            db, producer="scan_completion", producer_ref=scan_id,
            evidence_id=scan_id, evidence_kind="sbom_scan",
            edges=[{"source_type": "ADVISORY",
                    "source_id": canonical_advisory_id(advisory_id),
                    "rel_type": "AFFECTS", "target_type": "COMPONENT",
                    "target_id": canonical_component_id(
                        "PyPI", "requests", "2.31.0",
                        "pkg:pypi/requests@2.31.0")}],
            actor=user_id)
        db.commit()


def _edge_statuses(factory):
    with factory() as db:
        return {(e.source_id, e.status) for e in db.scalars(
            select(DomainRelationship).where(
                DomainRelationship.rel_type == "AFFECTS")).all()}


def test_l3_flag_stale_invalidates_only_this_scans_edges(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    scan1, component1 = _seed_scan(factory, user_id, "/proj/a", "GHSA-aaaa-bbbb-cccc")
    scan2, _component2 = _seed_scan(factory, user_id, "/proj/b", "GHSA-dddd-eeee-ffff")
    _seed_edges(factory, user_id, scan1, "GHSA-aaaa-bbbb-cccc")
    _seed_edges(factory, user_id, scan2, "GHSA-dddd-eeee-ffff")
    assert _edge_statuses(factory) == {
        ("GHSA-aaaa-bbbb-cccc", "active"), ("GHSA-dddd-eeee-ffff", "active")}

    result = client.post(
        f"/api/sbom-scans/{scan1}/components/{component1}/flag-stale")
    assert result.status_code == 200, result.text
    assert result.json()["invalidated_edges"] == 1, result.json()
    assert _edge_statuses(factory) == {
        ("GHSA-aaaa-bbbb-cccc", "invalidated"),
        ("GHSA-dddd-eeee-ffff", "active")}


def test_l3_flag_stale_on_scan_without_owned_edges_invalidates_nothing(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    scan1, _c1 = _seed_scan(factory, user_id, "/proj/a", "GHSA-aaaa-bbbb-cccc")
    scan2, component2 = _seed_scan(factory, user_id, "/proj/b", "GHSA-dddd-eeee-ffff")
    # Only scan 2 owns an edge for the shared component.
    _seed_edges(factory, user_id, scan2, "GHSA-dddd-eeee-ffff")
    result = client.post(
        f"/api/sbom-scans/{scan1}/components/{_c1}/flag-stale")
    assert result.status_code == 200, result.text
    assert result.json()["invalidated_edges"] == 0, result.json()
    assert _edge_statuses(factory) == {("GHSA-dddd-eeee-ffff", "active")}
