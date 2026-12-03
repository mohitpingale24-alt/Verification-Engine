"""B4 regression — owner gate on PUT /api/data-sources/{id} + same-gap audit.

Verdict §2 B4 / independent review F2: PUT /api/data-sources/{id} had no
kind check at all, so a collaborator could PUT-disable the owner's
postgres source (200, enabled:false). The audit in the fix round found
the SAME missing-kind-check gap on the scan routes whose target is a
postgres-linked scan: create (source_id), rescan, rederive, flag-stale.
All are gated here on postgres-kind targets only; collaborator behaviour
on non-postgres / unlinked targets is pinned unchanged.

The broader "extend the owner gate to all source kinds + scans" remains
a USER decision owed — it is NOT implemented here.
"""
import time

from sqlalchemy import select

from backend.app.database import SbomComponent, SbomScan
from backend.tests.gate_helpers import (
    add_collaborator,
    approve_pg_destination,
    login_as,
    sign_in,
    workspace,
)

# Migration 0014: the r4 public-only policy is replaced by the allowlist,
# so this DSN needs an approved destination (and sslmode=require, being
# remote) before the source can be created.
PG_DSN = "postgresql://user:pass@8.8.8.8:5432/db?sslmode=require"

CYCLONEDX = {
    "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
    "components": [
        {"name": "requests", "version": "2.31.0",
         "purl": "pkg:pypi/requests@2.31.0"},
    ],
}


def _setup(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = tmp_path / "project"
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.31.0\n")
    approve_pg_destination(client, "8.8.8.8")
    pg = client.post("/api/data-sources",
                     json={"kind": "postgres_db", "name": "pg", "dsn": PG_DSN})
    assert pg.status_code == 201, pg.text
    pg_id = pg.json()["id"]
    local = client.post("/api/data-sources",
                        json={"kind": "local_directory", "name": "proj",
                              "path": str(root)})
    assert local.status_code == 201, local.text
    local_id = local.json()["id"]
    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    return client, app, settings, tmp_path, root, pg_id, local_id


def _as_owner(client):
    login_as(client, "admin@example.test", "Strong test passphrase 42")


def _as_collab(client):
    login_as(client, "collab@example.test", "Colleague passphrase 42")


def _seed_pg_scan(app, pg_id, user_id=None):
    """A completed postgres-linked scan with one component + stored SBOM."""
    with app.state.session_factory() as db:
        from backend.app.database import User
        if user_id is None:
            user_id = db.scalars(select(User)).first().id
        scan = SbomScan(source_id=pg_id, target="/proj/app", tool="osv",
                        status="completed", component_count=1, finding_count=0,
                        sbom=dict(CYCLONEDX), finished_at=time.time(),
                        created_by=user_id)
        db.add(scan)
        db.flush()
        db.add(SbomComponent(scan_id=scan.id, name="requests",
                             version="2.31.0", ecosystem="PyPI",
                             purl="pkg:pypi/requests@2.31.0"))
        db.commit()
        component_id = db.scalars(select(SbomComponent).where(
            SbomComponent.scan_id == scan.id)).first().id
        return scan.id, component_id


# --- PUT (the B4 fix itself) -------------------------------------------------

def test_b4_collaborator_put_disable_owner_postgres_source_is_403_and_stays_enabled(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    result = client.put(f"/api/data-sources/{pg_id}", json={"enabled": False})
    assert result.status_code == 403, result.text
    _as_owner(client)
    after = client.get(f"/api/data-sources/{pg_id}").json()
    assert after["enabled"] is True
    assert after["name"] == "pg"


def test_b4_collaborator_put_rename_owner_postgres_source_is_403(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    result = client.put(f"/api/data-sources/{pg_id}",
                        json={"name": "renamed by collaborator"})
    assert result.status_code == 403, result.text
    _as_owner(client)
    assert client.get(f"/api/data-sources/{pg_id}").json()["name"] == "pg"


def test_b4_owner_put_disable_own_postgres_source_is_200(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    _as_owner(client)
    result = client.put(f"/api/data-sources/{pg_id}", json={"enabled": False})
    assert result.status_code == 200, result.text
    assert result.json()["enabled"] is False


def test_b4_collaborator_put_on_local_source_is_403_and_unchanged(workspace):
    # Task 4B behaviour change (user-ordered): this test previously pinned
    # collaborator PUT on a local source as 200 ("unchanged" behaviour).
    # The owner gate now covers every data-source kind, so the same
    # requests are 403 and the record stays unchanged. Old expectation:
    # rename 200 + disable 200. New expectation: rename 403 + disable 403.
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    renamed = client.put(f"/api/data-sources/{local_id}",
                         json={"name": "renamed by collaborator"})
    assert renamed.status_code == 403, renamed.text
    disabled = client.put(f"/api/data-sources/{local_id}",
                          json={"enabled": False})
    assert disabled.status_code == 403, disabled.text
    _as_owner(client)
    after = client.get(f"/api/data-sources/{local_id}").json()
    assert after["name"] == "proj"
    assert after["enabled"] is True


def test_b4_put_on_missing_source_is_404_for_collaborator(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    assert client.put("/api/data-sources/no-such-source",
                      json={"enabled": False}).status_code == 404


# --- Audit fix 1: POST /api/sbom-scans with a postgres source_id -------------

def test_b4_collaborator_create_scan_linked_to_postgres_source_is_403(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    result = client.post("/api/sbom-scans",
                         json={"source_id": pg_id, "target": str(root)})
    assert result.status_code == 403, result.text


def test_b4_owner_create_scan_linked_to_postgres_source_is_201(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    _as_owner(client)
    result = client.post("/api/sbom-scans",
                         json={"source_id": pg_id, "target": str(root)})
    assert result.status_code == 201, result.text


def test_b4_collaborator_create_unlinked_scan_is_403_and_unchanged(workspace):
    # Task 4C behaviour change (user-ordered): this test previously pinned
    # collaborator creation of unlinked and local-linked scans as 201
    # ("unchanged" behaviour). The owner gate now covers every scan
    # target, so both creates are 403 and no scan row is created.
    # Old expectation: unlinked 201 + local-linked 201.
    # New expectation: unlinked 403 + local-linked 403, zero scans.
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    result = client.post("/api/sbom-scans", json={"target": str(root)})
    assert result.status_code == 403, result.text
    linked_local = client.post(
        "/api/sbom-scans", json={"source_id": local_id, "target": str(root)})
    assert linked_local.status_code == 403, linked_local.text
    with app.state.session_factory() as db:
        assert db.scalars(select(SbomScan)).all() == []


# --- Audit fix 2: POST /api/sbom-scans/{id}/rescan ----------------------------

def test_b4_collaborator_rescan_postgres_linked_scan_is_403(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    _as_owner(client)
    created = client.post("/api/sbom-scans",
                          json={"source_id": pg_id, "target": str(root)})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    _as_collab(client)
    assert client.post(f"/api/sbom-scans/{scan_id}/rescan").status_code == 403
    _as_owner(client)
    assert client.post(f"/api/sbom-scans/{scan_id}/rescan").status_code == 201


def test_b4_collaborator_rescan_unlinked_scan_is_403_and_unchanged(workspace):
    # Task 4C behaviour change (user-ordered): this test previously pinned
    # collaborator rescan of an unlinked scan as 201. The owner gate now
    # covers every scan, so the rescan is 403 (owner rescan still 201).
    # Old expectation: collab rescan 201. New expectation: collab 403.
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    _as_owner(client)
    created = client.post("/api/sbom-scans", json={"target": str(root)})
    assert created.status_code == 201, created.text
    _as_collab(client)
    assert client.post(
        f"/api/sbom-scans/{created.json()['id']}/rescan").status_code == 403
    _as_owner(client)
    assert client.post(
        f"/api/sbom-scans/{created.json()['id']}/rescan").status_code == 201


# --- Audit fix 3: POST /api/sbom-scans/{id}/rederive --------------------------

def test_b4_collaborator_rederive_postgres_linked_scan_is_403(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    scan_id, _component_id = _seed_pg_scan(app, pg_id)
    result = client.post(f"/api/sbom-scans/{scan_id}/rederive")
    assert result.status_code == 403, result.text
    _as_owner(client)
    owned = client.post(f"/api/sbom-scans/{scan_id}/rederive")
    assert owned.status_code == 200, owned.text
    assert owned.json()["components"] == 1


def test_b4_collaborator_rederive_unlinked_scan_is_403_and_unchanged(workspace):
    # Task 4C behaviour change (user-ordered): this test previously pinned
    # collaborator rederive of an unlinked scan as 200. The owner gate now
    # covers every scan, so the rederive is 403 and the components are
    # untouched (owner rederive still 200 with 1 component).
    # Old expectation: collab rederive 200. New expectation: collab 403.
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    _as_owner(client)
    scan_id, _component_id = _seed_pg_scan(app, None)
    _as_collab(client)
    result = client.post(f"/api/sbom-scans/{scan_id}/rederive")
    assert result.status_code == 403, result.text
    _as_owner(client)
    owned = client.post(f"/api/sbom-scans/{scan_id}/rederive")
    assert owned.status_code == 200, owned.text
    assert owned.json()["components"] == 1


# --- Audit fix 4: POST .../components/{id}/flag-stale -------------------------

def test_b4_collaborator_flag_stale_postgres_linked_scan_is_403(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    scan_id, component_id = _seed_pg_scan(app, pg_id)
    result = client.post(
        f"/api/sbom-scans/{scan_id}/components/{component_id}/flag-stale")
    assert result.status_code == 403, result.text
    _as_owner(client)
    owned = client.post(
        f"/api/sbom-scans/{scan_id}/components/{component_id}/flag-stale")
    assert owned.status_code == 200, owned.text


def test_b4_collaborator_flag_stale_unlinked_scan_is_403_and_unchanged(workspace):
    # Task 4C behaviour change (user-ordered): this test previously pinned
    # collaborator flag-stale on an unlinked scan as 200. The owner gate
    # now covers every scan, so the flag is 403 and no edges are
    # invalidated (owner flag still 200).
    # Old expectation: collab flag-stale 200. New expectation: collab 403.
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    _as_owner(client)
    scan_id, component_id = _seed_pg_scan(app, None)
    _as_collab(client)
    result = client.post(
        f"/api/sbom-scans/{scan_id}/components/{component_id}/flag-stale")
    assert result.status_code == 403, result.text
    _as_owner(client)
    owned = client.post(
        f"/api/sbom-scans/{scan_id}/components/{component_id}/flag-stale")
    assert owned.status_code == 200, owned.text
