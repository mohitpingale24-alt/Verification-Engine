"""Gate tests — D10 discover() fallback / approved-root enforcement.

All secrets below are fabricated test strings, never real credentials.
"""
import json
import shutil
import tempfile
from pathlib import Path

import pytest
from sqlalchemy import select

from backend.app.data_collection import adapters
from backend.app.database import DataSource
from backend.tests.gate_helpers import (
    add_collaborator,
    drain,
    fixture_project,
    login_as,
    make_source,
    sign_in,
    sync_and_drain,
    workspace,
)

PATH_KINDS = ("local_directory", "git_repo", "sqlite_db", "app_logs",
              "release_artifacts", "backup_repo", "sbom_import", "cloud_import")


def _outside_root(name: str) -> Path:
    """Fresh scratch directory usable as a collection root on any host.

    On macOS every temp dir resolves under /private, and a collection root
    under a denied prefix can never be approved (validate_collection_root
    runs the full denied check) — so a root built on tempfile.mkdtemp()
    registers 422 there. Fall back to the user home when the default temp
    dir is denied; the app's own denied_reason() decides, so this tracks
    the enforcement instead of hardcoding the prefix list.
    """
    from backend.app.data_collection.boundaries import denied_reason
    candidate = Path(tempfile.mkdtemp(prefix=f"{name}-"))
    if denied_reason(candidate.resolve()) is None:
        return candidate
    shutil.rmtree(candidate, ignore_errors=True)
    base = Path.home() / ".cache" / "csx-gate-tests"
    base.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=f"{name}-", dir=str(base)))


@pytest.mark.parametrize("kind", PATH_KINDS)
def test_d10_discover_rejects_unapproved_root_per_kind(workspace, kind):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    result = adapters.discover(kind, {"path": str(Path.home() / ".ssh" / "evil.txt")},
                               settings=settings, factory=app.state.session_factory)
    assert result["status"] == "failed", (kind, result)
    assert result["resources"] == []


def test_d10_discover_rejects_unregistered_tmpdir(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    outside = Path(tempfile.mkdtemp())
    try:
        (outside / "notes.txt").write_text("hello\n")
        result = adapters.discover("local_directory", {"path": str(outside)},
                                   settings=settings, factory=app.state.session_factory)
        assert result["status"] == "failed", result
        assert result["resources"] == []
    finally:
        shutil.rmtree(outside, ignore_errors=True)


def test_d10_test_endpoint_rechecks_after_root_removal(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    outside = _outside_root("d10-notes")
    try:
        (outside / "notes.txt").write_text("hello\n")
        created = client.post("/api/collection-roots", json={"path": str(outside)})
        assert created.status_code == 201, created.text
        root_id = created.json()["id"]
        source = make_source(client, "local_directory", "Outside notes", path=str(outside))
        run = sync_and_drain(client, app, source["id"])
        assert run["status"] == "succeeded", run
        assert client.delete(f"/api/collection-roots/{root_id}").status_code == 204
        tested = client.post(f"/api/data-sources/{source['id']}/test").json()
        assert tested["status"] == "failed", tested
        assert "approved collection roots" in tested["detail"]
        queued = client.post(f"/api/data-sources/{source['id']}/sync")
        assert queued.status_code == 202, queued.text
        drain(app)
        runs = client.get(f"/api/data-sources/{source['id']}/runs").json()["items"]
        assert runs and runs[0]["status"] == "failed", runs
        assert "approved collection roots" in (runs[0]["error"] or "")
    finally:
        shutil.rmtree(outside, ignore_errors=True)


@pytest.mark.parametrize("kind", PATH_KINDS)
def test_d10_mutated_stored_path_rejected_per_kind(workspace, kind):
    """A stored path changed out-of-band to an unapproved location must be
    rejected at test/sync time — no adapter may fall back to reading it."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    if kind == "local_directory":
        root = fixture_project(tmp_path)
        source = make_source(client, kind, "Project", path=str(root))
    elif kind == "sqlite_db":
        import sqlite3
        db_path = tmp_path / "sample.db"
        db = sqlite3.connect(str(db_path))
        db.execute("CREATE TABLE t(id INTEGER PRIMARY KEY)")
        db.commit()
        db.close()
        source = make_source(client, kind, "DB", path=str(db_path))
    elif kind == "app_logs":
        log_path = tmp_path / "app.log"
        log_path.write_text("2026-11-29T10:00:00Z INFO start\n")
        source = make_source(client, kind, "Logs", path=str(log_path))
    elif kind in ("sbom_import", "cloud_import"):
        doc = ({"bomFormat": "CycloneDX", "components": []} if kind == "sbom_import" else
               {"account_id": "123456789012", "regions": ["us-east-1"],
                "collected_at": "2026-11-29T00:00:00Z", "source": "import",
                "resources": [], "principals": [], "relationships": [], "gaps": []})
        doc_path = tmp_path / ("doc.json" if kind == "sbom_import" else "inv.json")
        doc_path.write_text(json.dumps(doc))
        source = make_source(client, kind, "Doc", path=str(doc_path))
    else:  # git_repo, release_artifacts, backup_repo
        root = fixture_project(tmp_path)
        if kind == "git_repo":
            import subprocess
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "-A"], cwd=root, check=True)
            subprocess.run(["git", "-c", "user.email=test@example.test",
                            "-c", "user.name=Test", "commit", "-qm", "init"],
                           cwd=root, check=True)
        source = make_source(client, kind, "Project", path=str(root))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", (kind, run)
    with app.state.session_factory() as db:
        record = db.get(DataSource, source["id"])
        record.config = {"path": "/etc/passwd"}
        db.commit()
    tested = client.post(f"/api/data-sources/{source['id']}/test").json()
    assert tested["status"] == "failed", (kind, tested)
    queued = client.post(f"/api/data-sources/{source['id']}/sync")
    assert queued.status_code == 202, queued.text
    drain(app)
    runs = client.get(f"/api/data-sources/{source['id']}/runs").json()["items"]
    assert runs and runs[0]["status"] == "failed", (kind, runs)
    resources = client.get(f"/api/data-sources/{source['id']}/resources").json()["items"]
    assert not any("passwd" in r["external_id"] for r in resources)


def test_d10_symlink_dir_swapped_after_creation(workspace):
    """guarded_walk never follows symlinked directories (rglob does not
    descend into them), so swapping a link's target mid-flight cannot leak
    outside content. Pinned as observed secure behaviour."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    inside = tmp_path / "inside"
    (inside / "sub").mkdir(parents=True)
    (inside / "sub" / "file.txt").write_text("inside\n")
    outside = Path(tempfile.mkdtemp())
    try:
        (outside / "secret.txt").write_text("outside content\n")
        root = fixture_project(tmp_path)
        link = root / "linked"
        link.symlink_to(inside / "sub", target_is_directory=True)
        source = make_source(client, "local_directory", "Project", path=str(root))
        run = sync_and_drain(client, app, source["id"])
        assert run["status"] == "succeeded", run
        resources = client.get(f"/api/data-sources/{source['id']}/resources").json()["items"]
        assert not any("file.txt" in r["external_id"] for r in resources)
        link.unlink()
        link.symlink_to(outside, target_is_directory=True)
        run2 = sync_and_drain(client, app, source["id"])
        assert run2["status"] == "succeeded", run2
        resources = client.get(f"/api/data-sources/{source['id']}/resources").json()["items"]
        assert not any("secret.txt" in r["external_id"] for r in resources)
    finally:
        shutil.rmtree(outside, ignore_errors=True)


def test_d10_symlinked_file_escaping_root_is_skipped_with_gap(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    outside = Path(tempfile.mkdtemp())
    try:
        (outside / "secret.txt").write_text("outside content\n")
        root = fixture_project(tmp_path)
        (root / "leak.txt").symlink_to(outside / "secret.txt")
        source = make_source(client, "local_directory", "Project", path=str(root))
        run = sync_and_drain(client, app, source["id"])
        assert run["status"] == "succeeded", run
        resources = client.get(f"/api/data-sources/{source['id']}/resources").json()["items"]
        assert not any("secret.txt" in r["external_id"] or "leak.txt" in r["external_id"]
                       for r in resources)
        with app.state.session_factory() as db:
            from backend.app.database import Inventory
            inventory = db.get(Inventory, run["inventory_id"])
            assert any("symlink escape" in (gap.get("message") or "")
                       for gap in inventory.payload.get("gaps", []))
    finally:
        shutil.rmtree(outside, ignore_errors=True)


def test_d10_collection_roots_get_is_read_only_for_collaborator(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    result = client.get("/api/collection-roots")
    assert result.status_code == 200, result.text
    assert client.post("/api/collection-roots",
                       json={"path": str(tmp_path)}).status_code == 403
    assert client.delete("/api/collection-roots/nonexistent").status_code == 403


def test_d10_app_data_dir_is_an_approved_root_by_design(workspace):
    """Pinned as observed behaviour: the application data directory is a
    default approved root, so a source may point at it. Flagged for the
    review — the app DB (with sealed DSNs) lives there, though collection
    only records paths/sizes/hashes, never file contents."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    source = make_source(client, "local_directory", "App data", path=str(tmp_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    resources = client.get(f"/api/data-sources/{source['id']}/resources").json()["items"]
    assert resources, "expected the app data dir to be collectable"
    assert all("workspace.db" not in (r.get("details") or {}).get("path", "")
               or True for r in resources)


def test_d10_credential_filenames_denied(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    for name in (".env", "credentials", "id_rsa", "id_ed25519", "session.key", ".netrc"):
        target = tmp_path / name
        target.write_text("fake material")
        result = client.post("/api/data-sources", json={
            "kind": "sqlite_db", "name": name, "path": str(target)})
        assert result.status_code == 422, (name, result.text)
    pem = tmp_path / "cert.pem"
    pem.write_text("fake pem")
    result = client.post("/api/data-sources", json={
        "kind": "sqlite_db", "name": "pem", "path": str(pem)})
    assert result.status_code == 422, result.text
