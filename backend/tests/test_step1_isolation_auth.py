"""Step 1 (h) — isolation re-tests + direct API authorization tests.

Isolation re-tests (from the P6 triage §9): a bare ghp_ token anywhere
in telemetry must redact to 0 occurrences, and a ~/.ssh path must be
rejected (422) at the API and by the boundary validators.

Authorization/admission tests: NEW files only, testing what the code
actually enforces — reviewer read-only, owner-only routes, the 50-job
admission cap, and session/CSRF behaviour as implemented. Where
enforcement is absent, this file reports it (see the NOTE at the end)
instead of adding enforcement silently.

All planted secrets below are fabricated test strings, never real
credentials.
"""
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.data_collection import adapters
from backend.app.data_collection.boundaries import (
    validate_collection_root,
    validate_filesystem_path,
)
from backend.tests.gate_helpers import FAKE_GHP, approve_pg_destination, sign_in, workspace


# --- Isolation re-tests -------------------------------------------------------

def test_isolation_bare_ghp_token_in_telemetry_is_redacted():
    """Draft §9a: a bare ghp_ token (no key: prefix) in telemetry /
    resource strings must redact to 0 occurrences."""
    for token in (FAKE_GHP, "ghp_" + "a1B2c3D4e5F6g7H8i9J0"):
        event = adapters._telemetry("log", f"deployment failed with credential {token} in the message",
                                    "svc", {"note": token})
        assert json.dumps(event).count(token) == 0
        resource = adapters._resource("git_repository", "repo", f"repo {token}", {"url": token})
        assert json.dumps(resource).count(token) == 0


def test_isolation_ssh_boundary_rejected_at_api_and_validator(workspace):
    """Draft §9b: ~/.ssh (and a credential file under it) must be
    rejected — 422 at the API, ValueError from the validators."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    ssh_key = str(Path.home() / ".ssh" / "id_rsa")
    with pytest.raises(ValueError):
        validate_filesystem_path(ssh_key, settings=settings, factory=app.state.session_factory)
    with pytest.raises(ValueError):
        validate_collection_root(str(Path.home() / ".ssh"), settings=settings,
                                 factory=app.state.session_factory)
    result = client.post("/api/data-sources",
                         json={"kind": "local_directory", "name": "ssh",
                               "path": str(Path.home() / ".ssh")})
    assert result.status_code == 422, result.text
    # Control: a path merely NAMED *.ssh (not a .ssh component) is not
    # falsely rejected.
    lookalike = tmp_path / "my.ssh"
    lookalike.mkdir()
    assert validate_filesystem_path(str(lookalike), settings=settings,
                                    factory=app.state.session_factory) == lookalike.resolve()


# --- Helpers ------------------------------------------------------------------

def _add_member(client, email, password, role):
    member = client.post("/api/team", json={"name": role, "email": email,
                                            "password": password, "role": role})
    assert member.status_code == 201, member.text
    return member.json()


def _login_as(client, email, password):
    result = client.post("/api/auth/login", json={"email": email, "password": password})
    assert result.status_code == 200, result.text
    client.headers["X-CSRF-Token"] = result.json()["csrf_token"]
    return result.json()


# --- Reviewer read-only (data-collection routes, targeted pin) -----------------

def test_step1_reviewer_cannot_create_sbom_scan_or_source(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    _add_member(client, "reader@example.test", "Reader secret passphrase 42", "reviewer")
    _login_as(client, "reader@example.test", "Reader secret passphrase 42")
    assert client.get("/api/sbom-scans").status_code == 200
    assert client.get("/api/data-sources").status_code == 200
    assert client.post("/api/sbom-scans", json={"target": str(tmp_path)}).status_code == 403
    assert client.post("/api/data-sources",
                       json={"kind": "local_directory", "name": "x",
                             "path": str(tmp_path)}).status_code == 403


# --- Owner-only routes (collaborator is denied, owner allowed) -----------------

def test_step1_owner_only_routes_reject_collaborator(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    _add_member(client, "collab@example.test", "Colleague passphrase 42", "collaborator")
    root = tmp_path / "project"
    root.mkdir()
    local = client.post("/api/data-sources",
                        json={"kind": "local_directory", "name": "proj", "path": str(root)})
    assert local.status_code == 201, local.text
    local_id = local.json()["id"]
    # Migration 0014: the postgres source needs an approved destination
    # (and sslmode=require, being remote) before creation.
    approve_pg_destination(client, "8.8.8.8")
    pg = client.post("/api/data-sources",
                     json={"kind": "postgres_db", "name": "pg",
                           "dsn": "postgresql://user:pass@8.8.8.8:5432/db?sslmode=require"})
    assert pg.status_code == 201, pg.text
    pg_id = pg.json()["id"]
    _login_as(client, "collab@example.test", "Colleague passphrase 42")
    # Final-gaps matrix: scan creation is owner-only for every scan.
    scan = client.post("/api/sbom-scans", json={"target": str(root)})
    assert scan.status_code == 403, scan.text
    # The owner gate on sources extends to ALL kinds (final-gaps
    # role-permission matrix): collaborator is 403 on every postgres
    # operation...
    assert client.post("/api/data-sources",
                       json={"kind": "postgres_db", "name": "pg2",
                             "dsn": "postgresql://user:pass@8.8.8.8:5432/db?sslmode=require"}).status_code == 403
    assert client.post(f"/api/data-sources/{pg_id}/test").status_code == 403
    assert client.post(f"/api/data-sources/{pg_id}/sync").status_code == 403
    # ...and on every local-directory operation too (create 403, test
    # 403, sync 403, update 403).
    assert client.post("/api/data-sources",
                       json={"kind": "local_directory", "name": "y",
                             "path": str(root)}).status_code == 403
    assert client.post(f"/api/data-sources/{local_id}/test").status_code == 403
    assert client.post(f"/api/data-sources/{local_id}/sync").status_code == 403
    assert client.put(f"/api/data-sources/{local_id}",
                      json={"name": "renamed by collaborator"}).status_code == 403
    # ...but delete, root management and repair are owner-only for all kinds.
    assert client.delete(f"/api/data-sources/{local_id}").status_code == 403
    assert client.delete(f"/api/data-sources/{pg_id}").status_code == 403
    assert client.post("/api/collection-roots",
                       json={"path": str(root)}).status_code == 403
    assert client.post("/api/admin/telemetry-redaction-repair").status_code == 403


# --- Job-admission cap (main.save_job: 50 queued+running -> 429) ---------------

def test_step1_job_queue_cap_429_after_50_queued(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = tmp_path / "project"
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.28.0\n")
    for _ in range(50):
        created = client.post("/api/sbom-scans", json={"target": str(root)})
        assert created.status_code == 201, created.text
    blocked = client.post("/api/sbom-scans", json={"target": str(root)})
    assert blocked.status_code == 429, blocked.text
    assert "Job queue is full" in blocked.text


# --- Session / CSRF behaviour as implemented -----------------------------------

def test_step1_session_and_csrf_behaviour(workspace):
    client, app, settings, tmp_path = workspace
    # No session at all: reads and mutations are 401.
    with TestClient(app) as anon:
        assert anon.get("/api/sbom-scans").status_code == 401
        assert anon.post("/api/sbom-scans", json={"target": str(tmp_path)}).status_code == 401
    sign_in(client)
    root = tmp_path / "project"
    root.mkdir()
    # Signed in but no CSRF token on a mutation: 403.
    client.headers.pop("X-CSRF-Token", None)
    assert client.post("/api/sbom-scans", json={"target": str(root)}).status_code == 403
    # Wrong CSRF token: 403.
    client.headers["X-CSRF-Token"] = "0" * 64
    assert client.post("/api/sbom-scans", json={"target": str(root)}).status_code == 403
    # Disallowed Origin on a mutation: 403 (origin allowlist enforced).
    good_csrf = client.post("/api/auth/login", json={
        "email": "admin@example.test",
        "password": "Strong test passphrase 42"}).json()["csrf_token"]
    client.headers["X-CSRF-Token"] = good_csrf
    assert client.post("/api/sbom-scans", json={"target": str(root)},
                       headers={"Origin": "https://evil.example"}).status_code == 403
    # Reads do not require CSRF: a GET with a session but no CSRF works.
    client.headers.pop("X-CSRF-Token", None)
    assert client.get("/api/sbom-scans").status_code == 200


# NOTE (findings / observed design — updated by the final-gaps track):
# (1) The owner gate on data sources and scans now extends to ALL kinds
# (final-gaps role-permission matrix, item 7): a collaborator is 403 on
# create/test/sync/update for non-postgres sources and on scan
# create/rescan/rederive/flag-stale for every scan (verified live in
# test_step1_owner_only_routes_reject_collaborator and
# test_gaps_authz_matrix.py). The earlier postgres-only scope was a
# user decision owed at the time; it is now implemented, not preserved.
# Blast radius is bounded as before: sources can only read paths under
# owner-approved collection roots (root management is owner-only) and
# the boundary validators still apply.
# (2) A collaborator can no longer create SBOM scans or consume the
# shared 50-job queue — scan creation is owner-only (see (1)).
# Everything else probed enforces what it claims: reviewer read-only
# is enforced in require_user for all mutations (also covered
# generically by test_reviewer_can_read_but_cannot_mutate_any_shared_route),
# delete/test/sync/roots/repair are owner-only, the 50-job cap returns
# 429, and session/CSRF/origin checks behave as documented in auth.py.
