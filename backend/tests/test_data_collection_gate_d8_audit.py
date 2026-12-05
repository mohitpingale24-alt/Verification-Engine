"""Gate tests — D8 audit() redaction.

All secrets below are fabricated test strings, never real credentials.
Assertions are count-only: planted values must occur 0 times in API responses
and in a direct count-scan of the temp DB.
"""
import json
import shutil
import tempfile
from pathlib import Path

import pytest
from sqlalchemy import select

from backend.app.database import Audit, User, audit as audit_fn
from backend.tests.gate_helpers import (
    FAKE_ASIA,
    FAKE_GHP,
    api_secret_counts,
    db_secret_counts,
    fixture_project,
    sign_in,
    workspace,
)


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


def test_d8_sbom_scan_create_audit_redacts_target(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = tmp_path / FAKE_GHP
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.31.0\n")
    created = client.post("/api/sbom-scans", json={"target": str(root), "offline": True})
    assert created.status_code == 201, created.text
    # D8 scope is the audit trail: the audit row must be redacted and the
    # audit API must serve no token. (The scan row itself stores the raw
    # user-supplied target path verbatim — see the release review: that is a
    # D1-adjacent path-echo residual, not an audit failure.)
    body = client.get("/api/audit?limit=500").text
    assert FAKE_GHP not in body
    assert "[redacted]" in body
    with app.state.session_factory() as db:
        rows = db.scalars(select(Audit).where(Audit.action == "sbom_scan.created")).all()
        assert rows, "expected an sbom_scan.created audit row"
        assert all(FAKE_GHP not in json.dumps(row.details or {}) for row in rows)
        assert all("[redacted]" in json.dumps(row.details or {}) for row in rows)


def test_d8_collection_root_audit_redacts_path(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    parent = _outside_root("d8")
    outside = parent / FAKE_GHP
    outside.mkdir()
    try:
        (outside / "notes.txt").write_text("hello\n")
        created = client.post("/api/collection-roots", json={"path": str(outside)})
        assert created.status_code == 201, created.text
        root_id = created.json()["id"]
        assert client.delete(f"/api/collection-roots/{root_id}").status_code == 204
        values = {"ghp": FAKE_GHP}
        assert db_secret_counts(app.state.session_factory, values) == {"ghp": 0}
        assert api_secret_counts(client, values) == {"ghp": 0}
        with app.state.session_factory() as db:
            rows = db.scalars(select(Audit).where(
                Audit.action.in_(["collection_root.created", "collection_root.deleted"]))).all()
            assert len(rows) == 2
            assert all("[redacted]" in json.dumps(row.details or {}) for row in rows)
    finally:
        shutil.rmtree(parent, ignore_errors=True)


def test_d8_audit_nested_details_redacted(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    with app.state.session_factory() as db:
        owner_id = db.scalar(select(User.id))
        audit_fn(db, owner_id, "test.audit.nested", None,
                 {"outer": {"inner": [FAKE_GHP, {"deep": FAKE_ASIA}]},
                  "url": f"https://x.example.test/?api_key={FAKE_GHP}",
                  "dsn": "postgresql://pguser:gate-fake-pg-password-9@127.0.0.1:5432/nodb"})
        db.commit()
    values = {"ghp": FAKE_GHP, "asia": FAKE_ASIA,
              "pg_password": "gate-fake-pg-password-9"}
    assert db_secret_counts(app.state.session_factory, values) == {k: 0 for k in values}
    assert api_secret_counts(client, values) == {k: 0 for k in values}
    with app.state.session_factory() as db:
        row = db.scalars(select(Audit).where(Audit.action == "test.audit.nested")).one()
        assert row.actor_id == owner_id and row.target_id is None
        assert "[redacted]" in json.dumps(row.details)


def test_d8_audit_preserves_non_secret_fields(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    with app.state.session_factory() as db:
        owner_id = db.scalar(select(User.id))
        audit_fn(db, owner_id, "test.audit.fields", "target-123",
                 {"note": f"token {FAKE_GHP}", "count": 7})
        db.commit()
    with app.state.session_factory() as db:
        row = db.scalars(select(Audit).where(Audit.action == "test.audit.fields")).one()
        assert row.actor_id == owner_id
        assert row.target_id == "target-123"
        assert row.details["count"] == 7
        assert FAKE_GHP not in json.dumps(row.details)


def test_d8_bare_hex_secret_passes_audit_by_design(workspace):
    """Known residual, pinned deliberately: bare 40/64-char hex strings are
    indistinguishable from content hashes / git SHAs, so the sentinel
    approach lets them through. This test documents the behaviour; it is not
    a pass/fail claim about a real credential."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    hex_secret = "c" * 64
    with app.state.session_factory() as db:
        owner_id = db.scalar(select(User.id))
        audit_fn(db, owner_id, "test.audit.hex", None, {"note": f"key {hex_secret}"})
        db.commit()
    with app.state.session_factory() as db:
        row = db.scalars(select(Audit).where(Audit.action == "test.audit.hex")).one()
        assert hex_secret in json.dumps(row.details)
