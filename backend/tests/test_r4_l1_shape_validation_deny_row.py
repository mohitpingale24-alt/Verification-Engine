"""R4-L1: a create-time DSN shape-validation rejection writes a deny row.

The round-4 verdict (§5) recorded that a ``?host=`` override DSN
(URL host 8.8.8.8 approved, ``&host=1.2.3.4``) → 422 "PostgreSQL
connection string must not use the 'host' option" with the deny count
unchanged — no ``pg_destination.denied`` row. Root cause: DSN shape
validation (``adapters.validate_postgres_dsn`` — forbidden keywords
host / hostaddr / target_session_attrs / sslmode=disable) ran BEFORE
the allowlist check in ``create_data_source``, and only allowlist
rejections wrote deny rows. The fix wraps the shape-validation call
in the same try/except + ``record_destination_denial`` pattern the
allowlist path (and the Task I02 approval path) already use.

These tests assert the deny row IS written. They parallel the r4
qualification's own ``test_r4_l1_shape_validation_no_deny_row``
(GPT 4's step-11 repro suite), which asserted the gap (deny count
unchanged) — that assertion is now inverted here, because the gap is
fixed. All planted values are fabricated test strings, never real
credentials.
"""
import json

import pytest
from sqlalchemy import func, select

from backend.app.database import Audit, DataSource, PgDestinationAudit
from backend.tests.gate_helpers import sign_in, workspace


def _deny_rows(app):
    with app.state.session_factory() as db:
        return (
            db.scalar(select(func.count()).select_from(PgDestinationAudit).where(
                PgDestinationAudit.action == "deny")),
            db.scalar(select(func.count()).select_from(Audit).where(
                Audit.action == "pg_destination.denied")),
        )


def _source_count(app):
    with app.state.session_factory() as db:
        return db.scalar(select(func.count()).select_from(DataSource))


def _assert_empty_attribution(app):
    """Addendum 237 refinement (GPT 2, verified live): the deny row for
    a shape-invalid DSN carries NO host/port attribution — host_count 0,
    port None, destination_id None — because _dsn_host_port bails out
    when shape validation fails and _postgres_host_candidates
    deliberately refuses to parse a ?host= DSN (the effective
    destination is ambiguous: it names two hosts). Do NOT "fix" the
    attribution. Assert the row EXISTS with the expected empty
    attribution, not that it names a host."""
    with app.state.session_factory() as db:
        pg_row = db.scalars(select(PgDestinationAudit).where(
            PgDestinationAudit.action == "deny").order_by(
            PgDestinationAudit.created_at.desc())).first()
        assert pg_row is not None
        assert pg_row.destination_id is None
        assert pg_row.detail["host_count"] == 0
        assert pg_row.detail["port"] is None
        assert pg_row.detail["destination_id_known"] is False
        main_row = db.scalars(select(Audit).where(
            Audit.action == "pg_destination.denied").order_by(
            Audit.created_at.desc())).first()
        assert main_row is not None
        assert main_row.target_id is None
        assert main_row.details["host_count"] == 0
        assert main_row.details["port"] is None


def _assert_allowlist_attribution(app):
    """Contrast: an allowlist rejection's DSN parses, so its deny row
    DOES carry attribution (host_count 1, port 5432) — the empty
    attribution above is specific to shape-invalid DSNs, not a general
    property of deny rows. destination_id stays None here because no
    entry matches the unlisted host."""
    with app.state.session_factory() as db:
        pg_row = db.scalars(select(PgDestinationAudit).where(
            PgDestinationAudit.action == "deny").order_by(
            PgDestinationAudit.created_at.desc())).first()
        assert pg_row is not None
        assert pg_row.destination_id is None
        assert pg_row.detail["host_count"] == 1
        assert pg_row.detail["port"] == 5432
        assert pg_row.detail["destination_id_known"] is False


def test_r4_l1_host_override_writes_deny_row(workspace):
    """The verdict's exact case: URL host 8.8.8.8 approved,
    ``&host=1.2.3.4`` → 422 + exactly one deny row in both audit
    tables, 0 rows stored. Approving 8.8.8.8 first proves the
    rejection is the shape validator, not the allowlist."""
    client, app, settings, _ = workspace
    sign_in(client)
    approved = client.post("/api/pg-destinations", json={"host": "8.8.8.8", "port": 5432})
    assert approved.status_code == 201, approved.text
    before = _deny_rows(app)
    bad = client.post("/api/data-sources", json={
        "kind": "postgres_db", "name": "PG-host",
        "dsn": "postgresql://user:pass@8.8.8.8:5432/db?sslmode=require&host=1.2.3.4"})
    assert bad.status_code == 422, bad.text
    assert "must not use the 'host' option" in bad.text
    assert _source_count(app) == 0
    after = _deny_rows(app)
    assert after[0] == before[0] + 1, (before, after)
    assert after[1] == before[1] + 1, (before, after)
    with app.state.session_factory() as db:
        row = db.scalars(select(PgDestinationAudit).where(
            PgDestinationAudit.action == "deny").order_by(
            PgDestinationAudit.created_at.desc())).first()
        assert "pass" not in json.dumps(row.detail)
    _assert_empty_attribution(app)


def test_r4_l1_hostaddr_override_writes_deny_row(workspace):
    """``hostaddr`` behaves identically: 422 + exactly one deny row."""
    client, app, settings, _ = workspace
    sign_in(client)
    approved = client.post("/api/pg-destinations", json={"host": "8.8.8.8", "port": 5432})
    assert approved.status_code == 201, approved.text
    before = _deny_rows(app)
    bad = client.post("/api/data-sources", json={
        "kind": "postgres_db", "name": "PG-hostaddr",
        "dsn": "postgresql://user:pass@8.8.8.8:5432/db?sslmode=require&hostaddr=1.2.3.4"})
    assert bad.status_code == 422, bad.text
    assert "must not use the 'hostaddr' option" in bad.text
    assert _source_count(app) == 0
    after = _deny_rows(app)
    assert after[0] == before[0] + 1, (before, after)
    assert after[1] == before[1] + 1, (before, after)
    _assert_empty_attribution(app)


def test_r4_l1_sslmode_disable_writes_deny_row(workspace):
    """``sslmode=disable`` is the third forbidden keyword the verdict
    names: 422 + exactly one deny row."""
    client, app, settings, _ = workspace
    sign_in(client)
    approved = client.post("/api/pg-destinations", json={"host": "8.8.8.8", "port": 5432})
    assert approved.status_code == 201, approved.text
    before = _deny_rows(app)
    bad = client.post("/api/data-sources", json={
        "kind": "postgres_db", "name": "PG-sslmode",
        "dsn": "postgresql://user:pass@8.8.8.8:5432/db?sslmode=disable"})
    assert bad.status_code == 422, bad.text
    assert "must not use the 'sslmode=disable' option" in bad.text
    assert _source_count(app) == 0
    after = _deny_rows(app)
    assert after[0] == before[0] + 1, (before, after)
    assert after[1] == before[1] + 1, (before, after)
    _assert_empty_attribution(app)


def test_r4_l1_allowlist_path_still_writes_exactly_one_deny_row(workspace):
    """Control: the allowlist rejection path is unchanged — an
    unlisted destination → 422 + exactly one deny row."""
    client, app, settings, _ = workspace
    sign_in(client)
    before = _deny_rows(app)
    rejected = client.post("/api/data-sources", json={
        "kind": "postgres_db", "name": "PG",
        "dsn": "postgresql://user:pass@8.8.8.8:5432/db?sslmode=require"})
    assert rejected.status_code == 422, rejected.text
    assert "not in the approved destination allowlist" in rejected.text
    assert _source_count(app) == 0
    after = _deny_rows(app)
    assert after[0] == before[0] + 1, (before, after)
    assert after[1] == before[1] + 1, (before, after)
    _assert_allowlist_attribution(app)


def test_r4_l1_valid_create_writes_no_deny_row(workspace):
    """No false positive: an approved destination creates the source
    (201) and writes no deny row."""
    client, app, settings, _ = workspace
    sign_in(client)
    approved = client.post("/api/pg-destinations", json={"host": "8.8.8.8", "port": 5432})
    assert approved.status_code == 201, approved.text
    before = _deny_rows(app)
    created = client.post("/api/data-sources", json={
        "kind": "postgres_db", "name": "PG",
        "dsn": "postgresql://user:pass@8.8.8.8:5432/db?sslmode=require"})
    assert created.status_code == 201, created.text
    assert _source_count(app) == 1
    assert _deny_rows(app) == before
