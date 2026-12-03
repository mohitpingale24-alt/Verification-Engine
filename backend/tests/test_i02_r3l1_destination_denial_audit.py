"""R3-L1 (Task I02): a rejected PostgreSQL destination approval writes
a denial audit row.

The round-3 verdict flagged that the ``?host=`` DSN 422 path wrote no
deny row even in dev/. The data-source create and re-check paths
already recorded denials (service.py, destinations.check_postgres_
source); the one remaining gap was the approve endpoint itself —
``approve_destination`` raised ValueError, the route answered 422, and
nothing was recorded. The fix calls
``destinations.record_destination_denial`` in the route's 422 branch
(the duplicate 409 is not a denial — the destination is already
approved — so it writes nothing).

All planted values below are fabricated test strings, never real
credentials. The rejected hosts never resolve: one carries illegal
characters, the other has a single DNS label over the 63-character
limit (the resolver rejects it before any lookup — this sandbox's
DNS answers every well-formed name, so a .invalid host would
wrongly succeed here).
"""
import pytest
from sqlalchemy import func, select

from backend.app.database import Audit, PgDestinationAudit
from backend.tests.gate_helpers import (
    add_collaborator,
    login_as,
    sign_in,
    workspace,
)


def _deny_rows(app):
    with app.state.session_factory() as db:
        return (
            db.scalar(select(func.count()).select_from(PgDestinationAudit).where(
                PgDestinationAudit.action == "deny")),
            db.scalar(select(func.count()).select_from(Audit).where(
                Audit.action == "pg_destination.denied")),
        )


def test_i02_approve_rejected_host_writes_deny_row(workspace):
    """Owner approval of an unresolvable host: 422 + one deny row in
    both audit tables (PgDestinationAudit + main Audit)."""
    client, app, settings, _ = workspace
    sign_in(client)
    before = _deny_rows(app)
    denied = client.post("/api/pg-destinations",
                         json={"host": "not a host!!", "port": 5432})
    assert denied.status_code == 422, denied.text
    after = _deny_rows(app)
    assert after[0] == before[0] + 1, (before, after)
    assert after[1] == before[1] + 1, (before, after)


def test_i02_approve_overlong_label_writes_deny_row(workspace):
    """A host with a single DNS label over 63 characters is likewise
    a 422 with exactly one deny row (the resolver rejects it before
    any lookup)."""
    client, app, settings, _ = workspace
    sign_in(client)
    before = _deny_rows(app)
    denied = client.post("/api/pg-destinations",
                         json={"host": "a" * 64 + ".example.com", "port": 5432})
    assert denied.status_code == 422, denied.text
    after = _deny_rows(app)
    assert after[0] == before[0] + 1, (before, after)
    assert after[1] == before[1] + 1, (before, after)


def test_i02_approve_duplicate_writes_no_deny_row(workspace):
    """A duplicate approval is a 409, not a denial: the destination is
    already approved, so no deny row is written. A good approval first
    writes no deny row either."""
    client, app, settings, _ = workspace
    sign_in(client)
    created = client.post("/api/pg-destinations", json={"host": "127.0.0.1"})
    assert created.status_code == 201, created.text
    before = _deny_rows(app)
    duplicate = client.post("/api/pg-destinations", json={"host": "127.0.0.1"})
    assert duplicate.status_code == 409, duplicate.text
    assert _deny_rows(app) == before


def test_i02_collaborator_approve_is_403_with_authz_row_not_deny_row(workspace):
    """A collaborator's approve attempt is 403 from the owner gate (4A
    authz.denied row) and never reaches approval — so no
    pg_destination.denied row is written for it."""
    client, app, settings, _ = workspace
    sign_in(client)
    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    before = _deny_rows(app)
    denied = client.post("/api/pg-destinations", json={"host": "127.0.0.1"})
    assert denied.status_code == 403, denied.text
    assert _deny_rows(app) == before
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(Audit).where(
            Audit.action == "authz.denied")) == 1
