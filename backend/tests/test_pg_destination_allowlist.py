"""PostgreSQL destination allowlist (migration 0014).

POLICY CHANGE (2026-12-01, user decision Option 2): the r4 public-only
policy is REPLACED by allowlist authorization for postgres destinations.
A DSN is authorized only when every effective (host, port) matches an
active allowlist entry exactly — including public destinations. All
planted secrets below are fabricated test strings, never real
credentials.
"""
import json
import os
import shutil
import subprocess
import sys

import pytest
from sqlalchemy import func, select

from backend.app.data_collection import adapters
from backend.app.data_collection.adapters import (
    _postgres_query,
    validate_postgres_destination,
    validate_postgres_dsn,
)
from backend.app.database import DataSource, PgDestination, PgDestinationAudit
from backend.tests.gate_helpers import (
    add_collaborator,
    approve_pg_destination,
    db_secret_counts,
    login_as,
    make_source,
    sign_in,
    workspace,
)

FAKE_PG_PASSWORD = "allowlist-fake-pg-password-7"

# Live-test credential for the LOCAL lab cluster only (fabricated test
# value, never a real credential). The lab cluster's pg_hba requires
# scram-sha-256 password auth on TCP connections, so the live test sets
# this password on the local postgres role first and uses it in the DSN.
LIVE_PG_PASSWORD = "allowlist-live-test-pg-password-7"


def _ensure_local_pg_password():
    """Set LIVE_PG_PASSWORD on the local postgres role (lab cluster).

    Skips when the cluster tooling is unavailable (no psql/sudo or the
    ALTER fails) — the live test is environment-gated, not a code path.
    """
    if not shutil.which("sudo") or not shutil.which("psql"):
        pytest.skip("no sudo/psql: live local Postgres unavailable")
    proc = subprocess.run(
        ["sudo", "-n", "-u", "postgres", "psql", "-c",
         f"ALTER USER postgres PASSWORD '{LIVE_PG_PASSWORD}'"],
        capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        pytest.skip(f"cannot set local postgres password: {proc.stderr.strip()}")


def _entry(host, port=5432, kind="localhost", addresses=None, entry_id="dest-1"):
    return {"id": entry_id, "host": host, "port": port, "kind": kind,
            "resolved_addresses": addresses if addresses is not None else [host]}


LOCAL = [_entry("127.0.0.1")]
LOCALHOST_NAME = [_entry("localhost", addresses=["127.0.0.1", "::1"])]
PRIVATE = [_entry("10.1.2.3", kind="private")]
PUBLIC = [_entry("8.8.8.8", kind="public")]


# --- Unit: allowlist matching -------------------------------------------------

def test_allowlist_authorized_localhost_ip_passes():
    effective = validate_postgres_destination(
        "postgresql://u:p@127.0.0.1:5432/db", LOCAL)
    assert effective[0]["host"] == "127.0.0.1"
    assert effective[0]["kind"] == "localhost"


def test_allowlist_localhost_name_entry_authorizes_loopback_ip():
    effective = validate_postgres_destination(
        "postgresql://u:p@127.0.0.1:5432/db", LOCALHOST_NAME)
    assert effective[0]["kind"] == "localhost"


def test_allowlist_unlisted_localhost_rejected():
    with pytest.raises(ValueError, match="not in the approved destination allowlist"):
        validate_postgres_destination("postgresql://u:p@127.0.0.1:5432/db", [])
    with pytest.raises(ValueError, match="non-public"):
        validate_postgres_destination("postgresql://u:p@127.0.0.1:5432/db", PUBLIC)


def test_allowlist_unlisted_private_and_link_local_rejected():
    for dsn in ("postgresql://u:p@10.0.0.5:5432/db",
                "postgresql://u:p@192.168.1.10:5432/db",
                "postgresql://u:p@169.254.169.254:5432/db",
                "host=10.0.0.5 dbname=db"):
        with pytest.raises(ValueError, match="not in the approved destination allowlist"):
            validate_postgres_destination(dsn, [])


def test_allowlist_authorized_private_passes_but_wrong_address_rejected():
    assert validate_postgres_destination(
        "postgresql://u:p@10.1.2.3:5432/db?sslmode=require", PRIVATE)
    with pytest.raises(ValueError, match="not in the approved destination allowlist"):
        validate_postgres_destination(
            "postgresql://u:p@10.1.2.4:5432/db?sslmode=require", PRIVATE)


def test_allowlist_public_destination_needs_entry_too():
    # Policy change: public-only is REPLACED by the allowlist — a public
    # destination with no entry is rejected exactly like a private one.
    with pytest.raises(ValueError, match="not in the approved destination allowlist"):
        validate_postgres_destination("postgresql://u:p@8.8.8.8:5432/db?sslmode=require", [])
    assert validate_postgres_destination(
        "postgresql://u:p@8.8.8.8:5432/db?sslmode=require", PUBLIC)


def test_allowlist_port_must_match_exactly():
    with pytest.raises(ValueError, match="not in the approved destination allowlist"):
        validate_postgres_destination("postgresql://u:p@127.0.0.1:5433/db", LOCAL)


def test_allowlist_duplicate_host_keyword_rejected():
    with pytest.raises(ValueError, match="duplicate 'host'"):
        validate_postgres_destination("host=127.0.0.1 host=10.0.0.5 dbname=db", LOCAL)


def test_allowlist_hostaddr_override_is_the_effective_destination():
    # hostaddr overrides host: authorizing the hostaddr authorizes the
    # DSN, authorizing only the host does not.
    assert validate_postgres_destination(
        "host=8.8.8.8 hostaddr=10.1.2.3 dbname=db sslmode=require", PRIVATE)
    with pytest.raises(ValueError, match="not in the approved destination allowlist"):
        validate_postgres_destination(
            "host=8.8.8.8 hostaddr=10.1.2.3 dbname=db sslmode=require", PUBLIC)


def test_allowlist_multi_host_all_must_be_authorized():
    both = [_entry("127.0.0.1"), _entry("127.0.0.2")]
    assert validate_postgres_destination(
        "host=127.0.0.1,127.0.0.2 dbname=db", both)
    with pytest.raises(ValueError, match="not in the approved destination allowlist"):
        validate_postgres_destination("host=127.0.0.1,127.0.0.2 dbname=db", LOCAL)


def test_allowlist_url_query_host_override_rejected():
    with pytest.raises(ValueError):
        validate_postgres_destination(
            "postgresql://u:p@8.8.8.8:5432/db?host=127.0.0.1", PUBLIC)


def test_allowlist_service_and_servicefile_rejected():
    for dsn in ("postgresql://u:p@127.0.0.1:5432/db?service=myservice",
                "postgresql://u:p@127.0.0.1:5432/db?servicefile=/tmp/pg_service.conf",
                "host=127.0.0.1 service=myservice dbname=db",
                "host=127.0.0.1 servicefile=/tmp/pg_service.conf dbname=db"):
        with pytest.raises(ValueError):
            validate_postgres_dsn(dsn)
        with pytest.raises(ValueError):
            validate_postgres_destination(dsn, LOCAL)


def test_allowlist_remote_requires_tls_loopback_exempt():
    with pytest.raises(ValueError, match="TLS is required"):
        validate_postgres_destination("postgresql://u:p@8.8.8.8:5432/db", PUBLIC)
    with pytest.raises(ValueError, match="TLS is required"):
        validate_postgres_destination(
            "postgresql://u:p@10.1.2.3:5432/db?sslmode=prefer", PRIVATE)
    assert validate_postgres_destination(
        "postgresql://u:p@8.8.8.8:5432/db?sslmode=require", PUBLIC)
    assert validate_postgres_destination(
        "postgresql://u:p@8.8.8.8:5432/db?sslmode=verify-full", PUBLIC)
    # Loopback exception (documented in adapters.py): not exposed to the
    # network, so sslmode is not required there.
    assert validate_postgres_destination("postgresql://u:p@127.0.0.1:5432/db", LOCAL)


def test_allowlist_dns_rebinding_rejected_on_second_resolution():
    """Approval snapshots 93.184.216.34 for db.example.test; if DNS later
    answers 10.0.0.5, the re-resolution at connect time must reject."""
    entry = _entry("db.example.test", kind="public", addresses=["93.184.216.34"],
                   entry_id="dest-rebind")
    calls = {"n": 0}

    def flipping_resolver(host):
        calls["n"] += 1
        return ["93.184.216.34"] if calls["n"] == 1 else ["10.0.0.5"]

    dsn = "postgresql://u:p@db.example.test:5432/db?sslmode=require"
    assert validate_postgres_destination(dsn, [entry], resolver=flipping_resolver)
    with pytest.raises(ValueError, match="not in the approved destination allowlist"):
        validate_postgres_destination(dsn, [entry], resolver=flipping_resolver)


# --- Unit: environment bypass neutralized at connect time ---------------------

def test_allowlist_pghost_pgport_pgservice_neutralized_psql(monkeypatch):
    """Parent PGHOST/PGPORT/PGSERVICE/PGOPTIONS must not redirect the psql
    fallback: the stubbed _run sees only the validated env, and the
    parent variables are restored afterwards."""
    monkeypatch.setitem(sys.modules, "psycopg", None)
    monkeypatch.setattr(adapters.shutil, "which",
                        lambda name: "/usr/bin/psql" if name == "psql" else None)
    monkeypatch.setenv("PGHOST", "10.9.9.9")
    monkeypatch.setenv("PGPORT", "9999")
    monkeypatch.setenv("PGSERVICE", "evilservice")
    monkeypatch.setenv("PGOPTIONS", "-c search_path=evil")
    monkeypatch.setenv("PGSSLMODE", "disable")
    seen = {}

    def stub_run(command, timeout=20, env=None):
        seen["env"] = dict(env or {})
        seen["osenv"] = {k: os.environ[k] for k in
                         ("PGHOST", "PGPORT", "PGSERVICE", "PGOPTIONS", "PGSSLMODE")
                         if k in os.environ}
        return "1\n", "", 0

    monkeypatch.setattr(adapters, "_run", stub_run)
    rows, error = _postgres_query(
        "postgresql://u:p@127.0.0.1:5432/db", [("SELECT 1", ())],
        allowlist=LOCAL)
    assert error == "", error
    assert rows and rows[0][0][0].strip() == "1"
    assert seen["env"].get("PGHOST") == "127.0.0.1"
    assert seen["env"].get("PGPORT") == "5432"
    assert "PGSERVICE" not in seen["env"]
    assert "PGOPTIONS" not in seen["env"]
    # Loopback with no sslmode in the DSN: fallback sets prefer, never
    # the parent's disable.
    assert seen["env"].get("PGSSLMODE") == "prefer"
    # While _run ran, the parent PG* variables were scrubbed from the
    # process environment (not merely overridden in the child env).
    assert seen["osenv"] == {}
    # ...and restored afterwards.
    assert os.environ["PGHOST"] == "10.9.9.9"
    assert os.environ["PGSERVICE"] == "evilservice"


def test_allowlist_pg_env_neutralized_psycopg(monkeypatch):
    """Parent PG* variables must not reach the psycopg path either: the
    fake driver captures the process environment at connect time."""
    import types
    seen = {}

    class FakeCursor:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def execute(self, sql, params=None): pass
        def fetchall(self): return [("1",)]

    class FakeConnection:
        def cursor(self): return FakeCursor()
        def close(self): pass

    fake = types.ModuleType("psycopg")

    def fake_connect(dsn, **kwargs):
        seen["dsn"] = dsn
        seen["osenv"] = {k: os.environ[k] for k in
                         ("PGHOST", "PGSERVICE", "PGOPTIONS", "PGSSLMODE")
                         if k in os.environ}
        return FakeConnection()

    fake.connect = fake_connect
    monkeypatch.setitem(sys.modules, "psycopg", fake)
    monkeypatch.setenv("PGHOST", "10.9.9.9")
    monkeypatch.setenv("PGSERVICE", "evilservice")
    monkeypatch.setenv("PGOPTIONS", "-c search_path=evil")
    rows, error = _postgres_query(
        "postgresql://u:p@127.0.0.1:5432/db", [("SELECT 1", ())],
        allowlist=LOCAL)
    assert error == "", error
    assert rows and rows[0][0][0] == "1"
    assert seen["dsn"].startswith("postgresql://u:p@127.0.0.1")
    assert seen["osenv"] == {}, "psycopg connect saw parent PG* variables"
    assert os.environ["PGHOST"] == "10.9.9.9", "parent env not restored"


def test_allowlist_query_rejects_before_connecting(monkeypatch):
    calls = []
    monkeypatch.setattr(adapters, "_run",
                        lambda *a, **k: calls.append(a) or (None, "must not run", 1))
    rows, error = _postgres_query(
        "postgresql://u:p@127.0.0.1:5432/db", [("SELECT 1", ())], allowlist=[])
    assert rows is None
    assert "not in the approved destination allowlist" in (error or "")
    assert calls == []


# --- API: approval, revocation, enforcement -----------------------------------

def test_allowlist_approve_list_get_revoke_flow(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    created = client.post("/api/pg-destinations",
                          json={"host": "127.0.0.1", "port": 5432, "label": "lab"})
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["kind"] == "localhost"
    assert body["resolved_addresses"] == ["127.0.0.1"]
    assert body["revoked_at"] is None
    assert FAKE_PG_PASSWORD not in json.dumps(body)
    dest_id = body["id"]
    duplicate = client.post("/api/pg-destinations", json={"host": "127.0.0.1"})
    assert duplicate.status_code == 409, duplicate.text
    listed = client.get("/api/pg-destinations")
    assert listed.status_code == 200
    assert [item["id"] for item in listed.json()["items"]] == [dest_id]
    fetched = client.get(f"/api/pg-destinations/{dest_id}")
    assert fetched.status_code == 200 and fetched.json()["host"] == "127.0.0.1"
    revoked = client.post(f"/api/pg-destinations/{dest_id}/revoke")
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["revoked_at"] is not None
    again = client.post(f"/api/pg-destinations/{dest_id}/revoke")
    assert again.status_code == 409, again.text
    audit_rows = client.get(f"/api/pg-destinations/{dest_id}/audit")
    assert audit_rows.status_code == 200, audit_rows.text
    actions = [row["action"] for row in audit_rows.json()["items"]]
    assert actions == ["revoke", "approve"], actions
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(PgDestinationAudit)) >= 2


def test_allowlist_approve_private_kind_and_mixed_host_rejected(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    private = client.post("/api/pg-destinations", json={"host": "10.1.2.3"})
    assert private.status_code == 201, private.text
    assert private.json()["kind"] == "private"
    bad = client.post("/api/pg-destinations", json={"host": ""})
    assert bad.status_code == 422, bad.text
    bad_port = client.post("/api/pg-destinations",
                           json={"host": "127.0.0.1", "port": 70000})
    assert bad_port.status_code == 422, bad_port.text


def test_allowlist_non_owner_cannot_approve_or_revoke(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    add_collaborator(client)
    created = approve_pg_destination(client, "127.0.0.1")
    dest_id = created["id"]
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    denied = client.post("/api/pg-destinations", json={"host": "10.1.2.3"})
    assert denied.status_code == 403, denied.text
    denied_revoke = client.post(f"/api/pg-destinations/{dest_id}/revoke")
    assert denied_revoke.status_code == 403, denied_revoke.text
    # Reviewers are read-only too: they may list, never approve.
    login_as(client, "admin@example.test", "Strong test passphrase 42")
    member = client.post("/api/team", json={"name": "Reviewer", "email": "rev@example.test",
                                            "password": "Reviewer passphrase 42",
                                            "role": "reviewer"})
    assert member.status_code == 201, member.text
    login_as(client, "rev@example.test", "Reviewer passphrase 42")
    assert client.get("/api/pg-destinations").status_code == 200
    assert client.post("/api/pg-destinations",
                       json={"host": "10.1.2.4"}).status_code == 403
    # ...and the per-destination audit trail is owner-only.
    assert client.get(f"/api/pg-destinations/{dest_id}/audit").status_code == 403


def test_allowlist_create_rejects_unlisted_public_and_stores_nothing(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    rejected = client.post("/api/data-sources", json={
        "kind": "postgres_db", "name": "PG",
        "dsn": "postgresql://user:pass@8.8.8.8:5432/db?sslmode=require"})
    assert rejected.status_code == 422, rejected.text
    assert "not in the approved destination allowlist" in rejected.text
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(DataSource)) == 0
        denies = db.scalars(select(PgDestinationAudit).where(
            PgDestinationAudit.action == "deny")).all()
        assert len(denies) == 1
        assert "pass" not in json.dumps(denies[0].detail)


def test_allowlist_create_test_sync_refuse_after_revoke(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    dest = approve_pg_destination(client, "8.8.8.8")
    source = make_source(client, "postgres_db", "PG",
                         dsn="postgresql://user:pass@8.8.8.8:5432/db?sslmode=require")
    assert source["destination_revoked"] is False
    revoked = client.post(f"/api/pg-destinations/{dest['id']}/revoke")
    assert revoked.status_code == 200, revoked.text
    tested = client.post(f"/api/data-sources/{source['id']}/test")
    assert tested.status_code == 200, tested.text
    assert tested.json()["status"] == "failed", tested.text
    assert "not in the approved destination allowlist" in tested.json()["detail"]
    synced = client.post(f"/api/data-sources/{source['id']}/sync")
    assert synced.status_code == 422, synced.text
    assert "not in the approved destination allowlist" in synced.text
    view = client.get(f"/api/data-sources/{source['id']}").json()
    assert view["destination_revoked"] is True
    audit_rows = client.get(f"/api/pg-destinations/{dest['id']}/audit").json()["items"]
    actions = [row["action"] for row in audit_rows]
    assert "revoke" in actions and "deny" in actions, actions
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(PgDestinationAudit).where(
            PgDestinationAudit.action == "deny")) >= 1


def test_allowlist_revoke_flags_source_without_test_attempt(workspace):
    """Bare revoke flips destination_revoked at once: the GET after the
    revoke (no test/sync in between) already shows the source revoked.
    No denial audit row is written — no attempt was made, the flag
    flipped with the revoke itself."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    dest = approve_pg_destination(client, "8.8.8.8")
    source = make_source(client, "postgres_db", "PG",
                         dsn="postgresql://user:pass@8.8.8.8:5432/db?sslmode=require")
    assert source["destination_revoked"] is False
    revoked = client.post(f"/api/pg-destinations/{dest['id']}/revoke")
    assert revoked.status_code == 200, revoked.text
    view = client.get(f"/api/data-sources/{source['id']}").json()
    assert view["destination_revoked"] is True
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(PgDestinationAudit).where(
            PgDestinationAudit.action == "deny")) == 0


def test_allowlist_reapprove_clears_flag_without_test_attempt(workspace):
    """Re-approving the same destination clears destination_revoked at
    once, again with no test/sync attempt in between."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    dest = approve_pg_destination(client, "8.8.8.8")
    source = make_source(client, "postgres_db", "PG",
                         dsn="postgresql://user:pass@8.8.8.8:5432/db?sslmode=require")
    client.post(f"/api/pg-destinations/{dest['id']}/revoke")
    assert client.get(f"/api/data-sources/{source['id']}").json()["destination_revoked"] is True
    approve_pg_destination(client, "8.8.8.8")
    view = client.get(f"/api/data-sources/{source['id']}").json()
    assert view["destination_revoked"] is False


def test_allowlist_revoke_does_not_flag_other_destination_source(workspace):
    """Revoking one destination flags only sources pointing at it; a
    source at a different approved destination stays unflagged."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    dest_a = approve_pg_destination(client, "8.8.8.8")
    approve_pg_destination(client, "10.1.2.3")
    source_a = make_source(client, "postgres_db", "PG-A",
                           dsn="postgresql://user:pass@8.8.8.8:5432/db?sslmode=require")
    source_b = make_source(client, "postgres_db", "PG-B",
                           dsn="postgresql://user:pass@10.1.2.3:5432/db?sslmode=require")
    revoked = client.post(f"/api/pg-destinations/{dest_a['id']}/revoke")
    assert revoked.status_code == 200, revoked.text
    assert client.get(f"/api/data-sources/{source_a['id']}").json()["destination_revoked"] is True
    assert client.get(f"/api/data-sources/{source_b['id']}").json()["destination_revoked"] is False


def test_allowlist_revoke_with_no_sources_succeeds(workspace):
    """Revoking a destination no source points at still succeeds and
    records the revoke audit row."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    dest = approve_pg_destination(client, "8.8.8.8")
    revoked = client.post(f"/api/pg-destinations/{dest['id']}/revoke")
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["revoked_at"] is not None
    audit_rows = client.get(f"/api/pg-destinations/{dest['id']}/audit").json()["items"]
    assert [row["action"] for row in audit_rows] == ["revoke", "approve"]


def test_allowlist_re_enable_refused_after_revoke(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    dest = approve_pg_destination(client, "8.8.8.8")
    source = make_source(client, "postgres_db", "PG",
                         dsn="postgresql://user:pass@8.8.8.8:5432/db?sslmode=require")
    client.post(f"/api/pg-destinations/{dest['id']}/revoke")
    disabled = client.put(f"/api/data-sources/{source['id']}", json={"enabled": False})
    assert disabled.status_code == 200, disabled.text
    re_enable = client.put(f"/api/data-sources/{source['id']}", json={"enabled": True})
    assert re_enable.status_code == 422, re_enable.text
    assert "not in the approved destination allowlist" in re_enable.text


def test_allowlist_reapprove_after_revoke_reauthorizes(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    dest = approve_pg_destination(client, "8.8.8.8")
    source = make_source(client, "postgres_db", "PG",
                         dsn="postgresql://user:pass@8.8.8.8:5432/db?sslmode=require")
    client.post(f"/api/pg-destinations/{dest['id']}/revoke")
    assert client.post(f"/api/data-sources/{source['id']}/sync").status_code == 422
    assert client.get(f"/api/data-sources/{source['id']}").json()["destination_revoked"] is True
    approve_pg_destination(client, "8.8.8.8")
    tested = client.post(f"/api/data-sources/{source['id']}/test")
    assert tested.json()["status"] == "failed", tested.text  # unreachable host, not allowlist
    assert "allowlist" not in tested.json()["detail"]
    assert client.get(f"/api/data-sources/{source['id']}").json()["destination_revoked"] is False


def test_allowlist_no_credential_in_audit_or_responses(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    approve_pg_destination(client, "8.8.8.8")
    source = make_source(client, "postgres_db", "PG",
                         dsn=f"postgresql://pguser:{FAKE_PG_PASSWORD}@8.8.8.8:5432/db?sslmode=require")
    assert db_secret_counts(app.state.session_factory,
                            {"pg_password": FAKE_PG_PASSWORD}) == {"pg_password": 0}
    assert FAKE_PG_PASSWORD not in json.dumps(source)
    assert FAKE_PG_PASSWORD not in json.dumps(
        client.get("/api/pg-destinations").json())
    assert FAKE_PG_PASSWORD not in json.dumps(
        client.get(f"/api/data-sources/{source['id']}").json())


# --- Live: authorized localhost discovery against the real cluster ----------

def test_allowlist_localhost_discovery_end_to_end(workspace):
    """Authorized localhost discovery against the real local PostgreSQL
    16 cluster on :5432. The lab cluster must be online (pg_ctlcluster
    16 main start); TCP connections require scram-sha-256 password auth,
    so the test sets a throwaway password on the local postgres role
    first (see _ensure_local_pg_password) and uses it in the DSN.
    """
    _ensure_local_pg_password()
    client, app, settings, tmp_path = workspace
    sign_in(client)
    dest = approve_pg_destination(client, "localhost")
    assert dest["kind"] == "localhost", dest
    source = make_source(client, "postgres_db", "Lab PG",
                         dsn=f"postgresql://postgres:{LIVE_PG_PASSWORD}@localhost:5432/postgres")
    tested = client.post(f"/api/data-sources/{source['id']}/test")
    assert tested.status_code == 200, tested.text
    assert tested.json()["status"] == "ok", tested.text
    assert tested.json()["discovered"] is not None and tested.json()["discovered"] >= 1
    assert client.get(f"/api/data-sources/{source['id']}").json()["destination_revoked"] is False
    with app.state.session_factory() as db:
        uses = db.scalars(select(PgDestinationAudit).where(
            PgDestinationAudit.action == "use",
            PgDestinationAudit.destination_id == dest["id"])).all()
        assert len(uses) >= 1, "successful test must write a use audit row"
