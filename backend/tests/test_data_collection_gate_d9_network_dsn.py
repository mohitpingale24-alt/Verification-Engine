"""Gate tests — D9 Postgres DSN policy (roles, keyword rejection, resolved
address validation, password invisibility, psql fallback).

All secrets below are fabricated test strings, never real credentials.
Assertions are count-only: planted values must occur 0 times in API responses
and in a direct count-scan of the temp DB.
"""
import json
import socket
import sys

import pytest
from sqlalchemy import func, select

from backend.app.data_collection import adapters
from backend.app.data_collection.adapters import (
    _postgres_query,
    validate_postgres_dsn,
    validate_postgres_host,
)
from backend.app.database import DataSource
from backend.tests.gate_helpers import (
    FAKE_PG_PASSWORD,
    add_collaborator,
    api_secret_counts,
    approve_pg_destination,
    db_secret_counts,
    drain,
    login_as,
    make_source,
    sign_in,
    workspace,
)

PUBLIC_DSN = "postgresql://pguser:gate-fake-pg-password-9@8.8.8.8:5432/nodb"


def test_d9_postgres_create_unauthenticated_is_401(workspace):
    client, app, settings, tmp_path = workspace
    result = client.post("/api/data-sources", json={
        "kind": "postgres_db", "name": "PG",
        "dsn": "postgresql://user:pass@8.8.8.8:5432/db"})
    assert result.status_code == 401, result.text


def test_d9_keyword_rejection_matrix_unit():
    bad = [
        "postgresql://u:p@8.8.8.8:5432/db?options=-c+search_path%3Dpublic",
        "postgresql://u:p@8.8.8.8:5432/db?service=myservice",
        "postgresql://u:p@8.8.8.8:5432/db?sslcert=/tmp/cert.pem",
        "postgresql://u:p@8.8.8.8:5432/db?sslkey=/tmp/key.pem",
        "postgresql://u:p@8.8.8.8:5432/db?sslrootcert=/tmp/ca.pem",
        "postgresql://u:p@8.8.8.8:5432/db?sslcrl=/tmp/crl.pem",
        "postgresql://u:p@8.8.8.8:5432/db?gssencmode=disable",
        "postgresql://u:p@8.8.8.8:5432/db?krbsrvname=evil",
        "postgresql://u:p@8.8.8.8:5432/db?host=127.0.0.1",
        "postgresql://u:p@8.8.8.8:5432/db?hostaddr=10.0.0.5",
        "postgresql://u:p@8.8.8.8:5432/db?target_session_attrs=read-write",
        "postgresql://u:p@8.8.8.8:5432/db?sslmode=disable",
        "host=8.8.8.8 dbname=db options='-c search_path=public'",
        "host=8.8.8.8 sslrootcert=/tmp/ca.pem",
    ]
    for dsn in bad:
        with pytest.raises(ValueError):
            validate_postgres_dsn(dsn)


def test_d9_keyword_rejection_at_create_via_api(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    for bad_dsn in ("postgresql://u:p@8.8.8.8:5432/db?options=-c+search_path%3Dpublic",
                    "postgresql://u:p@8.8.8.8:5432/db?sslcert=/tmp/cert.pem",
                    "postgresql://u:p@8.8.8.8:5432/db?sslmode=disable",
                    "postgresql://u:p@8.8.8.8:5432/db?gssencmode=disable",
                    "host=8.8.8.8 dbname=db service=myservice"):
        rejected = client.post("/api/data-sources", json={
            "kind": "postgres_db", "name": "PG", "dsn": bad_dsn})
        assert rejected.status_code == 422, (bad_dsn, rejected.text)
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(DataSource)) == 0


def test_d9_unlisted_parameters_are_not_rejected():
    """application_name and connect_timeout are not in the frozen forbidden
    list, so they pass validation. Pinned as observed behaviour: neither
    changes where the connection goes, so neither bypasses the destination
    policy (a newline in application_name is at most a log-injection
    concern, noted for the review)."""
    validate_postgres_dsn("postgresql://u:p@8.8.8.8:5432/db?application_name=foo%0abar")
    validate_postgres_dsn("postgresql://u:p@8.8.8.8:5432/db?connect_timeout=-5")
    validate_postgres_dsn("postgresql://u:p@8.8.8.8:5432/db?connect_timeout=999999")
    validate_postgres_dsn("postgresql://u:p@8.8.8.8:5432/db?sslmode=require")
    validate_postgres_dsn("host=8.8.8.8 dbname=db user=app")


def test_d9_create_rejects_non_public_host(workspace):
    """F3: the resolved-address policy is enforced at source creation, not
    only at connect time — creating a postgres source pointing at a
    non-public host is rejected (422) and stores no source row, in both
    keyword/value and URL DSN forms."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    for bad_dsn in ("host=169.254.169.254 dbname=db",
                    "postgresql://u:p@169.254.169.254:5432/db",
                    "postgresql://u:p@127.0.0.1:5432/db",
                    "host=10.0.0.5 dbname=db"):
        rejected = client.post("/api/data-sources", json={
            "kind": "postgres_db", "name": "PG", "dsn": bad_dsn})
        assert rejected.status_code == 422, (bad_dsn, rejected.text)
        assert "non-public" in rejected.text, rejected.text
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(DataSource)) == 0


def test_d9_duplicate_host_keyword_must_be_rejected():
    """libpq lets a later duplicate keyword win, but validation reads only
    the FIRST host= value — so a DSN naming a public host first and a
    private host second passes validation yet connects privately."""
    with pytest.raises(ValueError, match="non-public"):
        validate_postgres_host("host=8.8.8.8 host=10.0.0.5 dbname=db")


def test_d9_hostaddr_override_must_be_rejected():
    """libpq's hostaddr overrides host, but validation never reads hostaddr
    in keyword/value DSNs — a public host with a private hostaddr passes."""
    with pytest.raises(ValueError, match="non-public"):
        validate_postgres_host("host=8.8.8.8 hostaddr=10.0.0.5 dbname=db")


def test_d9_duplicate_host_actually_connects_to_private_host():
    """End-to-end proof via the psql fallback: the duplicate-host DSN is not
    rejected as non-public — the connection attempt goes to 127.0.0.1."""
    rows, error = _postgres_query(
        "host=8.8.8.8 host=127.0.0.1 port=1 dbname=db user=u password=p",
        [("SELECT 1", ())])
    assert rows is None
    assert "non-public" in (error or ""), f"expected a policy rejection, got: {error}"
    rows, error = _postgres_query(
        "host=8.8.8.8 hostaddr=127.0.0.1 port=1 dbname=db user=u password=p",
        [("SELECT 1", ())])
    assert rows is None
    assert "non-public" in (error or ""), f"expected a policy rejection, got: {error}"


def test_d9_rebinding_hostname_rejected_without_connecting(monkeypatch):
    real_getaddrinfo = socket.getaddrinfo

    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host == "public.example.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 0))]
        return real_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(ValueError, match="non-public"):
        validate_postgres_host("postgresql://u:p@public.example.test:5432/db")
    calls = []
    monkeypatch.setattr(adapters, "_run",
                        lambda *a, **k: calls.append(a) or (None, "must not run", 1))
    rows, error = _postgres_query("postgresql://u:p@public.example.test:5432/db",
                                  [("SELECT 1", ())])
    assert rows is None
    assert "non-public" in (error or "")
    assert calls == [], "a connection attempt was made to a rebinding host"


def test_d9_reserved_multicast_and_unspecified_rejected():
    for host in ("0.0.0.0", "224.0.0.1", "240.0.0.1", "169.254.169.254", "::1",
                 "10.0.0.5", "192.168.1.10", "172.16.0.9", "127.0.0.1"):
        with pytest.raises(ValueError, match="non-public"):
            validate_postgres_host(f"postgresql://u:p@{host}:5432/db")


def test_d9_public_hosts_pass_policy():
    for host in ("8.8.8.8", "1.1.1.1"):
        validate_postgres_host(f"postgresql://u:p@{host}:5432/db")


def test_d9_public_host_honest_connect_failure_without_password(monkeypatch):
    class FakePsycopg:
        @staticmethod
        def connect(*args, **kwargs):
            raise Exception("connection refused by test stub")

    monkeypatch.setitem(sys.modules, "psycopg", FakePsycopg)
    rows, error = _postgres_query(PUBLIC_DSN, [("SELECT 1", ())])
    assert rows is None
    assert "connection failed" in (error or "").lower(), error
    assert FAKE_PG_PASSWORD not in (error or "")


def test_d9_password_never_observable(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    # Migration 0014: the source needs an approved destination first;
    # the DSN under test keeps the fabricated password and gains the
    # sslmode=require the allowlist requires for remote destinations.
    # What this test pins — the password is never observable — is unchanged.
    approve_pg_destination(client, "8.8.8.8")
    source = make_source(client, "postgres_db", "PG",
                         dsn="postgresql://pguser:gate-fake-pg-password-9@8.8.8.8:5432/nodb?sslmode=require")
    assert FAKE_PG_PASSWORD not in json.dumps(source)
    assert "config_sealed" not in json.dumps(source)
    assert "dsn" not in json.dumps(source)
    tested = client.post(f"/api/data-sources/{source['id']}/test").json()
    assert tested["status"] == "failed", tested
    assert FAKE_PG_PASSWORD not in json.dumps(tested)
    queued = client.post(f"/api/data-sources/{source['id']}/sync")
    assert queued.status_code == 202, queued.text
    drain(app)
    runs = client.get(f"/api/data-sources/{source['id']}/runs").json()["items"]
    assert runs and runs[0]["status"] == "failed", runs
    assert FAKE_PG_PASSWORD not in json.dumps(runs)
    values = {"pg_password": FAKE_PG_PASSWORD}
    assert db_secret_counts(app.state.session_factory, values) == {"pg_password": 0}
    assert api_secret_counts(client, values) == {"pg_password": 0}
    for path in ("/api/data-sources", "/api/data-sources/" + source["id"]):
        body = client.get(path).text
        assert "config_sealed" not in body
        assert FAKE_PG_PASSWORD not in body


def test_d9_psql_fallback_rejects_before_spawning(monkeypatch):
    calls = []
    monkeypatch.setattr(adapters, "_run",
                        lambda *a, **k: calls.append(a) or (None, "must not run", 1))
    rows, error = _postgres_query("postgresql://u:p@127.0.0.1:5432/db", [("SELECT 1", ())])
    assert rows is None
    assert "non-public" in (error or "")
    assert calls == [], "psql was spawned for a policy-rejected DSN"


def test_d9_psql_fallback_works_when_policy_passes(monkeypatch):
    monkeypatch.setitem(sys.modules, "psycopg", None)
    calls = []

    def stub_run(command, timeout=20, env=None):
        calls.append(command)
        assert command[0].endswith("psql")
        return "1\n", "", 0

    monkeypatch.setattr(adapters, "_run", stub_run)
    rows, error = _postgres_query("postgresql://u:p@8.8.8.8:5432/db", [("SELECT 1", ())])
    assert error == "", error
    assert rows and rows[0][0][0].strip() == "1"
    assert calls, "expected the psql fallback to run"


def test_d9_psql_fallback_passes_credentials_via_environment_not_argv(monkeypatch):
    """N6: the psql fallback must not put the DSN (password included) in
    argv — /proc/<pid>/cmdline is world-readable. Credentials travel via
    the child environment (PGPASSWORD etc.) instead."""
    monkeypatch.setitem(sys.modules, "psycopg", None)
    seen = {"commands": [], "envs": []}

    def stub_run(command, timeout=20, env=None):
        seen["commands"].append(command)
        seen["envs"].append(env)
        return "1\n", "", 0

    monkeypatch.setattr(adapters, "_run", stub_run)
    rows, error = _postgres_query(
        f"postgresql://pguser:{FAKE_PG_PASSWORD}@8.8.8.8:5432/nodb?sslmode=require",
        [("SELECT 1", ())])
    assert error == "", error
    assert rows and rows[0][0][0].strip() == "1"
    assert seen["commands"], "expected the psql fallback to run"
    for command in seen["commands"]:
        assert command[0].endswith("psql")
        assert FAKE_PG_PASSWORD not in " ".join(command), \
            f"password leaked into psql argv: {command}"
    env = seen["envs"][0]
    assert env is not None
    assert env.get("PGPASSWORD") == FAKE_PG_PASSWORD
    assert env.get("PGHOST") == "8.8.8.8"
    assert env.get("PGPORT") == "5432"
    assert env.get("PGDATABASE") == "nodb"
    assert env.get("PGUSER") == "pguser"
    assert env.get("PGSSLMODE") == "require"
    # Keyword/value DSNs split the same way.
    seen["commands"].clear()
    seen["envs"].clear()
    rows, error = _postgres_query(
        "host=8.8.8.8 port=5433 dbname=db user=u password=kw-fake-pass",
        [("SELECT 1", ())])
    assert error == "", error
    assert rows and rows[0][0][0].strip() == "1"
    assert "kw-fake-pass" not in " ".join(seen["commands"][0])
    env = seen["envs"][0]
    assert env.get("PGPASSWORD") == "kw-fake-pass"
    assert env.get("PGHOST") == "8.8.8.8"
    assert env.get("PGPORT") == "5433"
    assert env.get("PGDATABASE") == "db"
    assert env.get("PGUSER") == "u"


def test_d9_psql_fallback_forwards_keyword_hostaddr(monkeypatch):
    """R1: the N6 psql fallback must forward keyword-form hostaddr as
    PGHOSTADDR — libpq lets hostaddr override host, so dropping it made
    the fallback connect to host instead of the operator-specified
    hostaddr. target_session_attrs is forwarded the same way."""
    monkeypatch.setitem(sys.modules, "psycopg", None)
    seen = {"envs": []}

    def stub_run(command, timeout=20, env=None):
        seen["envs"].append(env)
        return "1\n", "", 0

    monkeypatch.setattr(adapters, "_run", stub_run)
    rows, error = _postgres_query(
        "host=8.8.8.8 hostaddr=1.1.1.1 port=5433 dbname=db user=u password=kw-fake-pass",
        [("SELECT 1", ())])
    assert error == "", error
    assert rows and rows[0][0][0].strip() == "1"
    env = seen["envs"][0]
    assert env.get("PGHOSTADDR") == "1.1.1.1"
    assert env.get("PGHOST") == "8.8.8.8"
    # target_session_attrs is preserved too.
    seen["envs"].clear()
    rows, error = _postgres_query(
        "host=8.8.8.8 hostaddr=1.1.1.1 target_session_attrs=read-write dbname=db user=u password=kw-fake-pass",
        [("SELECT 1", ())])
    assert error == "", error
    assert seen["envs"][0].get("PGTARGETSESSIONATTRS") == "read-write"
    assert seen["envs"][0].get("PGHOSTADDR") == "1.1.1.1"
    # URL-query host/hostaddr drops are unreachable: the validator
    # rejects them before _postgres_env ever runs.
    for dsn in ("postgresql://u:p@8.8.8.8:5432/db?hostaddr=1.1.1.1",
                "postgresql://u:p@8.8.8.8:5432/db?host=1.1.1.1"):
        with pytest.raises(ValueError):
            validate_postgres_dsn(dsn)


def test_o1_psql_fallback_forwards_keyword_load_balance_hosts(monkeypatch):
    """O1: the N6 psql fallback must forward keyword-form
    load_balance_hosts as PGLOADBALANCEHOSTS, like R1 forwarded
    hostaddr/target_session_attrs — it only reorders selection among
    already-validated-public hosts."""
    monkeypatch.setitem(sys.modules, "psycopg", None)
    seen = {"envs": []}

    def stub_run(command, timeout=20, env=None):
        seen["envs"].append(env)
        return "1\n", "", 0

    monkeypatch.setattr(adapters, "_run", stub_run)
    rows, error = _postgres_query(
        "host=8.8.8.8 hostaddr=1.1.1.1 load_balance_hosts=random port=5433 dbname=db user=u password=<redacted>",
        [("SELECT 1", ())])
    assert error == "", error
    assert rows and rows[0][0][0].strip() == "1"
    assert seen["envs"][0].get("PGLOADBALANCEHOSTS") == "random"
    assert seen["envs"][0].get("PGHOSTADDR") == "1.1.1.1"
    # URL form: unlike ?host= / ?hostaddr= / ?target_session_attrs=,
    # the validator does NOT reject ?load_balance_hosts= — it is in
    # neither forbidden list (existing policy, unchanged here) — so the
    # fallback forwards it there too.
    validate_postgres_dsn("postgresql://u:p@8.8.8.8:5432/db?load_balance_hosts=random")
    seen["envs"].clear()
    rows, error = _postgres_query(
        "postgresql://u:p@8.8.8.8:5432/db?load_balance_hosts=random",
        [("SELECT 1", ())])
    assert error == "", error
    assert rows and rows[0][0][0].strip() == "1"
    assert seen["envs"][0].get("PGLOADBALANCEHOSTS") == "random"
