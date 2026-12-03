"""Gate tests — D1 redaction gaps (bare high-entropy tokens, PEM blocks).

All secrets below are fabricated test strings, never real credentials.
Assertions are count-only: planted values must occur 0 times in API responses
and in a direct count-scan of the temp DB.
"""
import json

import pytest
from sqlalchemy import select

from backend.app.database import TelemetryEvent
from backend.app.data_collection import adapters
from backend.app.data_collection.redact import redact_text
from backend.tests.gate_helpers import (
    ALL_FAKE_VALUES,
    FAKE_AIZA,
    FAKE_ASIA,
    FAKE_DOP,
    FAKE_GHP,
    FAKE_GLPAT,
    FAKE_JWT,
    FAKE_PEM_BODY_1,
    FAKE_PEM_BODY_2,
    FAKE_PEM_BLOCK,
    FAKE_SHPAT,
    FAKE_SK_ANT,
    api_secret_counts,
    db_secret_counts,
    drain,
    fixture_project,
    make_source,
    sign_in,
    sync_and_drain,
    workspace,
)

SHA256_HEX = "a" * 64
SHA1_HEX = "b" * 40
UUID = "123e4567-e89b-12d3-a456-426614174000"


def test_d1_all_token_types_redacted_in_app_logs_end_to_end(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    log_path = tmp_path / "app.log"
    lines = [
        "2026-11-29T10:00:00Z INFO service started normally",
        f"2026-11-29T10:01:00Z ERROR aws key {FAKE_ASIA} denied for bucket backup",
        f"2026-11-29T10:02:00Z ERROR maps call failed with key {FAKE_AIZA}",
        f"2026-11-29T10:03:00Z ERROR deploy token {FAKE_DOP} rejected",
        f"2026-11-29T10:04:00Z ERROR shopify token {FAKE_SHPAT} invalid",
        f"2026-11-29T10:05:00Z ERROR github token {FAKE_GHP} expired",
        f"2026-11-29T10:06:00Z ERROR gitlab token {FAKE_GLPAT} expired",
        f"2026-11-29T10:07:00Z ERROR anthropic key {FAKE_SK_ANT} rejected",
        f"2026-11-29T10:08:00Z ERROR bearer {FAKE_JWT} rejected",
    ]
    log_path.write_text("\n".join(lines) + "\n")
    source = make_source(client, "app_logs", "App logs", path=str(log_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    values = {k: v for k, v in ALL_FAKE_VALUES.items() if k != "pg_password"}
    assert db_secret_counts(app.state.session_factory, values) == {k: 0 for k in values}
    assert api_secret_counts(client, values) == {k: 0 for k in values}
    body = client.get("/api/telemetry?limit=500").text
    assert body.count("[redacted]") >= 8


def test_d1_hashes_and_uuids_survive_in_telemetry(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    log_path = tmp_path / "app.log"
    log_path.write_text(
        f"2026-11-29T10:00:00Z ERROR build failed for file {SHA256_HEX} commit {SHA1_HEX} run {UUID}\n")
    source = make_source(client, "app_logs", "App logs", path=str(log_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    body = client.get("/api/telemetry?limit=500").text
    assert SHA256_HEX in body and SHA1_HEX in body and UUID in body
    assert "[redacted]" not in body


def test_d1_nested_json_and_url_query_in_log_line(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    nested = json.dumps({"outer": {"inner": {"key": FAKE_ASIA}},
                         "url": f"https://maps.example.test/x?api_key={FAKE_AIZA}&q=1"})
    log_path = tmp_path / "app.log"
    log_path.write_text(f"2026-11-29T10:00:00Z ERROR request failed {nested}\n")
    source = make_source(client, "app_logs", "App logs", path=str(log_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    values = {"asia": FAKE_ASIA, "aiza": FAKE_AIZA}
    assert db_secret_counts(app.state.session_factory, values) == {"asia": 0, "aiza": 0}
    assert api_secret_counts(client, values) == {"asia": 0, "aiza": 0}
    with app.state.session_factory() as db:
        events = db.scalars(select(TelemetryEvent)).all()
        assert events
        assert all("api_key" not in (e.message or "") or "[redacted]" in (e.message or "")
                   for e in events)


def test_d1_dsn_password_inside_log_line(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    log_path = tmp_path / "app.log"
    log_path.write_text(
        "2026-11-29T10:00:00Z ERROR connect failed "
        "postgresql://pguser:gate-fake-pg-password-9@127.0.0.1:5432/nodb\n")
    source = make_source(client, "app_logs", "App logs", path=str(log_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    values = {"pg_password": "gate-fake-pg-password-9"}
    assert db_secret_counts(app.state.session_factory, values) == {"pg_password": 0}
    body = client.get("/api/telemetry?limit=500").text
    assert "gate-fake-pg-password-9" not in body
    assert "pguser" in body and "127.0.0.1" in body


def test_d1_token_split_across_lines_never_reconstructs(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    first, second = FAKE_GHP[:20], FAKE_GHP[20:]
    log_path = tmp_path / "app.log"
    log_path.write_text(
        f"2026-11-29T10:00:00Z ERROR credential part one {first}\n"
        f"2026-11-29T10:01:00Z ERROR credential part two {second}\n")
    source = make_source(client, "app_logs", "App logs", path=str(log_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    assert db_secret_counts(app.state.session_factory, {"ghp": FAKE_GHP}) == {"ghp": 0}
    assert api_secret_counts(client, {"ghp": FAKE_GHP}) == {"ghp": 0}


def test_d1_trailing_punctuation_variants_redacted(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    log_path = tmp_path / "app.log"
    log_path.write_text(
        f"2026-11-29T10:00:00Z ERROR token {FAKE_GHP},\n"
        f"2026-11-29T10:01:00Z ERROR token {FAKE_GHP}.\n"
        f"2026-11-29T10:02:00Z ERROR token \"{FAKE_GHP}\"\n"
        f"2026-11-29T10:03:00Z ERROR token [{FAKE_GHP}]\n")
    source = make_source(client, "app_logs", "App logs", path=str(log_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    assert db_secret_counts(app.state.session_factory, {"ghp": FAKE_GHP}) == {"ghp": 0}
    assert api_secret_counts(client, {"ghp": FAKE_GHP}) == {"ghp": 0}


def test_d1_uppercase_prefixes_are_not_valid_tokens_and_pass_through():
    """GitHub / DigitalOcean / Shopify token prefixes are lowercase-only by
    vendor format, so an uppercase prefix is not a credential. The redactor
    deliberately leaves such strings alone; this test pins that behaviour."""
    assert "GHP_" + "A" * 36 in redact_text("leaked GHP_" + "A" * 36 + " here")
    assert "dop_v1_" + "A" * 64 in redact_text("leaked dop_v1_" + "A" * 64 + " here")
    assert "shpat_" + "B" * 32 in redact_text("leaked shpat_" + "B" * 32 + " here")
    # The valid lowercase forms are redacted.
    assert FAKE_GHP not in redact_text(f"leaked {FAKE_GHP} here")
    assert FAKE_DOP not in redact_text(f"leaked {FAKE_DOP} here")
    assert FAKE_SHPAT not in redact_text(f"leaked {FAKE_SHPAT} here")


def test_d1_multiline_pem_body_lines_in_logs(workspace):
    """A PEM block split across log lines: the BEGIN header is redacted, but
    each body line is redacted on its own, so the block pattern (which needs
    the whole block in one string) cannot match. Body lines must not survive.
    """
    client, app, settings, tmp_path = workspace
    sign_in(client)
    log_path = tmp_path / "app.log"
    log_path.write_text(
        "2026-11-29T10:00:00Z ERROR key dump follows\n"
        "2026-11-29T10:00:01Z ERROR -----BEGIN ENCRYPTED PRIVATE KEY-----\n"
        f"2026-11-29T10:00:02Z ERROR {FAKE_PEM_BODY_1}\n"
        f"2026-11-29T10:00:03Z ERROR {FAKE_PEM_BODY_2}\n"
        "2026-11-29T10:00:04Z ERROR -----END ENCRYPTED PRIVATE KEY-----\n")
    source = make_source(client, "app_logs", "App logs", path=str(log_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    values = {"pem_body_1": FAKE_PEM_BODY_1, "pem_body_2": FAKE_PEM_BODY_2}
    assert db_secret_counts(app.state.session_factory, values) == {"pem_body_1": 0, "pem_body_2": 0}
    assert api_secret_counts(client, values) == {"pem_body_1": 0, "pem_body_2": 0}
    body = client.get("/api/telemetry?limit=500").text
    assert "PRIVATE KEY" not in body


def test_d1_encrypted_pem_header_only_line_redacted(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    log_path = tmp_path / "app.log"
    log_path.write_text(
        "2026-11-29T10:00:00Z ERROR saw -----BEGIN ENCRYPTED PRIVATE KEY----- in output\n")
    source = make_source(client, "app_logs", "App logs", path=str(log_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    body = client.get("/api/telemetry?limit=500").text
    assert "PRIVATE KEY" not in body
    assert "[redacted]" in body


def test_d1_tokens_in_cloud_import_nested_properties(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    resource = {"id": "arn:aws:ec2:us-east-1:123456789012:instance/i-1",
                "type": "ec2_instance", "account_id": "123456789012",
                "region": "us-east-1", "name": "i-1",
                "properties": {"deep": {"nested": {
                    "api_key": FAKE_AIZA,
                    "dsn": "postgresql://pguser:gate-fake-pg-password-9@127.0.0.1:5432/nodb",
                    "list": [FAKE_ASIA, "clean"]}}},
                "tags": {}, "evidence": {}}
    payload = {"account_id": "123456789012", "regions": ["us-east-1"],
               "collected_at": "2026-11-29T00:00:00Z", "source": "import",
               "resources": [resource],
               "principals": [], "relationships": [], "gaps": []}
    inventory_path = tmp_path / "inventory.json"
    inventory_path.write_text(json.dumps(payload))
    source = make_source(client, "cloud_import", "Exported inventory", path=str(inventory_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    values = {"aiza": FAKE_AIZA, "asia": FAKE_ASIA, "pg_password": "gate-fake-pg-password-9"}
    assert db_secret_counts(app.state.session_factory, values) == {k: 0 for k in values}
    assert api_secret_counts(client, values) == {k: 0 for k in values}
    imported = client.get(f"/api/inventories/{run['inventory_id']}").json()
    assert "gate-fake-pg-password-9" not in json.dumps(imported)
    assert FAKE_AIZA not in json.dumps(imported)


def test_d1_auth_line_details_truncated_and_redacted(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    long_line = "2026-11-29T10:01:00Z INFO user login succeeded token=" + FAKE_GHP + " " + "x" * 500
    log_path = tmp_path / "app.log"
    log_path.write_text(long_line + "\n")
    source = make_source(client, "app_logs", "App logs", path=str(log_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    assert db_secret_counts(app.state.session_factory, {"ghp": FAKE_GHP}) == {"ghp": 0}
    with app.state.session_factory() as db:
        events = db.scalars(select(TelemetryEvent).where(TelemetryEvent.kind == "auth")).all()
        assert events, "expected an auth telemetry event"
        for event in events:
            assert len(event.message or "") <= 400
            assert len((event.details or {}).get("line", "")) <= 200


def test_d1_secret_in_path_is_redacted_from_test_detail(workspace):
    """A secret embedded in a directory name must not leak through the test
    endpoint's 'Directory not found' detail or the source's last_error."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    missing = tmp_path / FAKE_GHP
    source = make_source(client, "local_directory", "Missing", path=str(missing))
    tested = client.post(f"/api/data-sources/{source['id']}/test").json()
    assert tested["status"] == "failed", tested
    assert FAKE_GHP not in json.dumps(tested)
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "failed", run
    assert FAKE_GHP not in json.dumps(run)
    detail = client.get(f"/api/data-sources/{source['id']}").json()
    assert FAKE_GHP not in json.dumps(detail)
    assert db_secret_counts(app.state.session_factory, {"ghp": FAKE_GHP}) == {"ghp": 0}
