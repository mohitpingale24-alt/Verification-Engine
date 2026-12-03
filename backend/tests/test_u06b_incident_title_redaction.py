"""U06B (U06 D1 fix) — incident titles/messages/details must not carry a
detectable secret when stored or returned.

D1 (U06, GPT 2 Addendum 148): POST /api/incidents with a DSN as the title
stored it verbatim in the DB and returned it verbatim. The fix applies
redact_text (title, message) and redact_obj (details) at create_incident,
and the same redaction to the caller-supplied title/message at
link_finding_to_incident. _fail_scan was verified clean already (its title
uses the already-redacted scan target; every call site redact_text-wraps
the error), so it has no test here — the live D1 probe covers it.

All secrets below are fabricated test strings, never real credentials.
"""
import time

from sqlalchemy import MetaData, create_engine

from backend.tests.gate_helpers import sign_in, workspace

DSN = "postgres://ops:u06b-test-marker-9c2e@db.internal/x"
MSG_SECRET = "operator note password=u06b-msg-marker-4d1a"


def _incident_row(settings, incident_id):
    engine = create_engine(settings.database_url)
    metadata = MetaData()
    metadata.reflect(bind=engine)
    with engine.connect() as conn:
        row = conn.execute(
            metadata.tables["incidents"].select().where(
                metadata.tables["incidents"].c.id == incident_id)
        ).mappings().first()
    return dict(row) if row else None


def _seed_finding(settings):
    engine = create_engine(settings.database_url)
    metadata = MetaData()
    metadata.reflect(bind=engine)
    with engine.begin() as conn:
        conn.execute(metadata.tables["sbom_scans"].insert(), [
            {"id": "scan-u06b", "target": "/tmp/u06b", "tool": "syft",
             "status": "succeeded", "component_count": 0,
             "finding_count": 1, "advisory_stale": False,
             "created_by": "u-u06b", "created_at": time.time()}])
        conn.execute(metadata.tables["vulnerability_findings"].insert(), [
            {"id": "f-u06b", "scan_id": "scan-u06b",
             "advisory_id": "GHSA-u06b-test-0001", "component_name": "pkg",
             "component_version": "1.0", "severity": "high", "summary": "",
             "created_at": time.time()}])


def test_u06b_api_incident_dsn_title_message_details_are_redacted(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    result = client.post("/api/incidents", json={
        "kind": "u06b-test", "severity": "low", "title": DSN,
        "message": MSG_SECRET,
        "details": {"dsn": DSN, "note": "clean"}})
    assert result.status_code == 201, result.text
    body = result.json()
    assert "u06b-test-marker" not in body["title"]
    assert "u06b-msg-marker" not in body["message"]
    assert "[redacted]" in body["title"]
    assert "[redacted]" in body["message"]
    assert "u06b-test-marker" not in str(body["details"])
    assert body["details"]["note"] == "clean"
    stored = _incident_row(settings, body["id"])
    assert stored is not None
    assert "u06b-test-marker" not in stored["title"]
    assert "u06b-msg-marker" not in stored["message"]
    assert "u06b-test-marker" not in str(stored["details"])
    listed = client.get("/api/incidents").json()["items"]
    assert len(listed) == 1
    assert "u06b-test-marker" not in listed[0]["title"]
    assert "u06b-msg-marker" not in listed[0]["message"]


def test_u06b_api_incident_clean_title_passes_through_unchanged(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    result = client.post("/api/incidents", json={
        "kind": "u06b-test", "severity": "low",
        "title": "Database failover drill",
        "message": "Planned drill, no customer impact.",
        "details": {"runbook": "runbook-7"}})
    assert result.status_code == 201, result.text
    body = result.json()
    assert body["title"] == "Database failover drill"
    assert body["message"] == "Planned drill, no customer impact."
    assert body["details"] == {"runbook": "runbook-7"}


def test_u06b_finding_link_dsn_title_is_redacted(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    _seed_finding(settings)
    result = client.post("/api/vulnerabilities/f-u06b/incidents", json={
        "title": DSN, "severity": "high", "message": MSG_SECRET})
    assert result.status_code == 201, result.text
    body = result.json()
    assert body["finding_id"] == "f-u06b"
    assert "u06b-test-marker" not in body["title"]
    assert "u06b-msg-marker" not in body["message"]
    assert "[redacted]" in body["title"]
    stored = _incident_row(settings, body["id"])
    assert stored is not None
    assert "u06b-test-marker" not in stored["title"]
    assert "u06b-msg-marker" not in stored["message"]


def test_u06b_finding_link_default_title_is_clean(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    _seed_finding(settings)
    result = client.post("/api/vulnerabilities/f-u06b/incidents", json={
        "severity": "high", "message": ""})
    assert result.status_code == 201, result.text
    body = result.json()
    assert body["title"] == "Vulnerability GHSA-u06b-test-0001 in pkg 1.0"
    assert body["finding_id"] == "f-u06b"
