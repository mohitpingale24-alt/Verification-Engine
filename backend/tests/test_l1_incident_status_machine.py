"""L1 (Phase 6 verdict §4) — incident status machine is enforced.

Machine (ALLOWED_INCIDENT_TRANSITIONS, backend/app/main.py):
  open -> investigating
  investigating -> contained | resolved
  contained -> resolved
  resolved -> open (reopen; clears resolved_at)
Everything else is 409. The verdict's two live observations were
open->resolved 200 and resolved->open 200: the first is now a 409 (an
incident may not be resolved before any investigation); the second is
the DOCUMENTED reopen path (change-status docstring, Step 3 lifecycle
test) and stays 200 — it was never a defect, only the absence of any
enforcement made it look like one.
"""
from backend.tests.gate_helpers import sign_in, workspace


def _report(client):
    result = client.post("/api/incidents", json={
        "kind": "manual", "severity": "high", "title": "L1 probe",
        "message": "Status-machine probe."})
    assert result.status_code == 201, result.text
    return result.json()["id"]


def _status(client, incident_id, status):
    return client.post(f"/api/incidents/{incident_id}/status",
                       json={"status": status})


def test_l1_open_to_resolved_is_409(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    incident_id = _report(client)
    result = _status(client, incident_id, "resolved")
    assert result.status_code == 409, result.text
    assert client.get("/api/incidents").json()["items"][0]["status"] == "open"


def test_l1_resolve_endpoint_rejects_open_incident(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    incident_id = _report(client)
    result = client.post(f"/api/incidents/{incident_id}/resolve")
    assert result.status_code == 409, result.text
    assert client.get("/api/incidents").json()["items"][0]["status"] == "open"


def test_l1_illegal_steps_are_409(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    incident_id = _report(client)
    # open -> contained skips investigating.
    assert _status(client, incident_id, "contained").status_code == 409
    # Walk the legal chain, then try stepping back.
    assert _status(client, incident_id, "investigating").status_code == 200
    assert _status(client, incident_id, "open").status_code == 409
    assert _status(client, incident_id, "contained").status_code == 200
    assert _status(client, incident_id, "investigating").status_code == 409
    assert _status(client, incident_id, "resolved").status_code == 200
    # resolved -> contained / investigating are illegal; only reopen.
    assert _status(client, incident_id, "contained").status_code == 409
    assert _status(client, incident_id, "investigating").status_code == 409


def test_l1_legal_chain_and_reopen_still_work(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    incident_id = _report(client)
    assert _status(client, incident_id, "investigating").status_code == 200
    # investigating -> resolved is legal (no distinct containment phase).
    assert client.post(f"/api/incidents/{incident_id}/resolve").status_code == 200
    resolved = client.get("/api/incidents").json()["items"][0]
    assert resolved["status"] == "resolved" and resolved["resolved_at"] is not None
    # Documented reopen: resolved -> open, clearing resolved_at.
    reopened = _status(client, incident_id, "open")
    assert reopened.status_code == 200, reopened.text
    assert reopened.json()["resolved_at"] is None
    # A second resolve on a resolved incident is still 409.
    assert _status(client, incident_id, "investigating").status_code == 200
    assert client.post(f"/api/incidents/{incident_id}/resolve").status_code == 200
    assert client.post(f"/api/incidents/{incident_id}/resolve").status_code == 409
