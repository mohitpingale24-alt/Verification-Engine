"""Local evidence feeds freeze durable review jobs without making cloud calls."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
import time

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import func, select

from backend.app import main, worker as worker_module
from backend.app.database import Analysis, EvidenceReview, Inventory, Job
from backend.app.main import create_app
from backend.app.worker import Worker
from backend.tests.test_application import sign_in, workspace
from backend.tests.test_certificate_application import saved_assessment


def _snapshot(client, saved):
    return client.get(f"/api/inventories/{saved['snapshot_id']}").json()["payload"]


def _clock(monkeypatch, original, offset=0):
    instant = datetime.fromisoformat(original["collected_at"].replace("Z", "+00:00"))
    instant = instant.astimezone(timezone.utc) + timedelta(seconds=offset)
    monkeypatch.setattr(worker_module, "evidence_monitor_time", lambda: instant)
    monkeypatch.setattr(main, "evidence_review_time", lambda: instant)
    return instant


def _source(client, snapshot, **changes):
    response = client.post("/api/evidence-sources", json={
        "name": "Explicit generated local evidence feed", "account_id": snapshot["account_id"],
        "regions": snapshot["regions"], **changes})
    assert response.status_code == 201, response.text
    return response.json()


def _submit(client, source, inventory_id, key="generated-local-submission"):
    return client.post(f"/api/evidence-sources/{source['id']}/submissions", json={
        "inventory_id": inventory_id, "idempotency_key": key})


def _monitor(client, saved, source, **changes):
    response = client.post(f"/api/analyses/{saved['id']}/evidence-monitors", json={
        "source_id": source["id"], "interval_seconds": 10,
        "max_snapshot_age_seconds": 60, "enabled": True, **changes})
    assert response.status_code == 201, response.text
    return response.json()


def _edit(client, monitor, **changes):
    body = {key: monitor[key] for key in ("interval_seconds", "max_snapshot_age_seconds", "enabled")}
    return client.put(f"/api/evidence-monitors/{monitor['id']}",
                      json={**body, **changes}, headers={"If-Match": str(monitor["revision"])})


def _runs(client, monitor):
    response = client.get(f"/api/evidence-monitors/{monitor['id']}/runs")
    assert response.status_code == 200, response.text
    return response.json()["items"]


def _queue(app, instant):
    from backend.app.evidence_monitoring import queue_due_monitors
    return queue_due_monitors(app.state.session_factory, now=instant.timestamp())


def _import(client, snapshot):
    response = client.post("/api/inventories/import", json={
        "name": "Explicit generated comparison", "payload": snapshot})
    assert response.status_code == 201, response.text
    return response.json()["id"]


def _job(client, identity):
    return client.get(f"/api/jobs/{identity}").json()


def _review_count(app):
    with app.state.session_factory() as db:
        return db.scalar(select(func.count()).select_from(EvidenceReview))


def _pages(client, path):
    response = client.get(path, params={"limit": 1})
    assert response.status_code == 200, response.text
    page, items = response.json(), []
    cursor = page["next_cursor"]
    while True:
        items.extend(page["items"])
        if not page["next_cursor"]:
            assert page["has_more"] is False
            return items, cursor
        response = client.get(path, params={"limit": 1, "cursor": page["next_cursor"]})
        assert response.status_code == 200, response.text
        page = response.json()


def test_source_submissions_are_explicit_idempotent_scoped_and_durable(workspace):
    client, app, settings = workspace
    sign_in(client)
    from backend.tests.test_application import import_and_contract
    imported, _, _ = import_and_contract(client)
    original = imported["payload"]
    source = _source(client, original)
    assert source["latest_sequence"] == 0
    first_response = _submit(client, source, imported["id"])
    assert first_response.status_code == 201, first_response.text
    first = first_response.json()
    assert first["sequence"] == 1 and first["replayed"] is False
    assert first["inventory_id"] == imported["id"] and first["source_id"] == source["id"]
    duplicate = _submit(client, source, imported["id"])
    assert duplicate.status_code in {200, 201}, duplicate.text
    assert duplicate.json() == {**first, "replayed": True}
    comparison_id = _import(client, original)
    assert _submit(client, source, comparison_id).status_code == 409
    second_response = _submit(client, source, comparison_id, "second-explicit-submission")
    assert second_response.status_code == 201, second_response.text
    second = second_response.json()
    assert second["sequence"] == 2
    replay_old = _submit(client, source, imported["id"])
    assert replay_old.json() == {**first, "replayed": True}
    assert _submit(client, source, "missing", "third-key").status_code == 404
    for field, replacement in (("account_id", "another-account"), ("regions", ["another-region"])):
        changed = deepcopy(original)
        changed[field] = replacement
        wrong_id = _import(client, changed)
        assert _submit(client, source, wrong_id, "wrong-" + field).status_code in {409, 422}
    listed, _ = _pages(client, f"/api/evidence-sources/{source['id']}/submissions")
    assert {item["id"] for item in listed} == {first["id"], second["id"]}
    sources = client.get("/api/evidence-sources").json()["items"]
    assert len(sources) == 1 and sources[0]["latest_sequence"] == 2
    assert client.delete(f"/api/inventories/{comparison_id}").status_code == 409
    with TestClient(create_app(settings, worker_enabled=False)) as restarted:
        restarted.cookies.update(client.cookies)
        assert restarted.get("/api/evidence-sources").json()["items"] == sources
        assert restarted.get(f"/api/evidence-sources/{source['id']}/submissions").json()["items"] == listed


def test_monitor_job_replays_real_certificate_and_exports_complete_frozen_facts(workspace, monkeypatch):
    saved = saved_assessment(workspace)
    client, app, settings = workspace
    original = _snapshot(client, saved)
    checked = _clock(monkeypatch, original)
    source = _source(client, original)
    submission = _submit(client, source, saved["snapshot_id"]).json()
    monitor = _monitor(client, saved, source)
    assert Worker(app.state.session_factory, settings).run_once() is True
    run, = _runs(client, monitor)
    job = _job(client, run["job_id"])
    assert job["kind"] == "evidence_review" and job["status"] == "succeeded"
    assert run["submission_id"] == submission["id"] and run["review_id"] == job["result_id"]
    assert run["monitor_revision"] == monitor["revision"]
    assert run["review_status"] == "evidence_matches"
    listing = client.get(f"/api/analyses/{saved['id']}/evidence-reviews").json()["items"]
    review, = listing
    assert review["id"] == run["review_id"] and review["status"] == "evidence_matches"
    assert review["report"]["independent_verification"]["status"] == "verified"
    assert datetime.fromisoformat(review["checked_at"]) == checked
    exported = client.get(f"/api/analyses/{saved['id']}/evidence-reviews/{review['id']}/export").json()
    expected = exported["expected_inputs"]
    assert expected["comparison_snapshot"] == original
    assert expected["current_contract"] == saved["contract_snapshot"]
    assert expected["current_contract_version"] == saved["contract_version"]
    assert expected["max_snapshot_age_seconds"] == 60
    unhashed = {key: value for key, value in exported.items() if key != "report_sha256"}
    assert exported["report_sha256"] == hashlib.sha256(json.dumps(unhashed, sort_keys=True).encode()).hexdigest()
    assert client.get(f"/api/analyses/{saved['id']}").json() == saved
    with app.state.session_factory() as db:
        assert db.get(Analysis, saved["id"]).result == saved["result"]
    for flag in ("live_cloud_verified", "provider_conformance_verified", "certificate_authenticity_verified"):
        assert review["report"]["independent_verification"][flag] is False


def test_queue_freezes_head_contract_revision_and_age_policy_before_later_changes(workspace, monkeypatch):
    saved = saved_assessment(workspace)
    client, app, settings = workspace
    original = _snapshot(client, saved)
    instant = _clock(monkeypatch, original)
    source = _source(client, original)
    first = _submit(client, source, saved["snapshot_id"]).json()
    monitor = _monitor(client, saved, source)
    _queue(app, instant)
    queued_run, = _runs(client, monitor)
    changed = deepcopy(original)
    changed["principals"][0]["coverage"]["identity_policies_complete"] = False
    comparison_id = _import(client, changed)
    _submit(client, source, comparison_id, "later-head")
    contract = deepcopy(saved["contract_snapshot"])
    contract["name"] += " changed after queue"
    update = client.put(f"/api/contracts/{saved['contract_id']}", json=contract,
                        headers={"If-Match": str(saved["contract_version"])})
    assert update.status_code == 200, update.text
    paused = _edit(client, monitor, enabled=False, max_snapshot_age_seconds=1)
    assert paused.status_code == 200, paused.text
    _clock(monkeypatch, original, 1)
    assert Worker(app.state.session_factory, settings).run_once()
    run, = _runs(client, monitor)
    assert run["id"] == queued_run["id"] and run["submission_id"] == first["id"]
    review_id = run["review_id"]
    exported = client.get(f"/api/analyses/{saved['id']}/evidence-reviews/{review_id}/export").json()
    assert exported["status"] == "evidence_matches"
    assert exported["comparison_snapshot_id"] == saved["snapshot_id"]
    expected = exported["expected_inputs"]
    assert expected["comparison_snapshot"] == original
    assert expected["current_contract"] == saved["contract_snapshot"]
    assert expected["current_contract_version"] == saved["contract_version"]
    assert expected["max_snapshot_age_seconds"] == 60
    assert run["monitor_revision"] == 1
    assert len(_runs(client, monitor)) == 1


@pytest.mark.parametrize("change,offset,expected", [
    ("exact", 9, "reanalysis_required"), ("old", 2, "reanalysis_required"),
    ("future", 0, "unknown"), ("coverage", 0, "reanalysis_required"),
    ("new_time", 1, "reanalysis_required")])
def test_monitors_preserve_original_clock_and_reject_changed_or_stale_facts(
        workspace, monkeypatch, change, offset, expected):
    saved = saved_assessment(workspace)
    client, app, settings = workspace
    original = _snapshot(client, saved)
    instant = _clock(monkeypatch, original, offset)
    comparison = deepcopy(original)
    if change == "future":
        comparison["collected_at"] = (instant + timedelta(seconds=1)).isoformat()
    elif change == "coverage":
        comparison["gaps"].append({"service": "iam", "operation": "ListRolePolicies",
                                   "message": "Explicit generated coverage gap"})
    elif change == "new_time":
        comparison["collected_at"] = instant.isoformat()
    comparison_id = saved["snapshot_id"] if comparison == original else _import(client, comparison)
    source = _source(client, original)
    _submit(client, source, comparison_id)
    monitor = _monitor(client, saved, source, max_snapshot_age_seconds=1 if change == "old" else 60)
    assert Worker(app.state.session_factory, settings).run_once()
    run, = _runs(client, monitor)
    assert run["review_status"] == expected
    review = client.get(f"/api/analyses/{saved['id']}/evidence-reviews").json()["items"][0]
    assert review["report"]["independent_verification"]["status"] == "verified"
    assert client.get(f"/api/analyses/{saved['id']}").json() == saved


def test_empty_source_waits_without_inventing_a_review_and_paused_monitor_stays_idle(workspace, monkeypatch):
    saved = saved_assessment(workspace)
    client, app, settings = workspace
    original = _snapshot(client, saved)
    instant = _clock(monkeypatch, original)
    source = _source(client, original)
    monitor = _monitor(client, saved, source)
    _queue(app, instant)
    assert _runs(client, monitor) == [] and _review_count(app) == 0
    _submit(client, source, saved["snapshot_id"])
    _queue(app, instant + timedelta(seconds=1))
    assert _runs(client, monitor) == []
    _clock(monkeypatch, original, 10)
    assert Worker(app.state.session_factory, settings).run_once()
    assert len(_runs(client, monitor)) == 1
    latest = client.get(f"/api/analyses/{saved['id']}/evidence-monitors").json()["items"][0]
    paused = _edit(client, latest, enabled=False)
    assert paused.status_code == 200, paused.text
    _queue(app, instant + timedelta(seconds=1_000))
    assert len(_runs(client, monitor)) == 1


def test_scheduler_reserves_one_active_job_and_coalesces_missed_intervals(workspace, monkeypatch):
    saved = saved_assessment(workspace)
    client, app, settings = workspace
    original = _snapshot(client, saved)
    instant = _clock(monkeypatch, original)
    source = _source(client, original)
    _submit(client, source, saved["snapshot_id"])
    monitor = _monitor(client, saved, source)
    with ThreadPoolExecutor(max_workers=2) as threads:
        results = [future.result() for future in [threads.submit(_queue, app, instant) for _ in range(2)]]
    assert sum(len(queued) for queued in results) == 1
    run, = _runs(client, monitor)
    assert _job(client, run["job_id"])["status"] == "queued"
    _queue(app, instant + timedelta(seconds=1_000))
    assert len(_runs(client, monitor)) == 1
    assert Worker(app.state.session_factory, settings).run_once()
    _queue(app, instant + timedelta(seconds=1_000))
    assert len(_runs(client, monitor)) == 2
    _queue(app, instant + timedelta(seconds=1_001))
    assert len(_runs(client, monitor)) == 2
    with app.state.session_factory() as db:
        jobs = db.scalars(select(Job).where(Job.kind == "evidence_review")).all()
        assert len(jobs) == 2 and sum(job.status in {"queued", "running"} for job in jobs) == 1


@pytest.mark.parametrize("failure", ["queued_cancel", "running_cancel", "lost_ownership", "expired_lease"])
def test_cancelled_interrupted_or_unowned_jobs_cannot_persist_partial_reviews(
        workspace, monkeypatch, failure):
    saved = saved_assessment(workspace)
    client, app, settings = workspace
    original = _snapshot(client, saved)
    instant = _clock(monkeypatch, original)
    source = _source(client, original)
    _submit(client, source, saved["snapshot_id"])
    monitor = _monitor(client, saved, source)
    _queue(app, instant)
    run, = _runs(client, monitor)
    identity = run["job_id"]
    worker = Worker(app.state.session_factory, settings)
    if failure == "queued_cancel":
        assert client.post(f"/api/jobs/{identity}/cancel").status_code == 200
        _queue(app, instant + timedelta(seconds=1))
    elif failure == "expired_lease":
        assert worker.claim() == identity
        with app.state.session_factory() as db:
            job = db.get(Job, identity)
            job.lease_until = time.time() - 1
            db.commit()
        assert Worker(app.state.session_factory, settings).claim() is None
        _queue(app, instant + timedelta(seconds=1))
    else:
        from backend.app import evidence_monitoring
        real = evidence_monitoring.qualify_evidence

        def interfere(*args, **kwargs):
            report = real(*args, **kwargs)
            if failure == "running_cancel":
                assert client.post(f"/api/jobs/{identity}/cancel").status_code == 200
            else:
                with app.state.session_factory() as db:
                    job = db.get(Job, identity)
                    job.worker_id = "explicit-different-worker"
                    db.commit()
            return report

        monkeypatch.setattr(evidence_monitoring, "qualify_evidence", interfere)
        assert worker.run_once()
    assert _review_count(app) == 0
    current, = _runs(client, monitor)
    assert current["review_id"] is None
    assert _job(client, identity)["result_id"] is None
    assert client.get(f"/api/analyses/{saved['id']}").json() == saved


def test_monitor_updates_require_current_revision_and_do_not_change_bound_subject(workspace, monkeypatch):
    saved = saved_assessment(workspace)
    client, _, _ = workspace
    original = _snapshot(client, saved)
    _clock(monkeypatch, original)
    source = _source(client, original)
    monitor = _monitor(client, saved, source, enabled=False)
    path = f"/api/evidence-monitors/{monitor['id']}"
    body = {"interval_seconds": 20, "max_snapshot_age_seconds": 30, "enabled": True}
    assert client.put(path, json=body).status_code in {400, 409, 428}
    assert client.put(path, json=body, headers={"If-Match": "bad"}).status_code == 400
    changed = client.put(path, json=body, headers={"If-Match": "1"})
    assert changed.status_code == 200, changed.text
    assert changed.json()["revision"] == 2
    assert client.put(path, json=body, headers={"If-Match": "1"}).status_code == 409
    for forbidden in ("source_id", "analysis_id", "next_due_at", "active_job_id", "revision"):
        response = client.put(path, json={**body, forbidden: "forged"}, headers={"If-Match": "2"})
        assert response.status_code == 422, response.text


def test_monitor_scope_and_certificate_are_checked_before_creation(workspace, monkeypatch):
    saved = saved_assessment(workspace, certificate=False)
    client, _, _ = workspace
    original = _snapshot(client, saved)
    _clock(monkeypatch, original)
    source = _source(client, original)
    body = {"source_id": source["id"], "interval_seconds": 10,
            "max_snapshot_age_seconds": 60, "enabled": True}
    path = f"/api/analyses/{saved['id']}/evidence-monitors"
    assert client.post(path, json=body).status_code == 409
    assert client.post("/api/analyses/missing/evidence-monitors", json=body).status_code == 404
    assert client.get(path).json()["items"] == []


def test_monitor_with_valid_certificate_rejects_wrong_account_or_region_source(workspace, monkeypatch):
    saved = saved_assessment(workspace)
    client, _, _ = workspace
    original = _snapshot(client, saved)
    _clock(monkeypatch, original)
    for changes in ({"account_id": "another-account"}, {"regions": ["another-region"]}):
        source = _source(client, original, **changes)
        response = client.post(f"/api/analyses/{saved['id']}/evidence-monitors", json={
            "source_id": source["id"], "interval_seconds": 10,
            "max_snapshot_age_seconds": 60, "enabled": True})
        assert response.status_code == 409, response.text
    assert client.get(f"/api/analyses/{saved['id']}/evidence-monitors").json()["items"] == []


@pytest.mark.parametrize("field,replacement", [
    ("account_id", "another-account"), ("regions", ["another-region"])])
def test_monitor_scope_checks_original_payload_as_well_as_inventory_columns(
        workspace, monkeypatch, field, replacement):
    saved = saved_assessment(workspace)
    client, app, _ = workspace
    original = _snapshot(client, saved)
    _clock(monkeypatch, original)
    source = _source(client, original)
    # Simulate inconsistent stored evidence. Matching index columns must not
    # conceal a different account or region in the complete evidence payload.
    with app.state.session_factory() as db:
        inventory = db.get(Inventory, saved["snapshot_id"])
        changed = deepcopy(inventory.payload)
        changed[field] = replacement
        inventory.payload = changed
        assert inventory.account_id == original["account_id"]
        assert inventory.regions == original["regions"]
        db.commit()
    response = client.post(f"/api/analyses/{saved['id']}/evidence-monitors", json={
        "source_id": source["id"], "interval_seconds": 10,
        "max_snapshot_age_seconds": 60, "enabled": True})
    assert response.status_code == 409, response.text
    assert client.get(f"/api/analyses/{saved['id']}/evidence-monitors").json()["items"] == []
    assert _review_count(app) == 0


def test_monitor_revision_rejects_oversized_non_ascii_or_out_of_range_numbers(workspace, monkeypatch):
    saved = saved_assessment(workspace)
    client, _, _ = workspace
    original = _snapshot(client, saved)
    _clock(monkeypatch, original)
    source = _source(client, original)
    monitor = _monitor(client, saved, source, enabled=False)
    path = f"/api/evidence-monitors/{monitor['id']}"
    body = {"interval_seconds": 20, "max_snapshot_age_seconds": 30, "enabled": True}
    # Superscript two is a digit according to str.isdigit(), but int() cannot
    # parse it. Raw Latin-1 headers exercise the actual HTTP boundary.
    for invalid in (b"9" * 5_000, b"9223372036854775807", b"9223372036854775808",
                    b"0", b'""', b"\xb2"):
        response = client.put(path, json=body, headers={b"If-Match": invalid})
        assert response.status_code == 400, response.text
    current, = client.get(f"/api/analyses/{saved['id']}/evidence-monitors").json()["items"]
    assert current == monitor
    assert _runs(client, monitor) == []


def test_queue_wait_does_not_reset_original_deadline_or_report_checked_at(workspace, monkeypatch):
    saved = saved_assessment(workspace)
    client, app, settings = workspace
    original = _snapshot(client, saved)
    queued_at = _clock(monkeypatch, original)
    source = _source(client, original)
    _submit(client, source, saved["snapshot_id"])
    monitor = _monitor(client, saved, source)
    assert len(_queue(app, queued_at)) == 1
    executed_at = _clock(monkeypatch, original, 9)
    assert Worker(app.state.session_factory, settings).run_once()
    run, = _runs(client, monitor)
    assert run["review_status"] == "reanalysis_required"
    review = client.get(f"/api/analyses/{saved['id']}/evidence-reviews").json()["items"][0]
    assert datetime.fromisoformat(review["checked_at"]) == executed_at
    assert review["report"]["original_timing"]["original_window_elapsed"] is True
    assert review["report"]["independent_verification"]["status"] == "verified"


def test_complete_but_unsupported_certificate_cannot_become_qualified_through_monitor(workspace, monkeypatch):
    saved = saved_assessment(workspace, validation_context={"aws:SecureTransport": "true"})
    client, app, settings = workspace
    original = _snapshot(client, saved)
    _clock(monkeypatch, original)
    source = _source(client, original)
    _submit(client, source, saved["snapshot_id"])
    monitor = _monitor(client, saved, source)
    assert Worker(app.state.session_factory, settings).run_once()
    run, = _runs(client, monitor)
    assert run["review_status"] == "unknown"
    review = client.get(f"/api/analyses/{saved['id']}/evidence-reviews").json()["items"][0]
    assert review["report"]["independent_verification"]["status"] == "unsupported"
    assert client.get(f"/api/analyses/{saved['id']}").json() == saved


def test_sources_and_submissions_require_explicit_inputs_and_reject_claimed_server_facts(workspace):
    client, _, _ = workspace
    sign_in(client)
    from backend.tests.test_application import import_and_contract
    imported, _, _ = import_and_contract(client)
    snapshot = imported["payload"]
    source_body = {"name": "Explicit generated feed", "account_id": snapshot["account_id"],
                   "regions": snapshot["regions"]}
    for omitted in source_body:
        assert client.post("/api/evidence-sources", json={
            key: value for key, value in source_body.items() if key != omitted}).status_code == 422
    for regions in ([], [""], ["same-region", "same-region"]):
        assert client.post("/api/evidence-sources", json={**source_body, "regions": regions}).status_code == 422
    for key in ("latest_sequence", "created_at", "verified", "credentials"):
        assert client.post("/api/evidence-sources", json={**source_body, key: "forged"}).status_code == 422
    source = _source(client, snapshot)
    path = f"/api/evidence-sources/{source['id']}/submissions"
    body = {"inventory_id": imported["id"], "idempotency_key": "explicit-key"}
    for omitted in body:
        assert client.post(path, json={key: value for key, value in body.items() if key != omitted}).status_code == 422
    for invalid in ("", " ", "has spaces", "x" * 129):
        assert client.post(path, json={**body, "idempotency_key": invalid}).status_code == 422
    for key in ("sequence", "payload_sha256", "collected_at", "payload", "verified"):
        assert client.post(path, json={**body, key: "forged"}).status_code == 422
    assert client.get(path).json()["items"] == []


def test_monitor_requires_every_policy_field_and_rejects_client_clock_facts_or_results(workspace, monkeypatch):
    saved = saved_assessment(workspace)
    client, _, _ = workspace
    original = _snapshot(client, saved)
    _clock(monkeypatch, original)
    source = _source(client, original)
    path = f"/api/analyses/{saved['id']}/evidence-monitors"
    body = {"source_id": source["id"], "interval_seconds": 10,
            "max_snapshot_age_seconds": 60, "enabled": True}
    for omitted in body:
        assert client.post(path, json={key: value for key, value in body.items() if key != omitted}).status_code == 422
    for key in ("checked_at", "next_due_at", "analysis_id", "facts", "certificate", "report", "status", "revision"):
        assert client.post(path, json={**body, key: "forged"}).status_code == 422
    assert client.get(path).json()["items"] == []


@pytest.mark.parametrize("field,value", [
    ("interval_seconds", True), ("interval_seconds", 9), ("interval_seconds", "10"),
    ("interval_seconds", 31_536_001), ("max_snapshot_age_seconds", 0),
    ("max_snapshot_age_seconds", 1.0), ("max_snapshot_age_seconds", 31_536_001),
    ("enabled", "true"), ("enabled", 1)])
def test_monitor_policy_fields_are_explicit_strict_and_bounded(workspace, monkeypatch, field, value):
    saved = saved_assessment(workspace)
    client, _, _ = workspace
    original = _snapshot(client, saved)
    _clock(monkeypatch, original)
    source = _source(client, original)
    body = {"source_id": source["id"], "interval_seconds": 10,
            "max_snapshot_age_seconds": 60, "enabled": True}
    body[field] = value
    assert client.post(f"/api/analyses/{saved['id']}/evidence-monitors", json=body).status_code == 422


def test_source_and_monitor_routes_authenticate_and_protect_writes(workspace, monkeypatch):
    client, _, _ = workspace
    get_paths = ("/api/evidence-sources", "/api/evidence-sources/missing/submissions",
                 "/api/analyses/missing/evidence-monitors", "/api/evidence-monitors/missing/runs")
    for path in get_paths:
        assert client.get(path).status_code == 401
    saved = saved_assessment(workspace)
    original = _snapshot(client, saved)
    _clock(monkeypatch, original)
    source = _source(client, original)
    monitor = _monitor(client, saved, source)
    token = client.headers.pop("X-CSRF-Token")
    assert _submit(client, source, saved["snapshot_id"]).status_code == 403
    assert _edit(client, monitor, enabled=False).status_code == 403
    assert client.post("/api/evidence-sources", json={
        "name": "Generated", "account_id": original["account_id"], "regions": original["regions"]}).status_code == 403
    client.headers["X-CSRF-Token"] = token
    for path in get_paths[1:]:
        assert client.get(path).status_code == 404


def test_source_submission_and_monitor_history_cursors_are_complete_and_scoped(workspace, monkeypatch):
    saved = saved_assessment(workspace)
    client, app, settings = workspace
    original = _snapshot(client, saved)
    instant = _clock(monkeypatch, original)
    sources = [_source(client, original, name=f"Explicit generated feed {index}") for index in range(3)]
    all_sources, source_cursor = _pages(client, "/api/evidence-sources")
    assert {item["id"] for item in all_sources} == {item["id"] for item in sources}
    source = sources[0]
    submitted = [_submit(client, source, saved["snapshot_id"], f"explicit-{index}").json() for index in range(3)]
    path = f"/api/evidence-sources/{source['id']}/submissions"
    all_submissions, submission_cursor = _pages(client, path)
    assert {item["id"] for item in all_submissions} == {item["id"] for item in submitted}
    assert client.get(f"/api/evidence-sources/{sources[1]['id']}/submissions", params={"cursor": submission_cursor}).status_code == 422
    monitors = [_monitor(client, saved, source, enabled=index == 0) for index in range(3)]
    path = f"/api/analyses/{saved['id']}/evidence-monitors"
    all_monitors, monitor_cursor = _pages(client, path)
    assert {item["id"] for item in all_monitors} == {item["id"] for item in monitors}
    for offset in (0, 10, 20):
        _clock(monkeypatch, original, offset)
        assert Worker(app.state.session_factory, settings).run_once()
    path = f"/api/evidence-monitors/{monitors[0]['id']}/runs"
    all_runs, run_cursor = _pages(client, path)
    assert len(all_runs) == 3 and len({item["job_id"] for item in all_runs}) == 3
    assert client.get(f"/api/evidence-monitors/{monitors[1]['id']}/runs", params={"cursor": run_cursor}).status_code == 422
    for path in ("/api/evidence-sources", f"/api/evidence-sources/{source['id']}/submissions",
                 f"/api/analyses/{saved['id']}/evidence-monitors", f"/api/evidence-monitors/{monitors[0]['id']}/runs"):
        for params in ({"limit": 0}, {"limit": 501}, {"cursor": "invalid-cursor"}):
            assert client.get(path, params=params).status_code == 422
