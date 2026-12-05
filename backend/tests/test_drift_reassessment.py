import json

import pytest

from backend.app.data_collection import sbom as sbom_module
from backend.tests.test_data_collection import drain, make_source, sign_in, sync_and_drain, workspace
from backend.tests.test_engine import configuration


@pytest.fixture(autouse=True)
def _pin_osv_branch(monkeypatch):
    """F2: pin the OSV branch — a present grype/trivy/pip-audit must not
    hijack stubbed OSV scans (detect_scanner prefers a real scanner)."""
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))


# Drift-test update (Addendum 234, ruling B): the test was written against
# the pre-merge drift-recheck mechanism ("rechecks" list on the run
# summary, evidence_changed on the analysis). That mechanism exists
# nowhere in the qualified build — the qualified design, verified end
# to end in E08 (Addendum 221), is: a sync that changes an inventory
# flags the affected analysis stale (run summary reassessment_needed +
# contract_ids; the analysis row gains the stale flag and is otherwise
# untouched), and a reassess queues a fresh assessment that supersedes
# the original via a SUPERSEDES edge. The test's intent — a fresh
# assessment is created, the original is unchanged — is satisfied by
# that flow. The stale_reason string below is the default message from
# _mark_flagged_analyses_stale (service.py).
STALE_REASON = (
    "A resource in the assessed snapshot changed after this assessment; "
    "reassess before relying on this result."
)


def test_changed_inventory_creates_new_assessment_without_changing_original(workspace):
    client, app, _, directory = workspace
    sign_in(client)
    payload, contract = configuration()
    for resource in payload["resources"]:
        resource.setdefault("name", resource["id"].rsplit("/", 1)[-1])
    for principal in payload["principals"]:
        principal.setdefault("name", principal["arn"].rsplit("/", 1)[-1])
    path = directory / "inventory.json"
    path.write_text(json.dumps(payload))
    source = make_source(client, "cloud_import", "Captured inventory", path=str(path))
    initial = sync_and_drain(client, app, source["id"])
    contract["snapshot_id"] = initial["inventory_id"]
    saved = client.post("/api/contracts", json=contract)
    saved.raise_for_status()
    contract_id = saved.json()["id"]
    job = client.post("/api/jobs/recoverability", json={"contract_id": contract_id, "bounds":{"attack_depth":1}})
    job.raise_for_status()
    drain(app)
    original = client.get("/api/jobs/"+job.json()["id"]).json()["result_id"]
    before = client.get("/api/analyses/"+original).json()
    assert before["summary"].get("reassessment_needed") is not True

    # The change: one tag on the first resource, then a re-sync.
    payload["resources"][0]["tags"] = {"collection": "updated"}
    path.write_text(json.dumps(payload))
    changed = sync_and_drain(client, app, source["id"])

    # (1) The run summary flags the affected contract — and nothing else.
    assert changed["summary"]["reassessment_needed"] is True
    assert changed["summary"]["contract_ids"] == [contract_id]

    # (2) The original analysis is flagged stale and otherwise unchanged:
    # same snapshot, same status, same result, same summary plus exactly
    # the three stale keys, stamped with the run that detected the drift.
    after = client.get("/api/analyses/"+original).json()
    assert after["snapshot_id"] == before["snapshot_id"] == initial["inventory_id"]
    assert after["status"] == before["status"]
    assert after["result"] == before["result"]
    assert after["summary"]["reassessment_needed"] is True
    assert after["summary"]["stale_as_of_run_id"] == changed["id"]
    assert after["summary"]["stale_reason"] == STALE_REASON
    assert {k: v for k, v in after["summary"].items()
            if k not in ("reassessment_needed", "stale_as_of_run_id", "stale_reason")} == {
        k: v for k, v in before["summary"].items()}

    # (3) A reassess queues a fresh assessment that supersedes the
    # original. The fresh assessment is a fresh computation on the
    # contract's snapshot (the contract still points at the initial
    # inventory — a sync never re-points it), and the supersession is
    # the SUPERSEDES edge fresh -> original, not a rewrite of the
    # original row: the original stays flagged, retained, unchanged.
    reassess = client.post(f"/api/analyses/{original}/reassess")
    assert reassess.status_code == 202, reassess.text
    assert reassess.json()["kind"] == "analysis"
    drain(app)
    reassessed = client.get("/api/jobs/"+reassess.json()["id"]).json()
    assert reassessed["status"] == "succeeded", reassessed
    replacement = reassessed["result_id"]
    assert replacement != original
    fresh = client.get("/api/analyses/"+replacement).json()
    assert fresh["snapshot_id"] == initial["inventory_id"]
    assert fresh["summary"].get("reassessment_needed") is not True
    edges = client.get("/api/relationships?limit=500").json()["items"]
    assert any(
        edge["rel_type"] == "SUPERSEDES"
        and edge["source"] == {"type": "ANALYSIS", "id": replacement}
        and edge["target"] == {"type": "ANALYSIS", "id": original}
        and edge["status"] == "active"
        for edge in edges
    ), edges
    assert client.get("/api/analyses/"+original).json()["summary"]["reassessment_needed"] is True

    # (4) Dedupe, as the qualified design provides it for this scenario:
    # a second sync with no new changes flags nothing new and queues
    # nothing — the run summary carries reassessment_needed False and
    # an empty contract list. (The per-triple + 0016 dedupe covers the
    # advisory "reassessment"-kind jobs only; the manual reassess route
    # is an explicit operator action and is not deduped — a second
    # reassess POST queues a second fresh assessment. That is recorded,
    # not asserted here.)
    again = sync_and_drain(client, app, source["id"])
    assert again["summary"]["reassessment_needed"] is False
    assert again["summary"]["contract_ids"] == []
