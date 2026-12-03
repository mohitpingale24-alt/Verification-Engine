import json

from backend.tests.test_data_collection import drain, make_source, sign_in, sync_and_drain, workspace
from backend.tests.test_engine import configuration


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
    job = client.post("/api/jobs/recoverability", json={"contract_id": saved.json()["id"], "bounds":{"attack_depth":1}})
    job.raise_for_status()
    drain(app)
    original = client.get("/api/jobs/"+job.json()["id"]).json()["result_id"]
    payload["resources"][0]["tags"] = {"collection": "updated"}
    path.write_text(json.dumps(payload))
    changed = sync_and_drain(client, app, source["id"])
    check, = changed["summary"]["rechecks"]
    assert client.get("/api/analyses/"+original).json()["evidence_changed"]["collection_id"] == changed["id"]
    assert check["previous_assessment_id"] == original
    replacement = client.get("/api/jobs/"+check["job_id"]).json()
    assert replacement["status"] == "succeeded", replacement
    assert client.get("/api/analyses/"+replacement["result_id"]).json()["snapshot_id"] == changed["inventory_id"]
    assert client.get("/api/analyses/"+original).json()["snapshot_id"] == initial["inventory_id"]
    assert sync_and_drain(client, app, source["id"])["summary"]["rechecks"] == []
