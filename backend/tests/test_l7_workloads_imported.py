"""L7 (Phase 6 verdict §4) — GET /api/workloads surfaces imported inventories.

The old endpoint read only CollectedResource rows, so an imported
inventory (which never creates them) returned 0 workloads. The endpoint
now also lists workload-kind resources from imported inventories'
payloads, with provenance marked ("imported_inventory" + inventory_id).
Nothing is fabricated: only resources the inventory actually contains.
A contract created against the imported snapshot links via its PROTECTS
edge, so contract_ids resolve for imported workloads too; and a workload
already represented by a collected row is listed once, from that row.
"""
from backend.tests.gate_helpers import sign_in, workspace
from backend.tests.test_engine import configuration


def test_l7_workloads_include_imported_inventory(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    snapshot, contract = configuration()
    for resource in snapshot["resources"]:
        resource["name"] = resource["id"].rsplit("/", 1)[-1]
    for principal in snapshot["principals"]:
        principal["name"] = principal["arn"].rsplit("/", 1)[-1]
    assert client.get("/api/workloads").json()["items"] == []
    imported = client.post("/api/inventories/import",
                           json={"name": "L7 import", "payload": snapshot})
    assert imported.status_code == 201, imported.text
    contract["snapshot_id"] = imported.json()["id"]
    created = client.post("/api/contracts", json=contract)
    assert created.status_code == 201, created.text

    workloads = client.get("/api/workloads").json()["items"]
    assert len(workloads) == 1, workloads
    workload = workloads[0]
    assert workload["kind"] == "ebs_volume"
    assert workload["external_id"] == contract["workload_id"]
    assert workload["provenance"] == "imported_inventory"
    assert workload["inventory_id"] == imported.json()["id"]
    assert workload["contract_ids"] == [created.json()["id"]]
    assert workload["canonical_id"] == "local://ebs_volume/" + contract["workload_id"]


def test_l7_workloads_dedupe_collected_and_imported(workspace):
    """A workload present both as a collected row and in an imported
    inventory is listed once, from the collected row."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    snapshot, contract = configuration()
    for resource in snapshot["resources"]:
        resource["name"] = resource["id"].rsplit("/", 1)[-1]
    for principal in snapshot["principals"]:
        principal["name"] = principal["arn"].rsplit("/", 1)[-1]
    imported = client.post("/api/inventories/import",
                           json={"name": "L7 import", "payload": snapshot})
    assert imported.status_code == 201, imported.text
    # A collected row for the same canonical workload.
    import uuid
    from sqlalchemy import select
    from backend.app.database import CollectedResource, DataSource, User
    with app.state.session_factory() as db:
        user = db.scalars(select(User)).first()
        source = DataSource(name="s", kind="local_directory",
                            config={"path": "/tmp"}, created_by=user.id)
        db.add(source)
        db.flush()
        db.add(CollectedResource(id=str(uuid.uuid4()), source_id=source.id,
                                 kind="ebs_volume",
                                 external_id=contract["workload_id"],
                                 name="vol-001", content_sha256="a" * 64,
                                 details={}))
        db.commit()
    workloads = client.get("/api/workloads").json()["items"]
    assert len(workloads) == 1, workloads
    assert workloads[0]["provenance"] == "collected_resource"
    assert workloads[0]["canonical_id"] == "local://ebs_volume/" + contract["workload_id"]
