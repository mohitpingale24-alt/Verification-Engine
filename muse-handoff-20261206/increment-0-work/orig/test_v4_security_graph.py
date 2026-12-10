from sqlalchemy import select

from backend.app import security_graph
from backend.app.database import DomainRelationship
from backend.tests.gate_helpers import make_source, sign_in, sync_and_drain, workspace


def test_security_graph_projects_genuine_collection_evidence(workspace, monkeypatch):
    client, app, _, directory = workspace
    assert client.get("/api/v4/inventories/unknown/security-graph").status_code == 401
    sign_in(client)
    assert client.get("/api/v4/inventories/unknown/security-graph").status_code == 404

    root = directory / "project"
    root.mkdir()
    (root / "workload.txt").write_text("Disposable workload observation")
    source = make_source(client, "local_directory", "Graph qualification", path=str(root))
    collected = sync_and_drain(client, app, source["id"])
    assert collected["status"] == "succeeded", collected
    inventory_id = collected["inventory_id"]
    endpoint = f"/api/v4/inventories/{inventory_id}/security-graph"
    response = client.get(endpoint)
    assert response.status_code == 200, response.text
    graph = response.json()

    assert graph["scope"] == "saved_inventory_evidence"
    assert graph["inventory"]["id"] == inventory_id
    assert graph["inventory"]["collected_at"]
    nodes = {(item["type"], item["id"]) for item in graph["nodes"]}
    assert {item["kind"] for item in graph["nodes"]} == {"local_directory", "local_file"}
    assert graph["edges"]
    for edge in graph["edges"]:
        for endpoint_name in ("source", "target"):
            ref = edge[endpoint_name]
            assert (ref["type"], ref["id"]) in nodes
        assert edge["provenance"]["evidence_id"] == inventory_id
        assert edge["provenance"]["classification"] == "derived_relationship"
        assert edge["freshness"] == "fresh"

    edge_id = graph["edges"][0]["id"]
    with app.state.session_factory() as db:
        stored = db.scalar(select(DomainRelationship).where(DomainRelationship.id == edge_id))
        stored.status = "superseded"
        db.commit()
    historical = next(e for e in client.get(endpoint).json()["edges"] if e["id"] == edge_id)
    assert historical["status"] == historical["freshness"] == "superseded"

    with monkeypatch.context() as limits:
        limits.setattr(security_graph, "MAX_RESPONSE_BYTES", 1)
        assert "response size limit" in client.get(endpoint).json()["detail"]

    monkeypatch.setattr(security_graph, "MAX_EDGES", 0)
    assert client.get(endpoint).status_code == 422
    monkeypatch.setattr(security_graph, "MAX_NODES", 1)
    rejected = client.get(endpoint)
    assert rejected.status_code == 422
    assert "node limit" in rejected.json()["detail"]


def test_security_graph_reports_imported_declarations_and_unprojectable_ids(workspace):
    client, _, _, _ = workspace
    sign_in(client)
    resource = {
        "type": "ec2_instance", "name": "Imported resource", "account_id": "123456789012",
        "region": "us-east-1", "properties": {}, "tags": {}, "evidence": {},
    }
    response = client.post("/api/inventories/import", json={
        "name": "Imported declarations",
        "payload": {
            "source": "import", "account_id": "123456789012", "regions": ["us-east-1"],
            "collected_at": "2026-12-06T00:00:00Z",
            "resources": [{"id": "i-123", **resource}, {"id": "provider://i-456", **resource}],
            "relationships": [{"source": "i-123", "target": "provider://i-456", "kind": "depends_on"}],
        },
    })
    assert response.status_code == 201, response.text
    inventory_id = response.json()["id"]
    projected = client.get(f"/api/v4/inventories/{inventory_id}/security-graph")
    assert projected.status_code == 200, projected.text
    graph = projected.json()
    assert len(graph["nodes"]) == 1
    assert graph["edges"] == []
    assert graph["coverage"]["declared_relationships"] == 1
    assert graph["coverage"]["unprojectable_nodes"] == 1
    assert graph["coverage"]["duplicate_node_records"] == 0
