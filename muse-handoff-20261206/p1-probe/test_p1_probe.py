"""Read-only probes for the P1 security-graph review (Red Panda).

Runs against disposable tmp workspaces only. No source files touched.
All secrets below are fabricated test strings from gate_helpers.
"""
from fastapi.testclient import TestClient
from sqlalchemy import select

from backend.app.database import DomainRelationship, Inventory
from backend.tests.gate_helpers import (
    FAKE_GHP,
    add_collaborator,
    login_as,
    make_source,
    sign_in,
    sync_and_drain,
    workspace,
)


def _res(rid, name="Res", typ="ec2_instance"):
    return {"id": rid, "type": typ, "name": name, "account_id": "123456789012",
            "region": "us-east-1", "properties": {}, "tags": {}, "evidence": {}}


def _princ(arn, name="Prin"):
    return {"arn": arn, "account_id": "123456789012", "name": name,
            "identity_policies": [], "permissions_boundary": None,
            "trust_policy": None, "session_policies": [], "coverage": {}}


def _import(client, resources, relationships=None, principals=None, name="Probe"):
    body = {"name": name, "payload": {
        "source": "import", "account_id": "123456789012", "regions": ["us-east-1"],
        "collected_at": "2026-12-06T00:00:00Z",
        "resources": resources, "principals": principals or [],
        "relationships": relationships or []}}
    result = client.post("/api/inventories/import", json=body)
    assert result.status_code == 201, result.text
    return result.json()["id"]


def _graph(client, inv_id):
    result = client.get(f"/api/v4/inventories/{inv_id}/security-graph")
    assert result.status_code == 200, result.text
    return result.json()


def _mutate(app, inv_id, fn):
    with app.state.session_factory() as db:
        row = db.get(Inventory, inv_id)
        fn(row)
        db.commit()


def _raw_client(app):
    client = TestClient(app, raise_server_exceptions=False)
    result = client.post("/api/auth/login", json={
        "email": "admin@example.test", "password": "Strong test passphrase 42"})
    assert result.status_code == 200, result.text
    return client


def test_roles_reviewer_and_collaborator_can_read(workspace):
    client, app, _, _ = workspace
    sign_in(client)
    inv_id = _import(client, [_res("i-1")])
    add_collaborator(client, "collab@example.test")
    member = client.post("/api/team", json={"name": "Reviewer", "email": "rev@example.test",
                                            "password": "Reviewer passphrase 42", "role": "reviewer"})
    assert member.status_code == 201, member.text
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    assert client.get(f"/api/v4/inventories/{inv_id}/security-graph").status_code == 200
    login_as(client, "rev@example.test", "Reviewer passphrase 42")
    assert client.get(f"/api/v4/inventories/{inv_id}/security-graph").status_code == 200


def test_token_in_name_redacted_but_token_as_id_returned_verbatim(workspace):
    client, app, _, _ = workspace
    sign_in(client)
    inv_id = _import(client, [_res(FAKE_GHP, name=f"leaked {FAKE_GHP}")])
    graph = _graph(client, inv_id)
    assert len(graph["nodes"]) == 1
    node = graph["nodes"][0]
    assert FAKE_GHP not in (node["label"] or ""), node
    assert node["label"] == "[redacted]" or "[redacted]" in (node["label"] or ""), node
    assert node["id"] == f"local://ec2_instance/{FAKE_GHP}", node
    assert FAKE_GHP in graph["nodes"][0]["id"]


def test_declared_relationship_never_stored_has_no_bucket(workspace):
    client, app, _, _ = workspace
    sign_in(client)
    inv_id = _import(client, [_res("i-1"), _res("i-2")],
                     relationships=[{"source": "i-1", "target": "i-2", "kind": "teleports_to"}])
    graph = _graph(client, inv_id)
    cov = graph["coverage"]
    assert cov["declared_relationships"] == 1, cov
    assert cov["projected_relationships"] == 0, cov
    assert cov["out_of_scope_relationships"] == 0, cov
    assert cov["unresolved_relationships"] == 0, cov


def test_duplicate_canonical_ids_counted_last_label_wins(workspace):
    client, app, _, _ = workspace
    sign_in(client)
    inv_id = _import(client, [_res("x", name="First"), _res("local://ec2_instance/x", name="Second")])
    graph = _graph(client, inv_id)
    assert len(graph["nodes"]) == 1, graph["nodes"]
    assert graph["coverage"]["duplicate_node_records"] == 1, graph["coverage"]
    assert graph["nodes"][0]["label"] == "Second", graph["nodes"]


def test_invalidated_edge_still_projected(workspace):
    client, app, _, directory = workspace
    sign_in(client)
    root = directory / "project"
    root.mkdir()
    (root / "workload.txt").write_text("Disposable workload observation")
    source = make_source(client, "local_directory", "Graph qualification", path=str(root))
    collected = sync_and_drain(client, app, source["id"])
    assert collected["status"] == "succeeded", collected
    inv_id = collected["inventory_id"]
    endpoint = f"/api/v4/inventories/{inv_id}/security-graph"
    edge_id = client.get(endpoint).json()["edges"][0]["id"]
    with app.state.session_factory() as db:
        stored = db.scalar(select(DomainRelationship).where(DomainRelationship.id == edge_id))
        stored.status = "invalidated"
        db.commit()
    historical = next(e for e in client.get(endpoint).json()["edges"] if e["id"] == edge_id)
    assert historical["status"] == "invalidated", historical
    assert historical["freshness"] == "invalidated", historical


def test_malformed_stored_payload_500s_without_leak(workspace):
    client, app, _, _ = workspace
    sign_in(client)
    cases = {}

    inv = _import(client, [_res("i-1")], principals=[_princ("arn:aws:iam::123456789012:role/demo")], name="P1")
    def drop_princ_name(row):
        payload = dict(row.payload)
        principals = [dict(p) for p in payload["principals"]]
        del principals[0]["name"]
        payload["principals"] = principals
        row.payload = payload
    _mutate(app, inv, drop_princ_name)
    cases["principal-missing-name"] = inv

    inv = _import(client, [_res("i-1")], name="P2")
    def drop_res_name(row):
        payload = dict(row.payload)
        resources = [dict(r) for r in payload["resources"]]
        del resources[0]["name"]
        payload["resources"] = resources
        row.payload = payload
    _mutate(app, inv, drop_res_name)
    cases["resource-missing-name"] = inv

    # NOTE: resource_count NULL and payload NULL were probed and DISPROVEN:
    # migration 0001 makes both columns nullable=False, so the DB rejects
    # those states (IntegrityError on the UPDATE) before the route runs.

    raw = _raw_client(app)
    for label, inv_id in cases.items():
        result = raw.get(f"/api/v4/inventories/{inv_id}/security-graph")
        if label == "principal-missing-name":
            print(f"\n[PROBE] 500 body for {label}: status={result.status_code} body={result.text!r}")
        assert result.status_code == 500, (label, result.status_code, result.text[:300])
        assert "Traceback" not in result.text, label
        assert "security_graph.py" not in result.text, label
        assert "File \"" not in result.text, label
