from fastapi.testclient import TestClient
from sqlalchemy import select

from backend.app import security_graph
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


# ---------------------------------------------------------------------------
# Ported probes from Red Panda's P1 security review
# (~/workspace/v4-work/p1-probe/test_p1_probe.py, 6 probes).
# Two expectations changed with the Increment 0 fixes — that change IS the
# fix, not a test weakening:
# - the token-as-id probe now expects the id REDACTED (F2);
# - the malformed-payload probe now expects 200 with the row counted (F3).
# ---------------------------------------------------------------------------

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


def test_token_in_name_and_as_id_both_redacted(workspace):
    # Ported probe, expectation changed by the F2 fix: the fabricated
    # token used as a resource id was returned verbatim before; the
    # projection now redacts every id it returns.
    client, app, _, _ = workspace
    sign_in(client)
    inv_id = _import(client, [_res(FAKE_GHP, name=f"leaked {FAKE_GHP}")])
    graph = _graph(client, inv_id)
    assert len(graph["nodes"]) == 1
    node = graph["nodes"][0]
    assert FAKE_GHP not in (node["label"] or ""), node
    assert node["label"] == "[redacted]" or "[redacted]" in (node["label"] or ""), node
    assert FAKE_GHP not in node["id"], node
    assert "[redacted]" in node["id"], node
    assert node["id"] == "local://ec2_instance/[redacted]", node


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
    # F4: the declared-but-never-stored relationship now has its own bucket.
    assert cov["unpromoted_relationships"] == 1, cov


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


def test_malformed_stored_payload_skipped_and_counted(workspace):
    # Ported probe, expectation changed by the F3 fix: a malformed stored
    # record used to 500 the whole graph; it is now skipped and counted
    # in unprojectable_nodes, and the rest of the inventory still projects.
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

    # NOTE (from the probe): resource_count NULL and payload NULL were
    # probed and DISPROVEN — migration 0001 makes both columns
    # nullable=False, so the DB rejects those states (IntegrityError on
    # the UPDATE) before the route runs.

    raw = _raw_client(app)
    for label, inv_id in cases.items():
        result = raw.get(f"/api/v4/inventories/{inv_id}/security-graph")
        assert result.status_code == 200, (label, result.status_code, result.text[:300])

    principal_graph = _graph(client, cases["principal-missing-name"])
    assert len(principal_graph["nodes"]) == 1, principal_graph["nodes"]
    assert principal_graph["nodes"][0]["type"] == "RESOURCE", principal_graph["nodes"]
    assert principal_graph["coverage"]["unprojectable_nodes"] == 1, principal_graph["coverage"]

    resource_graph = _graph(client, cases["resource-missing-name"])
    assert resource_graph["nodes"] == [], resource_graph["nodes"]
    assert resource_graph["coverage"]["unprojectable_nodes"] == 1, resource_graph["coverage"]


# ---------------------------------------------------------------------------
# Increment 0 extra tests (one per finding that needs more than its probe).
# ---------------------------------------------------------------------------

def test_f1_budget_trips_before_serialization(workspace, monkeypatch):
    # A max-size id (raw 2,027 chars: the canonical id is exactly the
    # 2,048-char cap once the "local://ec2_instance/" prefix is added).
    big = "i-" + "x" * 2025
    assert len("local://ec2_instance/" + big) == 2048
    client, _, _, _ = workspace
    sign_in(client)
    inv_id = _import(client, [_res(big, name="Big")])
    endpoint = f"/api/v4/inventories/{inv_id}/security-graph"
    ok = client.get(endpoint)
    assert ok.status_code == 200, ok.text
    actual = len(ok.content)
    # Patch the budget ABOVE the true serialized size but BELOW the
    # build-time estimate (estimate = true size + ~2 KiB envelope
    # allowance): only the build-time budget can trip this 422 — the
    # route's post-serialization check would see actual < budget and
    # pass with 200. This proves the trip happens during the build.
    monkeypatch.setattr(security_graph, "MAX_RESPONSE_BYTES", actual + 100)
    limited = client.get(endpoint)
    assert limited.status_code == 422, limited.text
    assert "response size limit" in limited.json()["detail"]


def test_f4_declared_reconciles_with_projected_and_unpromoted(workspace):
    client, _, _, _ = workspace
    sign_in(client)
    inv_id = _import(client, [_res("i-1"), _res("i-2")],
                     relationships=[{"source": "i-1", "target": "i-2", "kind": "teleports_to"}])
    graph = _graph(client, inv_id)
    cov = graph["coverage"]
    assert graph["schema_version"] == 2, graph
    assert cov["declared_relationships"] == 1, cov
    assert cov["projected_relationships"] == 0, cov
    assert cov["unpromoted_relationships"] == 1, cov
    assert cov["declared_relationships"] == (
        cov["projected_relationships"] + cov["unpromoted_relationships"]), cov


def test_f5_principals_gate_trips_with_zero_resources(workspace):
    # F5: the post-load length check is the gate that covers principals
    # (the resource_count pre-check counts resources only). 0 resources
    # + schema-max principals (10,000) must 422 on the node limit.
    client, _, _, _ = workspace
    sign_in(client)
    principals = [_princ(f"arn:aws:iam::123456789012:role/role-{i:05d}", name=f"Role {i}")
                  for i in range(10_000)]
    inv_id = _import(client, [], principals=principals)
    result = client.get(f"/api/v4/inventories/{inv_id}/security-graph")
    assert result.status_code == 422, result.text
    assert "node limit" in result.json()["detail"]


def test_f6_duplicate_collapse_names_surviving_record(workspace):
    client, _, _, _ = workspace
    sign_in(client)
    inv_id = _import(client, [_res("x", name="First"), _res("local://ec2_instance/x", name="Second")])
    graph = _graph(client, inv_id)
    assert len(graph["nodes"]) == 1, graph["nodes"]
    assert graph["coverage"]["duplicate_node_records"] == 1, graph["coverage"]
    node = graph["nodes"][0]
    assert node["label"] == "Second", node
    assert node["source_record_id"] == "local://ec2_instance/x", node
