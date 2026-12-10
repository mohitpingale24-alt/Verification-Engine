import hashlib
import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from backend.app import security_graph
from backend.app.data_collection import sbom as sbom_module
from backend.app.data_collection.service import _run_sbom_scan
from backend.app.database import Analysis, DomainRelationship, Inventory, VulnerabilityFinding
from backend.app.worker import Worker
from backend.tests.gate_helpers import (
    FAKE_GHP,
    add_collaborator,
    login_as,
    make_source,
    sign_in,
    sync_and_drain,
    workspace,
)
from backend.tests.test_data_collection_g2_osv_correctness import (
    detail_fetcher_factory,
    minimal_batch,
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
    # Increment 1: the DERIVED_FROM leg now projects, so the graph also
    # carries the root INVENTORY node and the COLLECTION_RUN node it was
    # promoted from. The payload-resource kinds are unchanged.
    assert {item["kind"] for item in graph["nodes"]} == {
        "local_directory", "local_file", "inventory", "collection_run"}
    assert graph["edges"]
    # F-A: the graph now also carries the COLLECTED_FROM legs (evidence
    # collection_run, evidence_id = the promoting run), so the
    # inventory-evidence assertion below is scoped to inventory-evidence
    # edges instead of every edge.
    run_node = next(n for n in graph["nodes"] if n["type"] == "COLLECTION_RUN")
    collected = [e for e in graph["edges"] if e["type"] == "COLLECTED_FROM"]
    assert collected, graph["edges"]
    assert all(e["provenance"]["evidence_kind"] == "collection_run" for e in collected)
    assert all(e["provenance"]["evidence_id"] == run_node["id"] for e in collected)
    assert {e["target"]["type"] for e in collected} == {"DATA_SOURCE"}
    for edge in graph["edges"]:
        for endpoint_name in ("source", "target"):
            ref = edge[endpoint_name]
            assert (ref["type"], ref["id"]) in nodes
        if edge["provenance"]["evidence_kind"] == "inventory":
            assert edge["provenance"]["evidence_id"] == inventory_id
        # Increment 2: this is a genuine collection inventory (source
        # "collection") and every edge here comes from the promotion call
        # with producer cloud_import — the writer uses it for every
        # promotion — and classifies as observed because the promoting
        # run's data source kind is a live collector kind, not the old
        # constant "derived_relationship".
        assert edge["provenance"]["classification"] == "observed"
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
    # Increment 1: schema_version 2 -> 3 (new node types).
    # Version 6 adds the fingerprint and explicit current-attribution scope.
    assert graph["schema_version"] == 7, graph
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


def test_principal_arn_format_validated_at_import(workspace):
    """F-J: writer-side Principal.arn format validation — a malformed
    ARN is rejected at import with 422 before any row is written, and
    the IAM principal shapes the collectors and contracts store
    (role / user / root / assumed-role) import cleanly."""
    client, _, _, _ = workspace
    sign_in(client)
    valid = _import(client, [_res("i-1")], principals=[
        _princ("arn:aws:iam::123456789012:user/devops", name="DevOps"),
        _princ("arn:aws:iam::123456789012:role/service-role/Recovery", name="Recovery"),
        _princ("arn:aws:sts::123456789012:assumed-role/RecoveryRole/session-1", name="Session"),
        _princ("arn:aws:iam::123456789012:root", name="Root"),
    ])
    assert client.get(f"/api/v4/inventories/{valid}/security-graph").status_code == 200
    for bad_arn in (
        "not-an-arn",
        "arn:aws:iam::12345678901:role/short-account",
        "arn:aws:s3:::my-bucket",
        "arn:aws:iam::123456789012:bucket/not-a-principal",
    ):
        response = client.post("/api/inventories/import", json={
            "name": "Bad principal",
            "payload": {
                "source": "import", "account_id": "123456789012", "regions": ["us-east-1"],
                "collected_at": "2026-12-06T00:00:00Z",
                "resources": [_res("i-1")],
                "principals": [_princ(bad_arn)],
                "relationships": [],
            },
        })
        assert response.status_code == 422, (bad_arn, response.status_code, response.text[:300])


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


# ---------------------------------------------------------------------------
# Increment 1 — cross-domain nodes on the existing route.
# ---------------------------------------------------------------------------

DEVOPS = "arn:aws:iam::123456789012:role/DevOpsRole"
RECOVERY = "arn:aws:iam::123456789012:role/RecoveryRole"


@pytest.fixture(autouse=True)
def _pin_osv_branch(monkeypatch):
    """Pin the OSV branch — a present grype/trivy/pip-audit must not
    hijack stubbed OSV scans (detect_scanner prefers a real scanner).
    Same fixture as test_step2a_invalidation_requalify.py."""
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))


def _cloud_payload(release_path=None):
    """Cloud inventory: workload + backup + key (+ an optional release
    artifact whose id is the absolute path of a real scannable
    directory). Same shape as _cloud_with_release in
    test_step2a_invalidation_requalify.py."""
    resources = [
        {"id": "i-payments", "type": "ec2_instance", "account_id": "123456789012",
         "region": "ap-south-1", "name": "i-payments", "properties": {}, "tags": {}, "evidence": {}},
        {"id": "rp-a", "type": "recovery_point", "account_id": "123456789012",
         "region": "ap-south-1", "name": "rp-a", "properties": {}, "tags": {}, "evidence": {}},
        {"id": "key-x", "type": "kms_key", "account_id": "123456789012",
         "region": "ap-south-1", "name": "key-x", "properties": {}, "tags": {}, "evidence": {}}]
    if release_path is not None:
        resources.append(
            {"id": release_path, "type": "release_artifact", "account_id": "123456789012",
             "region": "local", "name": "release", "properties": {}, "tags": {}, "evidence": {}})
    return {
        "account_id": "123456789012", "regions": ["ap-south-1"],
        "collected_at": "2026-11-29T00:00:00Z", "source": "import",
        "resources": resources,
        "principals": [
            {"arn": DEVOPS, "account_id": "123456789012", "name": "DevOpsRole"},
            {"arn": RECOVERY, "account_id": "123456789012", "name": "RecoveryRole"}],
        "relationships": [
            {"source": "rp-a", "target": "key-x", "kind": "encrypted_by"},
            {"source": "i-payments", "target": "rp-a", "kind": "teleports_to"}],
        "gaps": []}


def _cloud_import(client, app, tmp_path, release_path=None):
    path = tmp_path / "cloud-inventory.json"
    path.write_text(json.dumps(_cloud_payload(release_path)))
    source = make_source(client, "cloud_import", "Cloud", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    return run["inventory_id"]


def _make_contract(client, snapshot_id):
    """Contract over the cloud payload (same body as create_contract in
    test_data_collection_g3_reassessment.py)."""
    body = {"name": "Gate reassessment contract", "snapshot_id": snapshot_id,
            "workload_id": "i-payments", "compromised_principal_arn": DEVOPS,
            "recovery_principal_arn": RECOVERY, "backup_ids": ["rp-a"],
            "required_key_ids": ["key-x"], "rpo_minutes": 60,
            "incident_at": "2026-11-29T10:00:00Z",
            "destination": {"account_id": "123456789012", "region": "ap-south-1",
                            "restore_role_arn": RECOVERY},
            "validation": {"description": "Restore i-payments from rp-a and validate",
                           "evidence_status": "declared"}}
    result = client.post("/api/contracts", json=body)
    assert result.status_code == 201, result.text
    return result.json()


def _run_analysis(client, app, settings, contract_id):
    """Run a real 1.0 analyze job through the worker. Returns the
    analysis id."""
    queued = client.post("/api/jobs/analyze", json={"contract_id": contract_id})
    assert queued.status_code == 202, queued.text
    assert Worker(app.state.session_factory, settings).run_once() is True
    job = client.get(f"/api/jobs/{queued.json()['id']}").json()
    assert job["status"] == "succeeded", job
    return job["result_id"]


def _user_id(app):
    from backend.app.database import User
    with app.state.session_factory() as db:
        return db.scalars(select(User)).first().id


def _run_scan(client, app, settings, target):
    """Create an SBOM scan through the route and run it through the real
    scan worker with a stubbed OSV fetcher (one fixed advisory, as in
    test_step2a_invalidation_requalify.py). Returns the scan id."""
    created = client.post("/api/sbom-scans", json={"target": target})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    # settings= must be passed, as the production worker does: without
    # it the approved roots shrink to the repo root only and a tmp_path
    # target fails as "outside the approved collection roots".
    _run_sbom_scan(app.state.session_factory, scan_id, _user_id(app),
                   fetcher=lambda payload: minimal_batch(["GHSA-9hjg-9r4m-mvj7"]),
                   detail_fetcher=detail_fetcher_factory(),
                   settings=settings, secret="test-secret-" * 4)
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] == "completed", scan
    assert scan["finding_count"] == 1, scan
    return scan_id


def _node_by_type(graph, node_type):
    return [n for n in graph["nodes"] if n["type"] == node_type]


def test_cross_domain_chain_projects_all_types(workspace, tmp_path):
    """(a) import -> contract -> analysis -> scan, projected in one call:
    every node type the chain produces is present and every edge's
    endpoints are in the node set."""
    client, app, settings, directory = workspace
    sign_in(client)
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    (release_dir / "requirements.txt").write_text("requests==2.28.0\n")
    inv_id = _cloud_import(client, app, tmp_path, str(release_dir))
    contract = _make_contract(client, inv_id)
    analysis_id = _run_analysis(client, app, settings, contract["id"])
    scan_id = _run_scan(client, app, settings, str(release_dir))

    graph = _graph(client, inv_id)
    # Version 6 adds the fingerprint and explicit current-attribution scope.
    assert graph["schema_version"] == 7, graph
    # F-A: the inventory scope now also projects the COLLECTED_FROM legs
    # (evidence collection_run) and the DATA_SOURCE node they target, so
    # the chain carries one more node type and five more edges than the
    # Increment 1 version of this test asserted (4 persisted resources
    # + the run itself, each with a COLLECTED_FROM leg to the source).
    assert {n["type"] for n in graph["nodes"]} == {
        "RESOURCE", "PRINCIPAL", "CONTRACT", "ANALYSIS", "INVENTORY",
        "SBOM_SCAN", "COMPONENT", "ADVISORY", "COLLECTION_RUN",
        "DATA_SOURCE"}, graph["nodes"]
    assert len(graph["nodes"]) == 14, graph["nodes"]
    nodes = {(n["type"], n["id"]) for n in graph["nodes"]}
    for edge in graph["edges"]:
        assert (edge["source"]["type"], edge["source"]["id"]) in nodes, edge
        assert (edge["target"]["type"], edge["target"]["id"]) in nodes, edge
    from collections import Counter
    assert Counter(e["type"] for e in graph["edges"]) == Counter({
        "ENCRYPTED_BY": 1, "DERIVED_FROM": 1, "PROTECTS": 1, "BACKS_UP": 1,
        "RECOVERS_VIA": 1, "ASSESSES": 1, "EVIDENCES": 1, "HAS_SCAN": 1,
        "CONTAINS": 1, "AFFECTS": 1, "COLLECTED_FROM": 5}), graph["edges"]
    cov = graph["coverage"]
    assert cov["declared_relationships"] == 2, cov
    assert cov["projected_relationships"] == 15, cov
    assert cov["out_of_scope_relationships"] == 0, cov
    assert cov["unresolved_relationships"] == 0, cov
    assert cov["unprojectable_nodes"] == 0, cov
    assert cov["duplicate_node_records"] == 0, cov
    # F4: the scan's CONTAINS edge shares the rel_type but is NOT a
    # promoted declaration — declared == promoted + unpromoted still
    # holds with the scan present (2 == 1 + 1).
    assert cov["unpromoted_relationships"] == 1, cov
    assert cov["declared_relationships"] == cov["unpromoted_relationships"] + 1, cov

    # Node labels / attributes come from the backing rows (plan §2.1).
    with app.state.session_factory() as db:
        inventory = db.get(Inventory, inv_id)
        analysis = db.get(Analysis, analysis_id)
        finding = db.scalars(select(VulnerabilityFinding).where(
            VulnerabilityFinding.scan_id == scan_id)).first()
    assert _node_by_type(graph, "CONTRACT")[0]["label"] == "Gate reassessment contract"
    assert _node_by_type(graph, "CONTRACT")[0]["attributes"]["version"] == 1
    analysis_node = _node_by_type(graph, "ANALYSIS")[0]
    assert analysis_node["id"] == analysis_id
    assert analysis_node["label"] == (analysis.summary or {}).get("label") or analysis.status
    assert analysis_node["attributes"]["status"] == analysis.status
    assert _node_by_type(graph, "INVENTORY")[0]["id"] == inv_id
    assert _node_by_type(graph, "INVENTORY")[0]["label"] == inventory.name
    scan_node = _node_by_type(graph, "SBOM_SCAN")[0]
    assert scan_node["id"] == scan_id
    assert scan_node["attributes"]["status"] == "completed"
    component = _node_by_type(graph, "COMPONENT")[0]
    assert component["id"] == "pkg:pypi/requests@2.28.0", component
    assert component["attributes"]["name"] == "requests"
    assert component["attributes"]["version"] == "2.28.0"
    advisory = _node_by_type(graph, "ADVISORY")[0]
    assert advisory["id"] == "GHSA-9hjg-9r4m-mvj7", advisory
    assert advisory["attributes"]["severity"] == finding.severity
    assert advisory["attributes"]["fixed_version"] == finding.fixed_version
    run_node = _node_by_type(graph, "COLLECTION_RUN")[0]
    assert run_node["attributes"]["status"] == "succeeded"
    assert run_node["attributes"]["discovered"] == 4
    # F-A: the DATA_SOURCE node the COLLECTED_FROM legs target.
    source_node = _node_by_type(graph, "DATA_SOURCE")[0]
    assert source_node["kind"] == "cloud_import"
    assert source_node["label"] == "Cloud"


def test_inventory_scope_projects_data_source_and_evidence_review(workspace, tmp_path):
    """F-A: the inventory scope projects both previously-missing legs —
    COLLECTED_FROM to the DATA_SOURCE node (evidence collection_run)
    and INVENTORY—EVIDENCES→EVIDENCE_REVIEW (evidence evidence_review).
    The COLLECTED_FROM legs come from the import run itself; the review
    leg is written by the evidence-review writer (producer
    evidence_review_creation) over a review whose comparison snapshot
    is this inventory — the same writer the review route uses."""
    client, app, settings, directory = workspace
    sign_in(client)
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    (release_dir / "requirements.txt").write_text("requests==2.28.0\n")
    inv_id = _cloud_import(client, app, tmp_path, str(release_dir))
    contract = _make_contract(client, inv_id)
    analysis_id = _run_analysis(client, app, settings, contract["id"])

    from backend.app.database import EvidenceReview
    from backend.app.relationships import write_relationships
    with app.state.session_factory() as db:
        review = EvidenceReview(analysis_id=analysis_id, comparison_snapshot_id=inv_id,
                                contract_version=1, status="passed", report={},
                                created_by=_user_id(app))
        db.add(review)
        db.flush()
        write_relationships(
            db, producer="evidence_review_creation", producer_ref=review.id,
            evidence_id=review.id, evidence_kind="evidence_review", edges=[{
                "source_type": "INVENTORY", "source_id": inv_id, "rel_type": "EVIDENCES",
                "target_type": "EVIDENCE_REVIEW", "target_id": review.id,
            }],
        )
        review_id = review.id
        db.commit()

    graph = _graph(client, inv_id)
    assert graph["schema_version"] == 7, graph
    nodes = {(n["type"], n["id"]) for n in graph["nodes"]}
    for edge in graph["edges"]:
        assert (edge["source"]["type"], edge["source"]["id"]) in nodes, edge
        assert (edge["target"]["type"], edge["target"]["id"]) in nodes, edge
    source_nodes = _node_by_type(graph, "DATA_SOURCE")
    assert len(source_nodes) == 1, graph["nodes"]
    assert source_nodes[0]["kind"] == "cloud_import"
    assert source_nodes[0]["label"] == "Cloud"
    review_nodes = _node_by_type(graph, "EVIDENCE_REVIEW")
    assert len(review_nodes) == 1, graph["nodes"]
    assert review_nodes[0]["id"] == review_id
    assert review_nodes[0]["attributes"]["contract_version"] == 1
    collected = [e for e in graph["edges"] if e["type"] == "COLLECTED_FROM"]
    assert collected, graph["edges"]
    assert all(e["provenance"]["evidence_kind"] == "collection_run" for e in collected)
    assert {e["target"]["type"] for e in collected} == {"DATA_SOURCE"}
    assert {e["target"]["id"] for e in collected} == {source_nodes[0]["id"]}
    evidences = [e for e in graph["edges"] if e["type"] == "EVIDENCES"
                 and e["target"]["type"] == "EVIDENCE_REVIEW"]
    assert len(evidences) == 1, graph["edges"]
    assert evidences[0]["source"]["id"] == inv_id
    assert evidences[0]["target"]["id"] == review_id
    assert evidences[0]["provenance"]["evidence_kind"] == "evidence_review"
    assert evidences[0]["provenance"]["classification"] == "derived_fact"


def test_scan_with_non_payload_target_not_projected(workspace, tmp_path):
    """(b) A scan whose target is NOT a payload resource: its HAS_SCAN
    leg does not exist, its nodes do not appear, and its edges are not
    projected. The scan's edges are out of scope for this inventory —
    they are never fetched, so they are counted nowhere, not even as
    unresolved: unresolved counts fetched rows whose endpoint is
    missing, and these rows are never fetched. (The brief's 'counted
    unresolved' parenthetical does not hold under the brief's own
    fixed-FK-lookup rule; this assertion pins the actual behaviour.)"""
    client, app, settings, directory = workspace
    sign_in(client)
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    (release_dir / "requirements.txt").write_text("requests==2.28.0\n")
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    (other_dir / "requirements.txt").write_text("requests==2.28.0\n")
    inv_id = _cloud_import(client, app, tmp_path, str(release_dir))
    contract = _make_contract(client, inv_id)
    _run_analysis(client, app, settings, contract["id"])
    scan_id = _run_scan(client, app, settings, str(other_dir))

    # The scan ran and its edges exist in the store — they are just not
    # attributed to this inventory.
    assert client.get("/api/relationships", params={"rel_type": "CONTAINS"}).json()["items"]
    graph = _graph(client, inv_id)
    # Version 6 adds the fingerprint and explicit current-attribution scope.
    assert graph["schema_version"] == 7, graph
    assert _node_by_type(graph, "SBOM_SCAN") == [], graph["nodes"]
    assert _node_by_type(graph, "COMPONENT") == [], graph["nodes"]
    assert _node_by_type(graph, "ADVISORY") == [], graph["nodes"]
    assert [e for e in graph["edges"] if e["type"] in ("HAS_SCAN", "CONTAINS", "AFFECTS")] == [], graph["edges"]
    assert graph["coverage"]["unresolved_relationships"] == 0, graph["coverage"]
    # The chain's own legs still project.
    assert {e["type"] for e in graph["edges"]} >= {
        "ENCRYPTED_BY", "DERIVED_FROM", "PROTECTS", "BACKS_UP",
        "RECOVERS_VIA", "ASSESSES", "EVIDENCES"}, graph["edges"]


def _cloud_import_with_workdir(client, app, tmp_path, workdir, release_dir, *, with_contains=True):
    """Cloud inventory plus a real local_directory resource (the
    scannable workdir) and, unless with_contains is False, a stored
    CONTAINS edge from it to the release artifact."""
    payload = _cloud_payload(str(release_dir))
    payload["resources"].append(
        {"id": str(workdir), "type": "local_directory", "account_id": "123456789012",
         "region": "local", "name": "workdir", "properties": {}, "tags": {}, "evidence": {}})
    if with_contains:
        payload["relationships"].append(
            {"source": str(workdir), "target": str(release_dir), "kind": "contains"})
    path = tmp_path / "cloud-inventory-workdir.json"
    path.write_text(json.dumps(payload))
    source = make_source(client, "cloud_import", "Cloud workdir", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    return run["inventory_id"]


def test_scan_of_payload_resource_with_contains_to_release_is_projected(workspace, tmp_path):
    """Followed-hop projection (P5 gap, Addendum 336 ruling 1): a scan
    of a payload non-release resource that CONTAINS a release artifact
    is attributed to the inventory, so its HAS_SCAN leg, scan->component
    leg and AFFECTS leg project and the slice-1b correlator can follow
    the hop. The mirror image of
    test_scan_with_non_payload_target_not_projected."""
    client, app, settings, directory = workspace
    sign_in(client)
    workdir = tmp_path / "workdir"
    workdir.mkdir()
    (workdir / "requirements.txt").write_text("requests==2.28.0\n")
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    (release_dir / "requirements.txt").write_text("requests==2.28.0\n")
    inv_id = _cloud_import_with_workdir(client, app, tmp_path, workdir, release_dir)
    _run_scan(client, app, settings, str(workdir))
    graph = _graph(client, inv_id)
    assert graph["schema_version"] == 7, graph
    scan_nodes = _node_by_type(graph, "SBOM_SCAN")
    assert len(scan_nodes) == 1, graph["nodes"]
    assert len(_node_by_type(graph, "COMPONENT")) == 1, graph["nodes"]
    assert len(_node_by_type(graph, "ADVISORY")) == 1, graph["nodes"]
    workdir_node = next(n for n in graph["nodes"] if n.get("kind") == "local_directory")
    release_node = next(n for n in graph["nodes"] if n.get("kind") == "release_artifact")
    component_node = _node_by_type(graph, "COMPONENT")[0]
    has_scan = [e for e in graph["edges"] if e["type"] == "HAS_SCAN"]
    assert len(has_scan) == 1, graph["edges"]
    assert has_scan[0]["source"]["id"] == workdir_node["id"], has_scan
    assert has_scan[0]["target"]["id"] == scan_nodes[0]["id"], has_scan
    assert len([e for e in graph["edges"] if e["type"] == "AFFECTS"]) == 1, graph["edges"]
    contains = [e for e in graph["edges"] if e["type"] == "CONTAINS"]
    assert any(e["source"]["id"] == scan_nodes[0]["id"]
               and e["target"]["id"] == component_node["id"] for e in contains), contains
    assert any(e["source"]["id"] == workdir_node["id"]
               and e["target"]["id"] == release_node["id"] for e in contains), contains


def test_scan_of_payload_resource_without_contains_to_release_not_projected(workspace, tmp_path):
    """Same seed without the CONTAINS edge: the scan stays
    unattributed and invisible in the graph, exactly as before — the
    followed-hop attribution needs the stored hop, not just a payload
    resource."""
    client, app, settings, directory = workspace
    sign_in(client)
    workdir = tmp_path / "workdir"
    workdir.mkdir()
    (workdir / "requirements.txt").write_text("requests==2.28.0\n")
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    (release_dir / "requirements.txt").write_text("requests==2.28.0\n")
    inv_id = _cloud_import_with_workdir(client, app, tmp_path, workdir, release_dir,
                                        with_contains=False)
    _run_scan(client, app, settings, str(workdir))
    graph = _graph(client, inv_id)
    assert graph["schema_version"] == 7, graph
    assert _node_by_type(graph, "SBOM_SCAN") == [], graph["nodes"]
    assert _node_by_type(graph, "COMPONENT") == [], graph["nodes"]
    assert _node_by_type(graph, "ADVISORY") == [], graph["nodes"]
    assert [e for e in graph["edges"] if e["type"] in ("HAS_SCAN", "CONTAINS", "AFFECTS")] == [], graph["edges"]
    assert graph["coverage"]["unresolved_relationships"] == 0, graph["coverage"]


def test_superseded_analysis_chain(workspace, tmp_path):
    """(c) Two analyses of the same contract: the newer analysis's
    SUPERSEDES edge to the older one projects, and both ANALYSIS nodes
    are present. A SUPERSEDES edge whose status later flips to
    superseded is still projected as history (same _mutate pattern the
    collection test uses for its superseded edge) — no app path
    supersedes an ANALYSIS SUPERSEDES edge, so the status flip is the
    file's established way to exercise history projection."""
    client, app, settings, directory = workspace
    sign_in(client)
    inv_id = _cloud_import(client, app, tmp_path)
    contract = _make_contract(client, inv_id)
    first_id = _run_analysis(client, app, settings, contract["id"])
    second_id = _run_analysis(client, app, settings, contract["id"])
    assert first_id != second_id

    graph = _graph(client, inv_id)
    supersedes = [e for e in graph["edges"] if e["type"] == "SUPERSEDES"]
    assert len(supersedes) == 1, graph["edges"]
    assert supersedes[0]["source"]["id"] == second_id, supersedes
    assert supersedes[0]["target"]["id"] == first_id, supersedes
    assert supersedes[0]["status"] == "active", supersedes
    assert {n["id"] for n in _node_by_type(graph, "ANALYSIS")} == {first_id, second_id}

    with app.state.session_factory() as db:
        stored = db.get(DomainRelationship, supersedes[0]["id"])
        stored.status = "superseded"
        db.commit()
    historical = _graph(client, inv_id)
    superseded = [e for e in historical["edges"] if e["type"] == "SUPERSEDES"]
    assert len(superseded) == 1, historical["edges"]
    assert superseded[0]["status"] == superseded[0]["freshness"] == "superseded", superseded
    assert {n["id"] for n in _node_by_type(historical, "ANALYSIS")} == {first_id, second_id}
    # The older analysis's own legs are still history, not dropped.
    assert [e for e in historical["edges"] if e["type"] == "ASSESSES"
            and e["source"]["id"] == first_id], historical["edges"]


# ---------------------------------------------------------------------------
# Increment 2 — provenance classes on every edge (plan §2.3).
# ---------------------------------------------------------------------------

def test_provenance_collection_contains_is_observed(workspace):
    """(a) A genuine collection inventory projects CONTAINS as observed:
    the collector saw the fact in a live run. The promotion wrote it
    with producer cloud_import (as for every promotion); the observation
    is established by the promoting run's data source kind, not the
    producer — see classify_provenance's deviation note."""
    client, app, _, directory = workspace
    sign_in(client)
    root = directory / "project"
    root.mkdir()
    (root / "workload.txt").write_text("Disposable workload observation")
    source = make_source(client, "local_directory", "Graph qualification", path=str(root))
    collected = sync_and_drain(client, app, source["id"])
    assert collected["status"] == "succeeded", collected
    graph = _graph(client, collected["inventory_id"])
    assert graph["schema_version"] == 7, graph
    contains = [e for e in graph["edges"] if e["type"] == "CONTAINS"]
    assert contains, graph["edges"]
    assert all(e["provenance"]["classification"] == "observed" for e in contains), contains
    # The producer is cloud_import even here: the writer uses it for
    # EVERY promotion (service.py:470-471 — _build_inventory_payload
    # hardcodes payload source "import"). The observation is established
    # by the promoting run's data source kind, not the producer — see
    # classify_provenance's deviation note.
    assert all(e["provenance"]["producer"] == "cloud_import" for e in contains), contains


def test_provenance_import_contains_is_imported_declaration(workspace, tmp_path):
    """(b) An import inventory projects the same rel type as
    imported_declaration: the same CONTAINS shape, but the fact was
    supplied by import (producer cloud_import), not observed in a run."""
    client, app, _, _ = workspace
    sign_in(client)
    payload = _cloud_payload()
    payload["relationships"].append(
        {"source": "i-payments", "target": "rp-a", "kind": "contains"})
    path = tmp_path / "cloud-inventory.json"
    path.write_text(json.dumps(payload))
    source = make_source(client, "cloud_import", "Cloud", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    graph = _graph(client, run["inventory_id"])
    assert graph["schema_version"] == 7, graph
    contains = [e for e in graph["edges"] if e["type"] == "CONTAINS"]
    assert contains, graph["edges"]
    assert all(e["provenance"]["classification"] == "imported_declaration" for e in contains), contains
    assert all(e["provenance"]["producer"] == "cloud_import" for e in contains), contains


def test_provenance_scan_affects_is_derived_fact(workspace, tmp_path):
    """(c) A scan's AFFECTS projects as derived_fact: the application
    computed it from scan + OSV data (producer scan_completion). The
    scan target IS a payload resource and is NOT secret-bearing, so the
    edge projects (Addendum 315 corner: a secret-bearing target would
    be stored redacted and the lookup would miss the scan)."""
    client, app, settings, directory = workspace
    sign_in(client)
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    (release_dir / "requirements.txt").write_text("requests==2.28.0\n")
    inv_id = _cloud_import(client, app, tmp_path, str(release_dir))
    scan_id = _run_scan(client, app, settings, str(release_dir))
    graph = _graph(client, inv_id)
    assert graph["schema_version"] == 7, graph
    affects = [e for e in graph["edges"] if e["type"] == "AFFECTS"]
    assert affects, graph["edges"]
    assert all(e["provenance"]["classification"] == "derived_fact" for e in affects), affects
    assert all(e["provenance"]["producer"] == "scan_completion" for e in affects), affects


def test_provenance_contract_protects_is_derived_fact(workspace, tmp_path):
    """(d) A contract's PROTECTS projects as derived_fact: the
    application computed it from the contract body (producer
    contract_creation)."""
    client, app, settings, directory = workspace
    sign_in(client)
    inv_id = _cloud_import(client, app, tmp_path)
    contract = _make_contract(client, inv_id)
    graph = _graph(client, inv_id)
    assert graph["schema_version"] == 7, graph
    protects = [e for e in graph["edges"] if e["type"] == "PROTECTS"]
    assert protects, graph["edges"]
    assert all(e["provenance"]["classification"] == "derived_fact" for e in protects), protects
    assert all(e["provenance"]["producer"] == "contract_creation" for e in protects), protects


def test_provenance_assumption_never_returned(workspace, tmp_path):
    """(e) No edge on current data classifies as assumption: the class
    exists in the schema but no producer writes it. Across a full chain
    (import -> contract -> analysis -> scan) and a genuine collection,
    every edge classifies as observed, imported_declaration or
    derived_fact — and all three classes are populated."""
    client, app, settings, directory = workspace
    sign_in(client)
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    (release_dir / "requirements.txt").write_text("requests==2.28.0\n")
    inv_id = _cloud_import(client, app, tmp_path, str(release_dir))
    contract = _make_contract(client, inv_id)
    _run_analysis(client, app, settings, contract["id"])
    _run_scan(client, app, settings, str(release_dir))
    chain_graph = _graph(client, inv_id)

    root = directory / "project"
    root.mkdir()
    (root / "workload.txt").write_text("Disposable workload observation")
    source = make_source(client, "local_directory", "Graph qualification", path=str(root))
    collected = sync_and_drain(client, app, source["id"])
    assert collected["status"] == "succeeded", collected
    collection_graph = _graph(client, collected["inventory_id"])

    classes = {e["provenance"]["classification"]
               for g in (chain_graph, collection_graph) for e in g["edges"]}
    assert classes, "expected edges in both graphs"
    assert "assumption" not in classes, classes
    assert "unknown" not in classes, classes
    assert classes == {"observed", "imported_declaration", "derived_fact"}, classes
    assert "provenance_notes" in chain_graph, chain_graph.keys()
    # The notes document the deviation: the writer uses cloud_import for
    # every promotion, so origin is the promoting run's data source kind.
    assert "cloud_import" in chain_graph["provenance_notes"], chain_graph["provenance_notes"]
    assert "data source kind" in chain_graph["provenance_notes"], chain_graph["provenance_notes"]


def test_provenance_superseded_edge_keeps_classification(workspace, tmp_path):
    """(f) A superseded edge keeps its classification: classification is
    about evidence origin, not lifecycle. The SUPERSEDES edge is written
    by analysis_completion (derived_fact) and stays derived_fact after
    its status flips to superseded."""
    client, app, settings, directory = workspace
    sign_in(client)
    inv_id = _cloud_import(client, app, tmp_path)
    contract = _make_contract(client, inv_id)
    first_id = _run_analysis(client, app, settings, contract["id"])
    second_id = _run_analysis(client, app, settings, contract["id"])
    assert first_id != second_id

    graph = _graph(client, inv_id)
    supersedes = [e for e in graph["edges"] if e["type"] == "SUPERSEDES"]
    assert len(supersedes) == 1, graph["edges"]
    assert supersedes[0]["provenance"]["classification"] == "derived_fact", supersedes
    assert supersedes[0]["provenance"]["producer"] == "analysis_completion", supersedes

    with app.state.session_factory() as db:
        stored = db.get(DomainRelationship, supersedes[0]["id"])
        stored.status = "superseded"
        db.commit()
    historical = _graph(client, inv_id)
    superseded = [e for e in historical["edges"] if e["type"] == "SUPERSEDES"]
    assert len(superseded) == 1, historical["edges"]
    assert superseded[0]["status"] == superseded[0]["freshness"] == "superseded", superseded
    assert superseded[0]["provenance"]["classification"] == "derived_fact", superseded
    assert superseded[0]["provenance"]["producer"] == "analysis_completion", superseded


def test_distinct_nodes_with_the_same_redacted_id_fail_closed(workspace):
    client, _, _, _ = workspace
    sign_in(client)
    second = FAKE_GHP[:-1] + ("A" if FAKE_GHP[-1] != "A" else "B")
    inventory = _import(client, [_res(FAKE_GHP), _res(second)])
    response = client.get(f"/api/v4/inventories/{inventory}/security-graph")
    assert response.status_code == 422, response.text
    assert "ambiguous redacted identifiers" in response.json()["detail"]
    assert FAKE_GHP not in response.text and second not in response.text


def test_backing_record_limit_rejects_graph_without_partial_payload(workspace, monkeypatch):
    client, app, settings, root = workspace
    sign_in(client)
    inventory = _cloud_import(client, app, root)
    _make_contract(client, inventory)
    monkeypatch.setattr(security_graph, "MAX_BACKING_ROWS", 0)
    response = client.get(f"/api/v4/inventories/{inventory}/security-graph")
    assert response.status_code == 422, response.text
    assert response.json() == {"detail": "Security graph exceeds the backing record limit"}


def test_total_node_limit_includes_the_cross_domain_endpoints(workspace, monkeypatch):
    client, app, _, root = workspace
    sign_in(client)
    inventory = _cloud_import(client, app, root)
    monkeypatch.setattr(security_graph, "MAX_NODES", 5)
    response = client.get(f"/api/v4/inventories/{inventory}/security-graph")
    assert response.status_code == 422, response.text
    assert "node limit" in response.json()["detail"]


def test_graph_attribution_fingerprint_detects_real_scan_refresh(workspace, tmp_path):
    client, app, settings, _ = workspace
    sign_in(client)
    release = tmp_path / "release"
    release.mkdir()
    (release / "requirements.txt").write_text("requests==2.28.0\n")
    inventory = _cloud_import(client, app, tmp_path, str(release))
    first_scan = _run_scan(client, app, settings, str(release))
    first = _graph(client, inventory)
    again = _graph(client, inventory)
    assert first["attribution"] == again["attribution"]
    assert first["attribution"]["binding"] == "current"
    assert first["attribution"]["prior_binding"] == "unknown"

    renewed = _run_scan(client, app, settings, str(release))
    second = _graph(client, inventory)
    first_edge = next(edge for edge in first["edges"] if edge["type"] == "AFFECTS")
    second_edge = next(edge for edge in second["edges"] if edge["id"] == first_edge["id"])
    assert first_edge["provenance"]["evidence_id"] == first_scan
    assert second_edge["provenance"]["evidence_id"] == renewed
    assert first_edge["provenance"]["first_recorded_at"] == second_edge["provenance"]["first_recorded_at"]
    assert first["attribution"]["projection_sha256"] != second["attribution"]["projection_sha256"]
    for result in (first, second):
        contents = {key: value for key, value in result.items() if key not in ("as_of", "attribution")}
        canonical = json.dumps(contents, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        assert result["attribution"]["projection_sha256"] == hashlib.sha256(canonical.encode()).hexdigest()
