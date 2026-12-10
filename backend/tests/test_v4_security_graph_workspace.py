from backend.app import security_graph, workspace_graph
from backend.tests.gate_helpers import (
    add_collaborator,
    login_as,
    make_source,
    sign_in,
    sync_and_drain,
    workspace,
)
from backend.tests.test_v4_security_graph import (
    _cloud_import, _graph, _import, _make_contract, _pin_osv_branch, _res, _run_analysis, _run_scan,
)

ENDPOINT = "/api/v4/security-graph"


def test_workspace_graph_retains_cross_inventory_evidence_and_filters(workspace, tmp_path):
    client, app, settings, _ = workspace
    sign_in(client)
    release = tmp_path / "release"
    release.mkdir()
    (release / "requirements.txt").write_text("requests==2.28.0\n")
    inventory = _cloud_import(client, app, tmp_path, str(release))
    collection = make_source(client, "local_directory", "Independent evidence", path=str(release))
    second = sync_and_drain(client, app, collection["id"])["inventory_id"]
    contract = _make_contract(client, inventory)
    _run_analysis(client, app, settings, contract["id"])
    _run_scan(client, app, settings, str(release))

    response = client.get(ENDPOINT)
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["scope"] == "workspace_relationship_evidence"
    nodes = {(node["type"], node["id"]) for node in result["nodes"]}
    assert {("INVENTORY", inventory), ("INVENTORY", second)} <= nodes
    assert {kind for kind, _ in nodes} == {
        "RESOURCE", "PRINCIPAL", "CONTRACT", "ANALYSIS", "INVENTORY",
        "SBOM_SCAN", "COMPONENT", "ADVISORY", "COLLECTION_RUN", "DATA_SOURCE",
    }
    for edge in result["edges"]:
        assert all((edge[side]["type"], edge[side]["id"]) in nodes for side in ("source", "target"))
    coverage = result["coverage"]
    assert coverage["stored_relationships"] == coverage["projected_relationships"]
    assert coverage["missing_evidence_relationships"] == coverage["unresolved_relationships"] == 0
    classified = {(edge["type"], edge["provenance"]["classification"]) for edge in result["edges"]}
    assert {("ENCRYPTED_BY", "imported_declaration"), ("CONTAINS", "observed"),
            ("AFFECTS", "derived_fact")} <= classified

    filtered = client.get(ENDPOINT, params={"evidence_kind": "sbom_scan"})
    assert filtered.status_code == 200, filtered.text
    assert {edge["type"] for edge in filtered.json()["edges"]} == {"HAS_SCAN", "AFFECTS", "CONTAINS"}
    assert {edge["provenance"]["evidence_kind"] for edge in filtered.json()["edges"]} == {"sbom_scan"}


def test_workspace_graph_authorized_empty_and_bounded(workspace, monkeypatch):
    client, app, _, root = workspace
    assert client.get(ENDPOINT).status_code == 401
    sign_in(client)
    empty = client.get(ENDPOINT)
    assert empty.status_code == 200
    assert empty.json()["nodes"] == empty.json()["edges"] == []
    assert empty.json()["coverage"]["stored_relationships"] == 0
    assert client.get(ENDPOINT, params={"status": "other"}).status_code == 422
    assert client.get(ENDPOINT, params={"evidence_kind": "other"}).status_code == 422
    (root / "observed.txt").write_text("observed")
    source = make_source(client, "local_directory", "Directory", path=str(root))
    sync_and_drain(client, app, source["id"])
    with monkeypatch.context() as limits:
        limits.setattr(workspace_graph, "MAX_SNAPSHOT_CHARS", 1)
        result = client.get(ENDPOINT)
        assert result.status_code == 422 and "inventory evidence read limit" in result.text
    monkeypatch.setattr(security_graph, "MAX_EDGES", 0)
    limited = client.get(ENDPOINT)
    assert limited.status_code == 422
    assert limited.json() == {"detail": "Security graph exceeds the 0-edge limit"}


def test_workspace_graph_retains_unknown_counts_after_source_removal(workspace):
    client, app, _, root = workspace
    sign_in(client)
    observed = root / "observed"
    observed.mkdir()
    (observed / "resource.txt").write_text("observed")
    source = make_source(client, "local_directory", "Directory", path=str(observed))
    inventory = sync_and_drain(client, app, source["id"])["inventory_id"]
    deleted = client.delete(f"/api/data-sources/{source['id']}")
    assert deleted.status_code in (200, 204), deleted.text
    assert client.get(f"/api/inventories/{inventory}").status_code == 200
    graph = client.get(ENDPOINT, params={"status": "all"})
    assert graph.status_code == 200, graph.text
    result = graph.json()
    assert all(node["id"] != source["id"] for node in result["nodes"])
    coverage = result["coverage"]
    assert coverage["missing_evidence_relationships"] > 0
    assert coverage["unresolved_relationships"] > 0
    assert coverage["stored_relationships"] == (
        coverage["projected_relationships"] + coverage["missing_evidence_relationships"] +
        coverage["unresolved_relationships"])


def test_provenance_agrees_across_scopes_after_source_deletion(workspace):
    """F-B: after the promoting run/source is deleted, the surviving
    promotion edges classify "unknown" in BOTH scopes. Before deletion
    they classify observed in both (the run link is present); after
    deletion the run link is gone and neither scope may claim the fact
    was an import declaration — the inventory scope used to, the
    workspace scope never did."""
    client, app, _, root = workspace
    sign_in(client)
    observed = root / "observed"
    observed.mkdir()
    (observed / "resource.txt").write_text("observed")
    source = make_source(client, "local_directory", "Directory", path=str(observed))
    inventory = sync_and_drain(client, app, source["id"])["inventory_id"]

    def _promotion_edges(graph):
        return [e for e in graph["edges"]
                if e["provenance"]["evidence_kind"] == "inventory"
                and e["provenance"]["producer"] == "cloud_import"]

    inv_before = _graph(client, inventory)
    ws_before = client.get(ENDPOINT, params={"status": "all"}).json()
    assert _promotion_edges(inv_before), inv_before["edges"]
    assert _promotion_edges(ws_before), ws_before["edges"]
    assert {e["provenance"]["classification"] for e in _promotion_edges(inv_before)} == {"observed"}
    assert {e["provenance"]["classification"] for e in _promotion_edges(ws_before)} == {"observed"}

    deleted = client.delete(f"/api/data-sources/{source['id']}")
    assert deleted.status_code in (200, 204), deleted.text
    inv_after = _graph(client, inventory)
    ws_after = client.get(ENDPOINT, params={"status": "all"}).json()
    inv_edges = _promotion_edges(inv_after)
    ws_edges = _promotion_edges(ws_after)
    assert inv_edges, inv_after["edges"]
    assert ws_edges, ws_after["edges"]
    assert {e["provenance"]["classification"] for e in inv_edges} == {"unknown"}
    assert {e["provenance"]["classification"] for e in ws_edges} == {"unknown"}
    # The same surviving edges, classified the same way, in both scopes.
    assert {e["id"] for e in inv_edges} == {e["id"] for e in ws_edges}


def test_workspace_roles_reviewer_and_collaborator_can_read(workspace):
    """F-H: reviewer and collaborator both read the workspace route 200,
    mirroring test_roles_reviewer_and_collaborator_can_read for the
    inventory route."""
    client, app, _, _ = workspace
    sign_in(client)
    _import(client, [_res("i-1")])
    add_collaborator(client, "collab@example.test")
    member = client.post("/api/team", json={"name": "Reviewer", "email": "rev@example.test",
                                            "password": "Reviewer passphrase 42", "role": "reviewer"})
    assert member.status_code == 201, member.text
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    assert client.get(ENDPOINT).status_code == 200
    login_as(client, "rev@example.test", "Reviewer passphrase 42")
    assert client.get(ENDPOINT).status_code == 200


def test_file_based_sbom_provenance_matches_in_both_scopes(workspace):
    client, app, _, root = workspace
    sign_in(client)
    path = root / "sbom.json"
    path.write_text(
        '{"bomFormat":"CycloneDX","components":[{"name":"fixture","version":"1.0",'
        '"purl":"pkg:pypi/fixture@1.0"}]}'
    )
    source = make_source(client, "sbom_import", "File evidence", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    for url in (ENDPOINT, f"/api/v4/inventories/{run['inventory_id']}/security-graph"):
        response = client.get(url)
        assert response.status_code == 200, response.text
        assert response.json()["edges"]
        assert {edge["provenance"]["classification"] for edge in response.json()["edges"]} == {
            "imported_declaration",
        }


def test_workspace_attribution_changes_when_freshness_changes(workspace):
    import hashlib
    import json

    client, app, _, root = workspace
    sign_in(client)
    directory = root / "source"
    directory.mkdir()
    (directory / "resource.txt").write_text("evidence")
    source = make_source(client, "local_directory", "Directory", path=str(directory))
    sync_and_drain(client, app, source["id"])
    first = client.get(ENDPOINT).json()
    again = client.get(ENDPOINT).json()
    assert first["attribution"] == again["attribution"]

    for path in (ENDPOINT, f"/api/v4/graph/DATA_SOURCE/{source['id']}"):
        response = client.get(path)
        assert response.status_code == 200, response.text
        body = response.json()
        payload = {key: value for key, value in body.items() if key not in ("as_of", "attribution")}
        exact = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        assert body["attribution"]["projection_sha256"] == hashlib.sha256(exact.encode()).hexdigest()
    import time
    with app.state.session_factory() as db:
        changed = workspace_graph.workspace_security_graph(
            db, now=time.time() + 8 * 86400, status="active", evidence_kind=None)
    assert changed["attribution"]["projection_sha256"] != first["attribution"]["projection_sha256"]
    assert any(edge["freshness"] == "stale" for edge in changed["edges"])


def test_stale_grype_scan_retains_findings_without_renewing_advisory_edges(workspace, monkeypatch):
    import time

    from backend.app.data_collection import sbom

    client, app, _, root = workspace
    sign_in(client)
    release = root / "release"
    release.mkdir()
    (release / "requirements.txt").write_text("requests==2.28.0\n")
    now = time.time()
    built = now - 86400
    finding = {"advisory_id": "GHSA-9hjg-9r4m-mvj7", "component_name": "requests",
               "component_version": "2.28.0", "component_purl": "pkg:pypi/requests@2.28.0"}
    monkeypatch.setattr(sbom, "detect_scanner", lambda: ("grype", "fixture"))
    monkeypatch.setattr(sbom, "run_external_scan", lambda *args, **kwargs: ([finding], built))

    def collect():
        created = client.post("/api/sbom-scans", json={"target": str(release)})
        assert created.status_code == 201, created.text
        from backend.tests.gate_helpers import drain
        assert drain(app) >= 1
        return client.get(f"/api/sbom-scans/{created.json()['id']}").json()

    first = collect()
    assert first["status"] == "completed"
    built = now + 3600
    stale = collect()
    assert stale["status"] == "unknown" and stale["advisory_stale"]
    assert stale["finding_count"] == 1
    active = client.get(ENDPOINT, params={"evidence_kind": "sbom_scan"}).json()
    [advisory] = [edge for edge in active["edges"] if edge["type"] == "AFFECTS"]
    assert advisory["provenance"]["evidence_id"] == first["id"]
    for scan in (first, stale):
        response = client.post(f"/api/sbom-scans/{scan['id']}/rederive")
        assert response.status_code == 200, response.text
    active = client.get(ENDPOINT, params={"evidence_kind": "sbom_scan"}).json()
    assert [edge for edge in active["edges"] if edge["type"] == "AFFECTS"] == [advisory]
    with app.state.session_factory() as db:
        expired = workspace_graph.workspace_security_graph(
            db, now=now + 6 * 86400 + 10, status="active", evidence_kind="sbom_scan")
    [expired_advisory] = [edge for edge in expired["edges"] if edge["type"] == "AFFECTS"]
    assert expired_advisory["freshness"] == "stale"
