import json
from urllib.parse import quote

from sqlalchemy import select

from backend.app import security_graph
from backend.app.database import DomainRelationship
from backend.tests.gate_helpers import (
    add_collaborator,
    login_as,
    make_source,
    sign_in,
    sync_and_drain,
    workspace,
)
from backend.tests.test_v4_security_graph import (
    _cloud_import, _cloud_payload, _import, _pin_osv_branch, _res, _run_scan,
)


def _entity_url(kind, identity):
    return f"/api/v4/graph/{kind}/{quote(identity, safe='')}"


def test_advisory_entity_projects_direction_staleness_and_unknown_legs(workspace, tmp_path):
    client, app, settings, _ = workspace
    sign_in(client)
    release = tmp_path / "release"
    release.mkdir()
    (release / "requirements.txt").write_text("requests==2.28.0\n")
    _cloud_import(client, app, tmp_path, str(release))
    _run_scan(client, app, settings, str(release))
    advisory = "GHSA-9hjg-9r4m-mvj7"
    with app.state.session_factory() as db:
        edge = db.scalar(select(DomainRelationship).where(
            DomainRelationship.source_id == advisory, DomainRelationship.rel_type == "AFFECTS"))
        edge.last_verified_at = 1.0
        db.commit()

    response = client.get(_entity_url("ADVISORY", advisory))
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["entity"] == {"type": "ADVISORY", "id": advisory, "state": "resolved"}
    assert result["advisory_freshness"] == "stale"
    assert result["affected"]["components"] == ["pkg:pypi/requests@2.28.0"]
    assert {item["missing_link"] for item in result["unknown"]} >= {"advisory -> contract/analysis"}
    [edge] = result["edges"]
    assert (edge["type"], edge["direction"], edge["freshness"]) == ("AFFECTS", "outgoing", "stale")
    assert edge["provenance"]["classification"] == "derived_fact"
    component = client.get(_entity_url("COMPONENT", edge["target"]["id"]))
    assert component.status_code == 200, component.text
    same_edge = next(row for row in component.json()["edges"] if row["id"] == edge["id"])
    assert same_edge["direction"] == "incoming"
    assert same_edge["source"] == edge["source"] and same_edge["target"] == edge["target"]


def test_release_entity_has_no_inferred_workload_and_reports_missing_identity(workspace, tmp_path):
    client, app, settings, _ = workspace
    sign_in(client)
    release = tmp_path / "release"
    release.mkdir()
    (release / "requirements.txt").write_text("requests==2.28.0\n")
    _cloud_import(client, app, tmp_path, str(release))
    _run_scan(client, app, settings, str(release))
    identity = f"local://release_artifact/{release}"
    response = client.get(_entity_url("RESOURCE", identity))
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["entity"]["state"] == "resolved"
    assert any(edge["type"] == "HAS_SCAN" for edge in result["edges"])
    assert "release -> workload" in {item["missing_link"] for item in result["unknown"]}
    assert result["affected"]["workloads"] == []
    missing = client.get(_entity_url("RESOURCE", "local://service/absent"))
    assert missing.status_code == 200, missing.text
    assert missing.json()["entity"]["state"] == "unknown"
    assert missing.json()["nodes"] == missing.json()["edges"] == []


def test_entity_projection_auth_input_bounds_and_deleted_endpoint(workspace, monkeypatch):
    client, app, _, root = workspace
    assert client.get(_entity_url("DATA_SOURCE", "unknown")).status_code == 401
    sign_in(client)
    assert client.get(_entity_url("UNSUPPORTED", "unknown")).status_code == 422
    assert client.get(_entity_url("ADVISORY", "unknown")).status_code == 422
    assert client.get(_entity_url("DATA_SOURCE", "unknown"), params={"depth": 2}).status_code == 422
    target = root / "example"
    target.mkdir()
    (target / "object.txt").write_text("local")
    source = make_source(client, "local_directory", "Disposable source", path=str(target))
    sync_and_drain(client, app, source["id"])
    url = _entity_url("DATA_SOURCE", source["id"])
    before = client.get(url)
    assert before.status_code == 200, before.text
    assert before.json()["entity"]["state"] == "resolved"
    assert before.json()["edges"]
    with monkeypatch.context() as limits:
        limits.setattr(security_graph, "MAX_EDGES", 0)
        limited = client.get(url)
        assert limited.status_code == 422
        assert limited.json() == {"detail": "Security graph exceeds the 0-edge limit"}
    assert client.delete(f"/api/data-sources/{source['id']}").status_code in (200, 204)
    after = client.get(url)
    assert after.status_code == 200, after.text
    assert after.json()["entity"]["state"] == "unknown"
    assert after.json()["coverage"]["missing_evidence_relationships"] > 0
    assert after.json()["edges"] == []


def test_entity_roles_reviewer_and_collaborator_can_read(workspace):
    """F-H: reviewer and collaborator both read the entity route 200,
    mirroring test_roles_reviewer_and_collaborator_can_read for the
    inventory route."""
    client, app, _, _ = workspace
    sign_in(client)
    _import(client, [_res("i-1")])
    add_collaborator(client, "collab@example.test")
    member = client.post("/api/team", json={"name": "Reviewer", "email": "rev@example.test",
                                            "password": "Reviewer passphrase 42", "role": "reviewer"})
    assert member.status_code == 201, member.text
    url = _entity_url("RESOURCE", "local://ec2_instance/i-1")
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    assert client.get(url).status_code == 200
    login_as(client, "rev@example.test", "Reviewer passphrase 42")
    assert client.get(url).status_code == 200


def test_release_workload_leg_requires_typed_fresh_incoming_evidence(workspace, tmp_path):
    client, app, _, _ = workspace
    sign_in(client)
    release = str(tmp_path / "release")
    payload = _cloud_payload(release)
    payload["resources"].append({
        "id": "not-a-workload", "name": "Directory", "type": "local_directory",
        "account_id": "local", "region": "local",
    })
    payload["relationships"] += [
        {"source": "not-a-workload", "target": release, "kind": "contains"},
        {"source": release, "target": "i-payments", "kind": "depends_on"},
    ]
    source_file = tmp_path / "relationships.json"
    source_file.write_text(json.dumps(payload))
    source = make_source(client, "cloud_import", "Scoped configuration", path=str(source_file))
    assert sync_and_drain(client, app, source["id"])["status"] == "succeeded"
    url = _entity_url("RESOURCE", f"local://release_artifact/{release}")
    first = client.get(url).json()
    assert "release -> workload" in {item["missing_link"] for item in first["unknown"]}
    assert first["affected"]["workloads"] == []
    payload["relationships"].append({"source": "i-payments", "target": release, "kind": "depends_on"})
    source_file.write_text(json.dumps(payload))
    assert sync_and_drain(client, app, source["id"])["status"] == "succeeded"
    second = client.get(url).json()
    assert "release -> workload" not in {item["missing_link"] for item in second["unknown"]}
    assert second["affected"]["workloads"] == ["local://ec2_instance/i-payments"]
