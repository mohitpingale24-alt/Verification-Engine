from backend.tests.test_application import sign_in, workspace
from backend.tests.test_v4_security_graph import _cloud_import


def test_counterfactual_evaluates_persisted_graph_without_writing(workspace, tmp_path):
    client, app, _ = workspace
    unsigned = client.post("/api/v4/inventories/x/defensive-counterfactual",
                           json={"remove_edge_ids": ["edge"]})
    assert unsigned.status_code == 401
    sign_in(client)
    snapshot_id = _cloud_import(client, app, tmp_path)
    graph_url = f"/api/v4/inventories/{snapshot_id}/security-graph"
    before = client.get(graph_url).json()
    edge = before["edges"][0]
    response = client.post(f"/api/v4/inventories/{snapshot_id}/defensive-counterfactual",
                           json={"remove_edge_ids": [edge["id"]]})
    assert response.status_code == 200, response.text
    assert response.json()["schema_version"] == 7
    assert response.json()["counterfactual"] is True
    assert response.json()["delta"]["remove_edge_ids"] == [edge["id"]]
    assert client.get(graph_url).json()["edges"] == before["edges"]


def test_defensive_counterfactual_passes_a_deadline(workspace, tmp_path, monkeypatch):
    import time

    from backend.app import counterfactuals

    client, app, _ = workspace
    seen = {}

    def capturing_counterfactual(graph, **kwargs):
        seen.update(kwargs)
        return {"schema_version": 7, "counterfactual": True,
                "delta": {"remove_edge_ids": [], "add_edges": []}}

    monkeypatch.setattr(counterfactuals, "counterfactual", capturing_counterfactual)
    sign_in(client)
    snapshot_id = _cloud_import(client, app, tmp_path)
    graph_url = f"/api/v4/inventories/{snapshot_id}/security-graph"
    edge = client.get(graph_url).json()["edges"][0]
    started = time.monotonic()
    response = client.post(f"/api/v4/inventories/{snapshot_id}/defensive-counterfactual",
                           json={"remove_edge_ids": [edge["id"]]})
    assert response.status_code == 200, response.text
    assert "deadline" in seen, "defensive-counterfactual must bound the run with a deadline"
    assert isinstance(seen["deadline"], float)
    assert started <= seen["deadline"] <= started + 11
