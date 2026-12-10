from backend.tests.exposure_graph_fixture import p7_graph, workspace


def test_posture_counts_attributed_exposure_by_severity_and_freshness(p7_graph):
    client, graph = p7_graph
    response = client.get(f"/api/v4/inventories/{graph['inventory']['id']}/security-posture")
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["observation_status"] == "findings_present"
    assert result["exposure_by_severity"] == {"high": 1, "medium": 1}
    assert result["exposure_by_freshness"] == {"fresh": 1, "stale": 1}
    assert result["coverage"]["release_findings"] == 2
    assert result["graph_fingerprint"] == graph["attribution"]["projection_sha256"]
