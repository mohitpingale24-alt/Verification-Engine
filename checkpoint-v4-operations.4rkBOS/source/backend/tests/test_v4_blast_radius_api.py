from backend.tests.test_application import sign_in, workspace
from backend.tests.exposure_graph_fixture import p7_graph
from backend.tests.test_v4_security_graph import _cloud_import


def test_blast_radius_reuses_saved_inventory_and_reports_missing_evidence(workspace, tmp_path):
    client, app, _ = workspace
    url = "/api/v4/inventories/missing/blast-radius"
    query = {"advisory_id": "CVE-2021-44228"}
    assert client.get(url, params=query).status_code == 401
    sign_in(client)
    assert client.get(url, params=query).status_code == 404
    inventory = _cloud_import(client, app, tmp_path)
    response = client.get(f"/api/v4/inventories/{inventory}/blast-radius", params=query)
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["scope"] == "vulnerability_blast_radius"
    assert result["coverage"]["findings"] == 0
    assert result["note"]
    assert result["advisory_freshness"] == "unknown"
    assert all(not members for members in result["affected"].values())



def test_blast_radius_api_preserves_upstream_freshness(p7_graph):
    client, graph = p7_graph
    response = client.get(f"/api/v4/inventories/{graph['inventory']['id']}/blast-radius",
                          params={"advisory_id": "PYSEC-2023-74"})
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["advisory_freshness"] == "stale"
    assert [member["freshness"] for member in result["affected"]["workloads"]] == ["stale"]
    assert [member["freshness"] for member in result["affected"]["scans"]] == ["stale"]
