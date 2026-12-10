import os
import sys

import pytest

from backend.app.data_collection import mac_docker_network
from backend.tests.gate_helpers import (add_collaborator, login_as, make_source, sign_in,
                                        sync_and_drain, workspace)


def test_docker_source_requires_one_full_owner_selected_network(workspace):
    client, _, _, _ = workspace
    sign_in(client)
    body = {"kind": "mac_docker_network", "name": "Disposable network"}
    for target in ({}, {"docker_network_id": "name"}, {"docker_network_id": "a" * 63},
                   {"docker_network_id": "b" * 64, "path": "/var/run/docker.sock"},
                   {"docker_network_id": "b" * 64, "dsn": "tcp://remote.example"}):
        assert client.post("/api/data-sources", json={**body, **target}).status_code == 422
    source = make_source(client, **body, docker_network_id="b" * 64)
    assert source["config_summary"] == {"docker_network_id": "b" * 64}
    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    for action in ("test", "sync"):
        assert client.post(f"/api/data-sources/{source['id']}/{action}").status_code == 403


def test_inspector_rejects_prefix_before_docker_lookup(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("Unexpected Docker invocation for invalid network ID")

    monkeypatch.setattr(mac_docker_network.shutil, "which", unexpected)
    for invalid in (None, "a" * 12, "a" * 64 + "\n", "--help", "example.invalid"):
        with pytest.raises(mac_docker_network.DockerNetworkError, match="full Docker network ID"):
            mac_docker_network.inspect_internal_network(invalid)


@pytest.mark.skipif(sys.platform != "darwin" or not os.getenv("CSX_TEST_DOCKER_NETWORK_ID"),
                    reason="requires an explicitly provisioned disposable Mac Docker network")
def test_mac_docker_network_persists_real_attachment(workspace):
    client, app, _, _ = workspace
    sign_in(client)
    network_id = os.environ["CSX_TEST_DOCKER_NETWORK_ID"]
    container_id = os.environ["CSX_TEST_DOCKER_CONTAINER_ID"]
    source = make_source(client, "mac_docker_network", "Disposable network",
                         docker_network_id=network_id)
    probe = client.post(f"/api/data-sources/{source['id']}/test")
    assert probe.status_code == 200, probe.text
    assert probe.json()["status"] == "ok", probe.text
    assert probe.json()["discovered"] == 2
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    inventory_id = run["inventory_id"]
    network_ref = f"local://docker_network/{network_id}"
    endpoint_ref = f"local://docker_endpoint/{network_id}/{container_id}"
    inventory = client.get(f"/api/inventories/{inventory_id}")
    assert inventory.status_code == 200, inventory.text
    resources = {item["id"]: item for item in inventory.json()["payload"]["resources"]}
    assert set(resources) == {network_ref, endpoint_ref}
    assert resources[network_ref]["properties"]["internal"] is True
    assert resources[endpoint_ref]["properties"]["ipv4"] == os.environ["CSX_TEST_DOCKER_IPV4"]
    graph = client.get(f"/api/v4/inventories/{inventory_id}/security-graph")
    assert graph.status_code == 200, graph.text
    nodes = {(node["type"], node["id"]): node for node in graph.json()["nodes"]}
    assert set(nodes) == {("RESOURCE", network_ref), ("RESOURCE", endpoint_ref),
                         ("INVENTORY", inventory_id), ("COLLECTION_RUN", run["id"]),
                         ("DATA_SOURCE", source["id"])}
    assert nodes["RESOURCE", network_ref]["attributes"]["observation"] == "internal_docker_network"
    assert nodes["RESOURCE", endpoint_ref]["attributes"]["observation"] == "docker_attachment"
    attachment = next(edge for edge in graph.json()["edges"]
                      if edge["type"] == "CONTAINS" and edge["source"]["id"] == network_ref
                      and edge["target"]["id"] == endpoint_ref)
    assert attachment["provenance"]["classification"] == "observed"

    external = make_source(client, "mac_docker_network", "Rejected bridge",
                           docker_network_id=os.environ["CSX_TEST_DOCKER_EXTERNAL_ID"])
    denied = client.post(f"/api/data-sources/{external['id']}/test")
    assert denied.status_code == 200, denied.text
    assert denied.json()["status"] == "failed", denied.text
    assert "internal local bridge" in denied.json()["detail"]
    rejected_run = sync_and_drain(client, app, external["id"])
    assert rejected_run["status"] == "failed"
    assert rejected_run["inventory_id"] is None
