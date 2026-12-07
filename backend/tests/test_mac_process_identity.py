import os
import sys

import pytest

from backend.app.data_collection import adapters
from backend.tests.gate_helpers import make_source, sign_in, sync_and_drain, workspace


def test_process_identity_is_unsupported_outside_macos(monkeypatch):
    monkeypatch.setattr(adapters.sys, "platform", "linux")
    result = adapters.discover("mac_process_identity", {})
    assert result["status"] == "unsupported"
    assert result["resources"] == []


@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS process credentials")
def test_real_process_identity_reaches_inventory_and_security_graph(workspace):
    client, app, _, _ = workspace
    sign_in(client)
    source = make_source(client, "mac_process_identity", "Mac collector identity")
    probe = client.post(f"/api/data-sources/{source['id']}/test")
    assert probe.status_code == 200, probe.text
    assert probe.json()["status"] == "ok", probe.text
    assert probe.json()["discovered"] == 1
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    inventory_id = run["inventory_id"]
    inventory = client.get(f"/api/inventories/{inventory_id}")
    assert inventory.status_code == 200, inventory.text
    resource_id = "local://local_process_identity/mac-collector/credentials"
    resources = inventory.json()["payload"]["resources"]
    assert len(resources) == 1
    assert resources[0]["id"] == resource_id
    assert resources[0]["properties"] == {
        "real_uid": os.getuid(), "effective_uid": os.geteuid(),
        "real_gid": os.getgid(), "effective_gid": os.getegid(),
        "scope": "collection_process", "evidence_source": "posix_process_credentials",
    }

    graph = client.get(f"/api/v4/inventories/{inventory_id}/security-graph")
    assert graph.status_code == 200, graph.text
    nodes = {(node["type"], node["id"]): node for node in graph.json()["nodes"]}
    assert set(nodes) == {("RESOURCE", resource_id), ("INVENTORY", inventory_id),
                          ("COLLECTION_RUN", run["id"]), ("DATA_SOURCE", source["id"])}
    identity = nodes["RESOURCE", resource_id]
    assert identity["kind"] == "local_process_identity"
    assert identity["label"] == "Mac collector identity"
    assert identity["source_record_id"] == resource_id
