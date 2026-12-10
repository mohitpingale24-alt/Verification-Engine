import os
import socket
import sys

import pytest

from backend.app.data_collection import mac_listeners as collection
from backend.tests.gate_helpers import (add_collaborator, login_as, make_source, sign_in,
                                        sync_and_drain, workspace)


def test_listener_parser_distinguishes_binding_scope():
    output = "p7\nf12\nn[::1]:8021\nf13\nn*:8080\nf14\nn127.0.0.1:8021\nf15\nn192.0.2.1:7100\n"
    rows = collection._parse_listeners(output, {7})
    assert {row["binding"] for row in rows} == {"loopback", "wildcard", "specific"}
    assert {row["protocol"] for row in rows} == {"tcp"}
    assert len(rows) == 4


@pytest.mark.parametrize("output", ["p8\nf12\nn127.0.0.1:8021", "n*:25",
                                    "p7\nf12\nn*:99999", "p7\nf12\nnexample.invalid:25"])
def test_listener_parser_refuses_unattributed_or_invalid_endpoints(output):
    with pytest.raises(collection.ListenerCollectionError):
        collection._parse_listeners(output, {7})


def test_listener_scope_limit_precedes_subprocess(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("Process was invoked despite an invalid PID scope")
    monkeypatch.setattr(collection, "_run", unexpected)
    for invalid in [[], [0], [True], range(1, 18), ["7,8"]]:
        with pytest.raises(collection.ListenerCollectionError, match="process IDs"):
            collection.collect_mac_listeners(invalid)


def test_listener_budget_is_fail_closed(monkeypatch):
    monkeypatch.setattr(collection, "MAX_LISTENERS", 1)
    with pytest.raises(collection.ListenerCollectionError, match="socket limit"):
        collection._parse_listeners("p7\nf12\nn*:10\nf13\nn*:11", {7})


@pytest.mark.skipif(sys.platform != "darwin", reason="requires the macOS system lsof")
def test_collects_real_loopback_listener_for_selected_process():
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        observed = collection.collect_mac_listeners([os.getpid()])
    assert observed["selected_pids"] == [os.getpid()]
    assert observed["pids_without_observed_listeners"] == []
    assert {"pid": os.getpid(), "address": "127.0.0.1", "port": port,
            "protocol": "tcp", "binding": "loopback"} in observed["listeners"]


@pytest.mark.parametrize("kind", ["mac_listeners", "mac_process_identity"])
def test_mac_sources_reject_targets_and_require_owner(workspace, kind):
    client, _, _, _ = workspace
    sign_in(client)
    body = {"kind": kind, "name": "Mac application"}
    for target in ({"path": "/tmp"}, {"dsn": "postgresql://localhost/test"}, {"pid": 1}):
        assert client.post("/api/data-sources", json={**body, **target}).status_code == 422
    source = make_source(client, **body)
    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    assert client.post("/api/data-sources", json=body).status_code == 403
    for action in ("test", "sync"):
        assert client.post(f"/api/data-sources/{source['id']}/{action}").status_code == 403


@pytest.mark.skipif(sys.platform != "darwin", reason="requires the macOS system lsof")
def test_real_mac_listener_reaches_inventory_and_security_graph(workspace):
    client, app, _, _ = workspace
    sign_in(client)
    source = make_source(client, "mac_listeners", "Mac application")
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        probe = client.post(f"/api/data-sources/{source['id']}/test")
        assert probe.status_code == 200, probe.text
        assert probe.json()["status"] == "ok", probe.text
        run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    response = client.get(f"/api/inventories/{run['inventory_id']}")
    assert response.status_code == 200, response.text
    resource_id = f"local://service/mac-collector/tcp/127.0.0.1:{port}"
    resource = next(resource for resource in response.json()["payload"]["resources"]
                    if resource["id"] == resource_id)
    assert resource["properties"] == {
        "address": "127.0.0.1", "port": port, "protocol": "tcp", "binding": "loopback",
        "scope": "collection_process", "evidence_source": "system_lsof",
    }
    graph = client.get(f"/api/v4/inventories/{run['inventory_id']}/security-graph")
    assert graph.status_code == 200, graph.text
    node = next(node for node in graph.json()["nodes"] if node["id"] == resource_id)
    assert node["kind"] == "service"
    assert node["attributes"] == {
        "observation": "tcp_listener", "address": "127.0.0.1", "port": port,
    }
