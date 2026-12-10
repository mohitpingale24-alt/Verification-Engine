import sys

import pytest

from backend.app.data_collection import mac_interfaces
from backend.tests.gate_helpers import make_source, sign_in, sync_and_drain, workspace


def test_interface_parser_keeps_prefixes_and_omits_link_layer_metadata():
    seen = mac_interfaces.parse_interfaces(
        "en0: flags=3<UP,BROADCAST> mtu 1500\n"
        "\tether 00:11:22:33:44:55\n"
        "\tinet 192.0.2.2 netmask 0xffffff00\n"
        "\tinet6 fe80::1%en0 prefixlen 64 scopeid 0x2\n"
    )
    assert seen == [{"name": "en0", "up": True, "loopback": False,
                     "prefixes": ["192.0.2.2/24", "fe80::1/64"]}]


@pytest.mark.parametrize("record", [
    "\tinet 192.0.2.2 netmask 0xffffff00",
    "en0: flags=3<UP>\n\tinet 192.0.2.2 netmask 0xffff00ff",
    "en0: flags=3<UP>\n\tinet6 fe80::1%en1 prefixlen 64",
])
def test_interface_parser_fails_closed_on_invalid_observation(record):
    with pytest.raises(mac_interfaces.InterfaceEvidenceError):
        mac_interfaces.parse_interfaces(record)


@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS local interface metadata")
def test_real_loopback_interface_flows_through_collection_and_graph(workspace):
    client, app, _, _ = workspace
    sign_in(client)
    body = {"kind": "mac_interfaces", "name": "Local configuration"}
    for target in ({"path": "/tmp"}, {"dsn": "postgresql://example.test/test"}, {"interface": "lo0"}):
        assert client.post("/api/data-sources", json={**body, **target}).status_code == 422
    source = make_source(client, **body)
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    identity = "local://network_interface/mac-collector/lo0"
    inventory = client.get(f"/api/inventories/{run['inventory_id']}")
    assert inventory.status_code == 200
    loopback = next(record for record in inventory.json()["payload"]["resources"]
                    if record["id"] == identity)
    assert loopback["properties"]["scope"] == "local_configuration"
    assert loopback["properties"]["loopback"] is True
    assert "127.0.0.1/8" in loopback["properties"]["prefixes"]
    graph = client.get(f"/api/v4/inventories/{run['inventory_id']}/security-graph")
    assert graph.status_code == 200
    node = next(node for node in graph.json()["nodes"] if node["id"] == identity)
    assert node["kind"] == "network_interface"
    assert node["attributes"]["observation"] == "interface_configuration"
    assert node["attributes"]["loopback"] is True
    assert "127.0.0.1/8" in node["attributes"]["prefixes"]

    imported = client.post("/api/inventories/import", json={
        "name": "Unverified network declaration", "payload": inventory.json()["payload"],
    })
    assert imported.status_code == 201
    imported_graph = client.get(f"/api/v4/inventories/{imported.json()['id']}/security-graph").json()
    node = next(node for node in imported_graph["nodes"] if node["id"] == identity)
    assert "attributes" not in node
