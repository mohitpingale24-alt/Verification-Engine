import sys

import pytest

from backend.app.data_collection import mac_service_identity
from backend.app.data_collection.mac_service_identity import (
    ServiceIdentityError, parse_service_list, parse_service_record)
from backend.tests.gate_helpers import make_source, sign_in, sync_and_drain, workspace

DOMAIN_DUMP = """system = {
\tactive count = 1
\tservices = {
\t\t54109\t0\totelcol-sumo
\t\t0\t-\tcom.example.daemon
\t\t123\t0\tcom.example.helper
\t}
}
"""

FULL_RECORD = """system/com.example.daemon = {
\tactive count = 1
\tpath = /Library/LaunchDaemons/com.example.daemon.plist
\ttype = LaunchDaemon
\tstate = running
\tprogram = /usr/local/bin/example-daemon
\targuments = {
\t\t/usr/local/bin/example-daemon
\t\t--config
\t\t/etc/example-daemon/config.yaml
\t}
\tstdout path = /var/log/example-daemon/example-daemon.log
\tstderr path = /var/log/example-daemon/example-daemon.log
\tdefault environment = {
\t\tPATH => /usr/bin:/bin:/usr/sbin:/sbin
\t}
\tenvironment = {
\t\tEXAMPLE_INSTALLATION_TOKEN=SECRET-TOKEN-123 =>
\t\tXPC_SERVICE_NAME => com.example.daemon
\t}
\tdomain = system
\tusername = _example-daemon
\tgroup = _example-daemon
\tminimum runtime = 10
\texit timeout = 5
\truns = 1
\tpid = 54109
\tlast exit code = (never exited)
\tspawn type = daemon (3)
\tjetsam priority = 40
	jetsam memory limit (active) = (unlimited)
	jetsam memory limit (inactive) = (unlimited)
\tsubmitted job. ignore execute allowed
\tcpumon = default
\tprobabilistic guard malloc policy = {
\t\tactivation rate = 1/1000
\t\tsample rate = 1/0
\t}
\tproperties = keepalive | runatload
}
"""

INFERRED_RECORD = """system/com.example.agent = {
\tactive count = 0
\tpath = /Library/LaunchDaemons/com.example.agent.plist
\ttype = LaunchDaemon
\tstate = waiting
\targuments = {
\t\t/bin/sh
\t\t-c
\t\texit 1
\t}
\tdomain = system
\tproperties = keepalive | inferred program
}
"""

NO_ACCOUNT_RECORD = """system/com.example.plain = {
\tactive count = 0
\tpath = /System/Library/LaunchDaemons/com.example.plain.plist
\ttype = LaunchDaemon
\tstate = waiting
\tprogram = /usr/libexec/example-plain
\tdomain = system
}
"""


def test_service_list_keeps_labels_only():
    assert parse_service_list(DOMAIN_DUMP) == [
        "com.example.daemon", "com.example.helper", "otelcol-sumo"]


def test_service_record_keeps_program_state_and_account():
    seen = parse_service_record(FULL_RECORD)
    assert seen == {
        "label": "com.example.daemon",
        "program": "/usr/local/bin/example-daemon",
        "program_inferred": False,
        "state": "running",
        "type": "LaunchDaemon",
        "path": "/Library/LaunchDaemons/com.example.daemon.plist",
        "domain": "system",
        "username": "_example-daemon",
        "group": "_example-daemon",
    }
    assert "SECRET-TOKEN-123" not in str(seen)
    assert "EXAMPLE_INSTALLATION_TOKEN" not in str(seen)
    assert "config.yaml" not in str(seen)


def test_service_record_infers_program_from_arguments():
    seen = parse_service_record(INFERRED_RECORD)
    assert seen == {
        "label": "com.example.agent",
        "program": "/bin/sh",
        "program_inferred": True,
        "state": "waiting",
        "type": "LaunchDaemon",
        "path": "/Library/LaunchDaemons/com.example.agent.plist",
        "domain": "system",
    }


def test_service_record_without_account_reports_only_what_is_present():
    seen = parse_service_record(NO_ACCOUNT_RECORD)
    assert seen == {
        "label": "com.example.plain",
        "program": "/usr/libexec/example-plain",
        "program_inferred": False,
        "state": "waiting",
        "type": "LaunchDaemon",
        "path": "/System/Library/LaunchDaemons/com.example.plain.plist",
        "domain": "system",
    }
    assert "username" not in seen
    assert "group" not in seen


def test_service_record_with_inferred_program_line_and_property():
    record = FULL_RECORD.replace(
        "properties = keepalive | runatload",
        "properties = keepalive | runatload | inferred program")
    seen = parse_service_record(record)
    assert seen["program"] == "/usr/local/bin/example-daemon"
    assert seen["program_inferred"] is True


@pytest.mark.parametrize("record", [
    "com.example.daemon = {\n\tprogram = /bin/daemon\n}",
    "gui/501/com.example.daemon = {\n\tprogram = /bin/daemon\n}",
    "system/com.example.daemon = {\n\tprogram = /bin/daemon\n",
    "system/com.example.daemon = {\n\tprogram = /bin/daemon\n}\n\tprogram = /bin/other\n",
    "system/com.example.daemon = {\n\tstate = waiting\n}",
    "system/com.example.daemon = {\n\tprogram = \n}",
    "system/com.example.daemon = {\n\tprogram = /bin/daemon\n\tprogram = /bin/other\n}",
    "system/com.example.daemon = {\n\tprogram = /bin/daemon\n\tusername = bad name\n}",
    "system/com.example.daemon = {\n\tprogram = /bin/daemon\n\tdomain = gui/501 [100019]\n}",
    "system/com.example.daemon = {\n\tprogram = /bin/daemon\n\tstate = run{ning\n}",
    "system/com.example.daemon = {\n\tprogram = /bin/daemon\n\tpath = relative/path.plist\n}",
    "system/com.example.daemon = {\n\tprogram = /bin/daemon\n\tstate = waiting\n\tstate = running\n}",
    "",
])
def test_service_record_fails_closed_on_invalid_observation(record):
    with pytest.raises(ServiceIdentityError):
        parse_service_record(record)


@pytest.mark.parametrize("dump", [
    "",
    "system = {\n\tactive count = 1\n}\n",
    "system = {\n\tservices = {\n\t\t0\t-\tcom.example.daemon\n\t}\n",
    "system = {\n\tservices = {\n\t\t0\t-\tcom.example.daemon\n\t}\n\tservices = {\n\t\t0\t-\tcom.example.other\n\t}\n}\n",
    "system = {\n\tservices = {\n\t}\n}\n",
    "system = {\n\tservices = {\n\t\t0\t-\tcom.example.daemon\n\t\t0\t-\tcom.example.daemon\n\t}\n}\n",
    "system = {\n\tservices = {\n\t\t0\tcom.example.daemon\n\t}\n}\n",
    "system = {\n\tservices = {\n\t\tbad\t-\tcom.example.daemon\n\t}\n}\n",
    "system = {\n\tservices = {\n\t\t0\t-\tbad label\n\t}\n}\n",
    "services = {\n\t0\t-\tcom.example.daemon\n}\n",
])
def test_service_list_fails_closed_on_invalid_observation(dump):
    with pytest.raises(ServiceIdentityError):
        parse_service_list(dump)


def test_service_list_fails_closed_over_the_service_cap():
    lines = "".join(f"\t\t0\t-\tcom.example.svc{i:03d}\n" for i in range(513))
    with pytest.raises(ServiceIdentityError):
        parse_service_list(f"system = {{\n\tservices = {{\n{lines}\t}}\n}}\n")


def test_service_list_accepts_parenthesised_status_tokens():
    # Verbatim lines from a macOS 15 system dump (429 services): 126
    # carry (pe) and one carries (jt) in the status column. Only the
    # label is retained; the token shape is validated, not kept.
    dump = (
        "system = {\n"
        "\tservices = {\n"
        "\t\t   48431   (pe) \tcom.apple.lskdd\n"
        "\t\t       0   (pe) \tcom.apple.kernelmanager_helper\n"
        "\t\t       0   (jt) \tcom.example.daemon\n"
        "\t}\n"
        "}\n"
    )
    assert parse_service_list(dump) == [
        "com.apple.kernelmanager_helper", "com.apple.lskdd", "com.example.daemon"]


def test_service_record_accepts_event_trigger_arrow_blocks():
    # Real shape from com.apple.AppSSODaemon (macOS 15): event-trigger
    # entries open with "label => {", not "key = {". The brace still
    # opens a block; missing it ends the record early and everything
    # after it reads as content after its close.
    record = (
        "system/com.example.daemon = {\n"
        "\tpath = /Library/LaunchDaemons/com.example.daemon.plist\n"
        "\ttype = LaunchDaemon\n"
        "\tstate = running\n"
        "\tprogram = /usr/local/bin/example-daemon\n"
        "\tevent triggers = {\n"
        "\t\tcom.example.trigger => {\n"
        "\t\t\tkeepalive = 0\n"
        "\t\t\tdescriptor = {\n"
        "\t\t\t\t\"Name\" => \"com.example.trigger\"\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "\t}\n"
        "\tdomain = system\n"
        "\tproperties = keepalive | inferred program\n"
        "}\n"
    )
    seen = parse_service_record(record)
    assert seen["label"] == "com.example.daemon"
    assert seen["program"] == "/usr/local/bin/example-daemon"
    assert seen["program_inferred"] is True
    assert seen["domain"] == "system"
    assert seen["state"] == "running"


def test_service_record_accepts_arrow_close_brace():
    # Real shape from com.apple.nesessionmanager (macOS 15): a descriptor
    # entry closes its block on the same line, '"key" => }'. A line with
    # no "key = " match can still carry a structural brace; ignoring it
    # leaves the depth one high and the record reads as unclosed.
    record = (
        "system/com.example.daemon = {\n"
        "\tpath = /Library/LaunchDaemons/com.example.daemon.plist\n"
        "\ttype = LaunchDaemon\n"
        "\tstate = running\n"
        "\tprogram = /usr/local/bin/example-daemon\n"
        "\tevent triggers = {\n"
        "\t\tcom.example.trigger => {\n"
        "\t\t\tkeepalive = 0\n"
        "\t\t\tdescriptor = {\n"
        "\t\t\t\t\"handles-array\" => [\n"
        "\t\t\t\t\t0 = {\n"
        "\t\t\t\t\t\t\"type\" => 1\n"
        "\t\t\t\t\t}\n"
        "\t\t\t\t\t1 = {\n"
        "\t\t\t\t\t\t\"configuration-identifier\" => \t}\n"
        "\t\t\t\t]\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "\t}\n"
        "\tdomain = system\n"
        "}\n"
    )
    seen = parse_service_record(record)
    assert seen["label"] == "com.example.daemon"
    assert seen["program"] == "/usr/local/bin/example-daemon"
    assert seen["domain"] == "system"
    assert seen["state"] == "running"


@pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS launchd service records")
def test_real_system_services_flow_through_collection_and_graph(workspace):
    client, app, _, _ = workspace
    sign_in(client)
    body = {"kind": "mac_service_identity", "name": "Local services"}
    for target in ({"path": "/tmp"}, {"dsn": "postgresql://example.test/test"}, {"service": "com.example.daemon"}):
        assert client.post("/api/data-sources", json={**body, **target}).status_code == 422
    source = make_source(client, **body)
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    inventory = client.get(f"/api/inventories/{run['inventory_id']}")
    assert inventory.status_code == 200
    services = [record for record in inventory.json()["payload"]["resources"]
                if record["type"] == "service"]
    assert services, inventory.json()["payload"]["resources"]
    for service in services:
        assert service["id"].startswith("local://service/mac-collector/")
        assert service["properties"]["scope"] == "local_configuration"
        assert service["properties"]["label"]
        assert service["properties"]["program"]
        assert "environment" not in service["properties"]
        assert "arguments" not in service["properties"]
    graph = client.get(f"/api/v4/inventories/{run['inventory_id']}/security-graph")
    assert graph.status_code == 200
    assert graph.json()["schema_version"] == 7
    nodes = [node for node in graph.json()["nodes"] if node["type"] == "SERVICE_IDENTITY"]
    assert nodes
    assert {node["id"] for node in nodes} == {service["id"] for service in services}
    assert all(node["kind"] == "service_identity" for node in nodes)
    node = nodes[0]
    entity_url = f"/api/v4/graph/SERVICE_IDENTITY/{node['id']}"
    entity = client.get(entity_url)
    assert entity.status_code == 200, entity.text
    assert any(edge["type"] == "COLLECTED_FROM" for edge in entity.json()["edges"])
    workspace_graph = client.get("/api/v4/security-graph").json()
    assert any(item["type"] == "SERVICE_IDENTITY" for item in workspace_graph["nodes"])
    assert client.get("/api/v4/graph/SERVICE_IDENTITY/not-launchd").status_code == 422

    imported = client.post("/api/inventories/import", json={
        "name": "Imported service-shaped records", "payload": inventory.json()["payload"],
    })
    assert imported.status_code == 201, imported.text
    imported_graph = client.get(f"/api/v4/inventories/{imported.json()['id']}/security-graph").json()
    assert any(item["id"] == node["id"] and item["type"] == "RESOURCE"
               for item in imported_graph["nodes"])
    assert all(item["type"] != "SERVICE_IDENTITY" for item in imported_graph["nodes"])

    deleted = client.delete(f"/api/data-sources/{source['id']}")
    assert deleted.status_code == 204, deleted.text
    historical = client.get(f"/api/v4/inventories/{run['inventory_id']}/security-graph")
    assert historical.status_code == 200, historical.text
    assert any(item["type"] == "SERVICE_IDENTITY" for item in historical.json()["nodes"])
    assert client.get(entity_url).json()["edges"] == []
