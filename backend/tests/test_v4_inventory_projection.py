from backend.app.database import Inventory
from backend.tests.gate_helpers import add_collaborator, login_as, sign_in, workspace
from backend.tests.test_v4_security_graph import _import, _graph


def test_inventory_read_role_cannot_access_policy_and_configuration(workspace):
    client, app, _, _ = workspace
    assert client.get("/api/inventories/missing").status_code == 401
    assert client.get("/api/inventories/missing/configuration").status_code == 401
    sign_in(client)
    account = "123456789012"
    role = f"arn:aws:iam::{account}:role/Restore"
    planted = "AKIAABCDEFGHIJKLMNOP"
    inventory_id = _import(
        client,
        [
            {"id": "i-restore", "type": "ec2_instance", "name": planted,
             "account_id": account, "region": "us-east-1",
             "properties": {"endpoint": "internal.example"}, "tags": {"Team": "Restore"}},
            {"id": role, "type": "iam_role", "name": "Restore", "account_id": account,
             "region": "", "properties": {"arn": role, "credential": "private"}},
            {"id": "interface", "type": "network_interface", "name": "Primary",
             "account_id": account, "region": "us-east-1",
             "properties": {"prefixes": ["192.0.2.0/24"], "internal": "private",
                            "evidence_source": {"restricted": "private"}}},
        ],
        principals=[{"arn": role, "name": "Restore", "account_id": account,
                     "identity_policies": [{"Statement": []}],
                     "permissions_boundary": {"Statement": []},
                     "trust_policy": {"Statement": []}, "session_policies": [{"Statement": []}],
                     "coverage": {"identity_policies_complete": True}}],
    )
    url = f"/api/inventories/{inventory_id}"
    owner = client.get(url + "/configuration").json()
    assert owner["payload_view"] == "configuration"
    assert owner["payload"]["principals"][0]["trust_policy"] == {"Statement": []}
    assert owner["payload"]["resources"][0]["properties"] == {"endpoint": "internal.example"}

    summary = client.get(f"{url}?summary=true").json()
    assert summary["payload_view"] == "summary"
    assert sorted(summary["payload"]["principals"][0]) == ["account_id", "arn", "name"]
    resource, iam_role, interface = summary["payload"]["resources"]
    assert set(resource) == {"id", "type", "name", "account_id", "region"}
    assert iam_role["properties"] == {"arn": role}
    assert interface["properties"] == {"prefixes": ["192.0.2.0/24"]}
    assert resource["name"] == "[redacted]"
    graph = _graph(client, inventory_id)
    assert role in {node["id"] for node in graph["nodes"] if node["type"] == "PRINCIPAL"}

    with app.state.session_factory() as db:
        stored = db.get(Inventory, inventory_id).payload
        assert stored["resources"][0]["name"] == planted
        assert stored["principals"][0]["trust_policy"] == {"Statement": []}

    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    assert client.get(url).json() == summary
    assert client.get(url + "/configuration").status_code == 403
    assert planted not in client.get(url + "/twin").text
