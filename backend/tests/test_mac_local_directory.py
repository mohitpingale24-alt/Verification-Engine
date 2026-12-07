from os import getuid
import plistlib
import sys

import pytest

from backend.app.data_collection.mac_local_directory import DirectoryEvidenceError, parse_local_directory
from backend.tests.gate_helpers import make_source, sign_in, sync_and_drain, workspace


def document(*records):
    return plistlib.dumps([
        {"dsAttrTypeStandard:" + key: value for key, value in record.items()}
        for record in records
    ]).decode()


def test_local_directory_reports_primary_listed_and_unresolved_memberships():
    users = document({"RecordName": ["test", "test-alias"], "UniqueID": ["100"],
                      "PrimaryGroupID": ["20"], "HomeDirectory": ["/not-retained"]})
    groups = document({"RecordName": ["primary"], "PrimaryGroupID": ["20"]},
                      {"RecordName": ["listed"], "PrimaryGroupID": ["21"],
                       "GroupMembership": ["test-alias", "unknown"]})
    observed, groups, unresolved = parse_local_directory(users, groups)
    assert observed == [{"name": "test", "uid": 100, "primary_gid": 20, "listed_group_ids": [21]}]
    assert groups == [{"name": "primary", "gid": 20}, {"name": "listed", "gid": 21}]
    assert unresolved == 1


def test_local_directory_fails_closed_on_ambiguous_owners():
    user = {"RecordName": ["record"], "UniqueID": ["100"], "PrimaryGroupID": ["20"]}
    with pytest.raises(DirectoryEvidenceError):
        parse_local_directory(document(user, user), document())


def test_local_directory_rejects_truncated_xml():
    with pytest.raises(DirectoryEvidenceError, match="unreadable"):
        parse_local_directory('<?xml version="1.0"?><plist><array></plist>', document())


@pytest.mark.skipif(sys.platform != "darwin", reason="requires local directory metadata on macOS")
def test_real_local_directory_promotes_current_uid_and_memberships(workspace):
    client, app, _, _ = workspace
    sign_in(client)
    for target in ({"path": "/tmp"}, {"dsn": "postgresql://example.test/test"}, {"directory": "remote"}):
        body = {"kind": "mac_local_directory", "name": "Local directory", **target}
        assert client.post("/api/data-sources", json=body).status_code == 422
    source = make_source(client, "mac_local_directory", "Local directory")
    collected = sync_and_drain(client, app, source["id"])
    assert collected["status"] == "succeeded", collected
    graph = client.get(f"/api/v4/inventories/{collected['inventory_id']}/security-graph")
    assert graph.status_code == 200, graph.text
    user = f"local://local_user/mac-local/{getuid()}"
    payload = graph.json()
    assert any(node["id"] == user for node in payload["nodes"])
    assert any(edge["type"] == "CONTAINS" and edge["target"]["id"] == user
               and edge["source"]["id"].startswith("local://local_group/")
               and edge["provenance"]["classification"] == "observed" for edge in payload["edges"])
