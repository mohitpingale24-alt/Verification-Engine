"""Build the P7 evidence-attribution control through the current graph route."""

import time

import pytest

from backend.app.database import (
    CollectionRun, DataSource, DomainRelationship, Inventory, RecoveryContract, SbomComponent,
    SbomScan, User, VulnerabilityFinding,
)
from backend.tests.test_application import sign_in, workspace  # noqa: F401

WORKLOAD = "local://ec2_instance/i-web"
RELEASE = "local://release_artifact/release-artifact-1"
COMPONENT = "pkg:pypi/pyyaml@5.3.1"
GHSA = "GHSA-8q59-q68h-6hv4"
PYSEC = "PYSEC-2023-74"


@pytest.fixture
def p7_graph(workspace):
    client, app, _ = workspace
    sign_in(client)
    now = time.time()
    with app.state.session_factory() as db:
        actor = db.query(User).one().id
        inventory = Inventory(
            id="probe-inv", name="Attribution control", account_id="123456789012",
            regions=["us-east-1"], source="collection", created_by=actor,
            payload={"collected_at": "2026-12-07T00:00:00Z", "resources": [
                {"id": WORKLOAD, "type": "ec2_instance", "name": "web-server"},
                {"id": RELEASE, "type": "release_artifact", "name": "release-artifact-1"},
            ], "principals": [], "relationships": []},
        )
        source = DataSource(kind="container_env", name="Attribution control source", created_by=actor)
        db.add_all([inventory, source])
        db.flush()
        db.add_all([
            CollectionRun(source_id=source.id, inventory_id=inventory.id,
                          status="succeeded", created_by=actor),
            RecoveryContract(id="contract-1", name="Attribution control contract",
                             snapshot_id=inventory.id, body={}, created_by=actor),
            SbomScan(id="scan-1", target=RELEASE, tool="syft",
                     status="completed", created_by=actor),
        ])
        db.flush()
        db.add(SbomComponent(scan_id="scan-1", ecosystem="PyPI", name="pyyaml",
                             version="5.3.1", purl=COMPONENT))
        for advisory, severity, fixed in ((GHSA, "high", "5.4"), (PYSEC, "medium", "6.0")):
            db.add(VulnerabilityFinding(scan_id="scan-1", advisory_id=advisory,
                                        component_name="pyyaml", component_version="5.3.1",
                                        severity=severity, fixed_version=fixed))

        def edge(identifier, source, target, relation, evidence, evidence_kind, producer, *, stale=False):
            db.add(DomainRelationship(
                id=identifier, source_type=source[0], source_id=source[1],
                target_type=target[0], target_id=target[1], rel_type=relation,
                evidence_id=evidence, evidence_kind=evidence_kind, producer=producer,
                producer_ref=evidence, status="active",
                last_verified_at=now - 7200 if stale else now, stale_after_seconds=3600,
            ))

        edge("e1", ("RESOURCE", WORKLOAD), ("RESOURCE", RELEASE),
             "CONTAINS", inventory.id, "inventory", "cloud_import")
        for identifier, advisory in (("e2", GHSA), ("e3", PYSEC)):
            edge(identifier, ("ADVISORY", advisory), ("COMPONENT", COMPONENT),
                 "AFFECTS", "scan-1", "sbom_scan", "scan_completion", stale=advisory == PYSEC)
        edge("e4", ("SBOM_SCAN", "scan-1"), ("COMPONENT", COMPONENT),
             "CONTAINS", "scan-1", "sbom_scan", "scan_completion")
        edge("e5", ("RESOURCE", WORKLOAD), ("SBOM_SCAN", "scan-1"),
             "HAS_SCAN", "scan-1", "sbom_scan", "scan_completion")
        edge("e6", ("CONTRACT", "contract-1"), ("RESOURCE", WORKLOAD),
             "PROTECTS", "contract-1", "contract", "contract_creation")
        db.commit()
    response = client.get("/api/v4/inventories/probe-inv/security-graph")
    assert response.status_code == 200, response.text
    graph = response.json()
    assert graph["schema_version"] == 7
    return client, graph
