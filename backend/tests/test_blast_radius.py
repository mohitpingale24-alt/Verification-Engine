"""P3 slice 4 — blast radius over the slice-2 correlator.

Tests are written against p3-plan.md §"Slice 4 — Blast radius" before
the module: the radius starts from the advisory's findings (affected
releases), then follows stored edges from those releases to contracts
(PROTECTS) and analyses (ASSESSES), one hop at a time. Workload
membership only via a stored CONTAINS/DEPENDS_ON edge from a
workload-kind resource to an affected release. Every member cites the
edge id that put it in the radius; unknown legs are explicit; stale is
labelled, not dropped. No score, no inferred edge, no COMPROMISED
edge. Fixtures are inventory graph responses in the exact shape
``inventory_security_graph`` emits (same builders as the slice-1/3
tests, kept here so this file is self-contained).
"""

import copy
import json
from pathlib import Path

import pytest

from backend.app.blast_radius import BlastRadiusLimitError, blast_radius
from backend.app.exposure import correlate_exposure

GHSA_PYYAML = "GHSA-8q59-q68h-6hv4"
PYSEC_PYYAML = "PYSEC-2023-74"
PY_YAML = "pkg:pypi/pyyaml@5.3.1"
REQUESTS = "pkg:pypi/requests@2.31.0"
SCAN_1 = "scan-1"
SCAN_2 = "scan-2"
RELEASE_1 = "local://release_artifact/payments-2.0"
RELEASE_2 = "local://release_artifact/payments-2.1"
I_WEB = "local://ec2_instance/i-web"
CONTRACT_1 = "contract-1"
ANALYSIS_1 = "analysis-1"

_P7_GRAPH = Path(__file__).resolve().parent.parent.parent.parent / "p7-exposure-page" / "verify" / "graph-response.json"


def _advisory_node(advisory_id, severity=None, fixed_version=None):
    return {"type": "ADVISORY", "id": advisory_id, "kind": "ADVISORY",
            "label": advisory_id,
            "attributes": {"severity": severity, "fixed_version": fixed_version}}


def _component_node(component_id, name, version):
    return {"type": "COMPONENT", "id": component_id, "kind": "COMPONENT",
            "label": f"{name} {version}",
            "attributes": {"name": name, "version": version,
                           "ecosystem": "pypi", "purl": component_id}}


def _scan_node(scan_id, target):
    return {"type": "SBOM_SCAN", "id": scan_id, "kind": "SBOM_SCAN",
            "label": target,
            "attributes": {"tool": "syft", "status": "complete"}}


def _resource_node(resource_id, kind, label):
    return {"type": "RESOURCE", "id": resource_id, "kind": kind,
            "label": label, "source_record_id": resource_id}


def _contract_node(contract_id, label="recovery-contract"):
    return {"type": "CONTRACT", "id": contract_id, "kind": "contract",
            "label": label, "attributes": {}}


def _analysis_node(analysis_id, label="recoverability-analysis"):
    return {"type": "ANALYSIS", "id": analysis_id, "kind": "analysis",
            "label": label, "attributes": {}}


def _edge(edge_id, rel_type, source, target, **kwargs):
    edge = {"id": edge_id, "type": rel_type,
            "source": {"type": source[0], "id": source[1]},
            "target": {"type": target[0], "id": target[1]},
            "status": "active", "freshness": "fresh",
            "provenance": {"classification": "derived_fact",
                           "evidence_id": SCAN_1}}
    edge.update(kwargs)
    return edge


def _graph(nodes, edges):
    return {"schema_version": 6, "scope": "saved_inventory_evidence",
            "inventory": {"id": "inv-0001",
                          "collected_at": "2026-12-07T00:00:00Z"},
            "as_of": "2026-12-07T00:00:00Z",
            "nodes": nodes, "edges": edges}


def _direct_chain(advisory_id=GHSA_PYYAML, scan_id=SCAN_1, release_id=RELEASE_1,
                  suffix=""):
    nodes = [
        _advisory_node(advisory_id, severity="critical", fixed_version="5.4"),
        _component_node(PY_YAML, "pyyaml", "5.3.1"),
        _scan_node(scan_id, release_id),
        _resource_node(release_id, "release_artifact", "payments-2.0"),
    ]
    edges = [
        _edge(f"e-affects{suffix}", "AFFECTS", ("ADVISORY", advisory_id),
              ("COMPONENT", PY_YAML), evidence_id=scan_id),
        _edge(f"e-contains{suffix}", "CONTAINS", ("SBOM_SCAN", scan_id),
              ("COMPONENT", PY_YAML), evidence_id=scan_id),
        _edge(f"e-hasscan{suffix}", "HAS_SCAN", ("RESOURCE", release_id),
              ("SBOM_SCAN", scan_id), evidence_id=scan_id),
    ]
    return nodes, edges


def _ids(bucket):
    return [member["id"] for member in bucket]


def test_radius_lists_release_contract_and_analysis():
    """Plan case (a): one advisory, one release, one protecting
    contract, one assessing analysis — the radius lists them all,
    each with the cited edge."""
    nodes, edges = _direct_chain()
    nodes.append(_contract_node(CONTRACT_1))
    nodes.append(_analysis_node(ANALYSIS_1))
    edges.append(_edge("e-protects", "PROTECTS", ("CONTRACT", CONTRACT_1),
                       ("RESOURCE", RELEASE_1), evidence_id="inv-0001"))
    edges.append(_edge("e-assesses", "ASSESSES", ("ANALYSIS", ANALYSIS_1),
                       ("CONTRACT", CONTRACT_1), evidence_id="inv-0001"))
    result = blast_radius(_graph(nodes, edges), advisory_id=GHSA_PYYAML)
    assert result["scope"] == "vulnerability_blast_radius"
    assert result["advisory_id"] == GHSA_PYYAML
    assert result["advisory_freshness"] == "fresh"
    assert _ids(result["affected"]["components"]) == [PY_YAML]
    assert _ids(result["affected"]["scans"]) == [SCAN_1]
    assert _ids(result["affected"]["releases"]) == [RELEASE_1]
    assert _ids(result["affected"]["contracts"]) == [CONTRACT_1]
    assert _ids(result["affected"]["analyses"]) == [ANALYSIS_1]
    assert result["affected"]["workloads"] == []
    contract = result["affected"]["contracts"][0]
    assert contract["evidence_edge_ids"] == ["e-protects"]
    assert contract["release_ids"] == [RELEASE_1]
    analysis = result["affected"]["analyses"][0]
    assert analysis["evidence_edge_ids"] == ["e-assesses"]
    assert analysis["contract_ids"] == [CONTRACT_1]
    release = result["affected"]["releases"][0]
    assert release["evidence_edge_ids"] == ["e-affects", "e-contains", "e-hasscan"]
    assert release["freshness"] == "fresh"
    # No workload edge, so the workload leg is unknown — and only that leg.
    assert [u["missing_link"] for u in result["unknown"]] == ["release -> workload"]
    assert "Detected exposure" in result["statement"]
    assert "not a verified modeled attack path" in result["statement"]


def test_release_with_no_contract_is_unknown_leg():
    """Plan case (b): a release with no contract — the contract bucket
    is empty and the advisory -> contract/analysis leg is unknown."""
    nodes, edges = _direct_chain()
    result = blast_radius(_graph(nodes, edges), advisory_id=GHSA_PYYAML)
    assert result["affected"]["contracts"] == []
    assert result["affected"]["analyses"] == []
    assert _ids(result["affected"]["releases"]) == [RELEASE_1]
    assert {"release -> workload", "advisory -> contract/analysis"} == {
        u["missing_link"] for u in result["unknown"]}
    leg = next(u for u in result["unknown"]
               if u["missing_link"] == "advisory -> contract/analysis")
    assert "An evidenced release-to-workload and recovery contract relationship" in leg["would_need"]


def test_workload_listed_only_via_stored_edge():
    """Plan case (c): a release with a workload CONTAINS edge — the
    workload IS listed, because that edge is stored; a release with
    no workload edge lists the workload leg as unknown."""
    nodes, edges = _direct_chain()
    result = blast_radius(_graph(nodes, edges), advisory_id=GHSA_PYYAML)
    assert result["affected"]["workloads"] == []
    assert any(u["missing_link"] == "release -> workload"
               for u in result["unknown"])
    # Now give the release a workload: i-web CONTAINS the release.
    nodes.append(_resource_node(I_WEB, "ec2_instance", "web-server"))
    edges.append(_edge("e-workload", "CONTAINS", ("RESOURCE", I_WEB),
                       ("RESOURCE", RELEASE_1), evidence_id="inv-0001"))
    result = blast_radius(_graph(nodes, edges), advisory_id=GHSA_PYYAML)
    assert _ids(result["affected"]["workloads"]) == [I_WEB]
    workload = result["affected"]["workloads"][0]
    assert workload["kind"] == "ec2_instance"
    assert workload["evidence_edge_ids"] == ["e-workload"]
    assert workload["release_ids"] == [RELEASE_1]
    assert not any(u["missing_link"] == "release -> workload"
                   for u in result["unknown"])
    # A CONTAINS edge from a non-workload resource is not a workload.
    nodes2, edges2 = _direct_chain()
    nodes2.append(_resource_node("local://release_artifact/other", "release_artifact", "other"))
    edges2.append(_edge("e-not-workload", "CONTAINS",
                        ("RESOURCE", "local://release_artifact/other"),
                        ("RESOURCE", RELEASE_1), evidence_id="inv-0001"))
    result = blast_radius(_graph(nodes2, edges2), advisory_id=GHSA_PYYAML)
    assert result["affected"]["workloads"] == []
    assert any(u["missing_link"] == "release -> workload"
               for u in result["unknown"])


def test_stale_affects_still_puts_release_in_radius():
    """Plan case (d): a stale AFFECTS edge still puts its release in
    the radius, labelled stale."""
    nodes, edges = _direct_chain()
    edges[0]["freshness"] = "stale"
    result = blast_radius(_graph(nodes, edges), advisory_id=GHSA_PYYAML)
    assert _ids(result["affected"]["releases"]) == [RELEASE_1]
    assert result["affected"]["releases"][0]["freshness"] == "stale"
    assert result["advisory_freshness"] == "stale"


def test_empty_advisory_empty_radius():
    """Plan case (e): an advisory with no findings has an empty radius,
    stated as such."""
    nodes, edges = _direct_chain()
    result = blast_radius(_graph(nodes, edges), advisory_id="GHSA-0000-no-such-advisory")
    assert result["affected"] == {bucket: [] for bucket in
                                  ("components", "scans", "releases", "workloads",
                                   "contracts", "analyses")}
    assert "nothing to put in the radius" in result["note"]
    assert {"release -> workload", "advisory -> contract/analysis"} <= {
        u["missing_link"] for u in result["unknown"]}


def test_multiple_affected_releases():
    """One advisory, two independent chains (different components,
    scans, releases): both releases in the radius, each with its own
    contract where one exists."""
    nodes1, edges1 = _direct_chain(advisory_id=GHSA_PYYAML, scan_id=SCAN_1,
                                   release_id=RELEASE_1, suffix="-1")
    nodes2, edges2 = _direct_chain(advisory_id=GHSA_PYYAML, scan_id=SCAN_2,
                                   release_id=RELEASE_2, suffix="-2")
    nodes2 = [dict(node, id=REQUESTS, label="requests 2.31.0",
                   attributes={"name": "requests", "version": "2.31.0",
                               "ecosystem": "pypi", "purl": REQUESTS})
              if node["id"] == PY_YAML else node for node in nodes2]
    edges2 = [dict(edge, target={"type": "COMPONENT", "id": REQUESTS})
              if edge["type"] in ("AFFECTS", "CONTAINS") else edge
              for edge in edges2]
    nodes = nodes1 + [n for n in nodes2 if n["id"] not in {m["id"] for m in nodes1}]
    nodes.append(_contract_node(CONTRACT_1))
    edges = edges1 + edges2
    edges.append(_edge("e-protects-1", "PROTECTS", ("CONTRACT", CONTRACT_1),
                       ("RESOURCE", RELEASE_1), evidence_id="inv-0001"))
    result = blast_radius(_graph(nodes, edges), advisory_id=GHSA_PYYAML)
    assert _ids(result["affected"]["releases"]) == [RELEASE_1, RELEASE_2]
    assert _ids(result["affected"]["components"]) == [PY_YAML, REQUESTS]
    assert _ids(result["affected"]["scans"]) == [SCAN_1, SCAN_2]
    assert _ids(result["affected"]["contracts"]) == [CONTRACT_1]
    assert result["affected"]["contracts"][0]["release_ids"] == [RELEASE_1]


def test_p7_real_graph():
    """The real P7 graph: GHSA's release has a workload (i-web
    CONTAINS the release) but no protecting contract — contract-1
    protects i-web, the scanned instance, not the release, so it is
    NOT in the radius; the contract/analysis leg is unknown."""
    if not _P7_GRAPH.exists():
        pytest.skip(f"P7 verify graph not present: {_P7_GRAPH}")
    graph = json.loads(_P7_GRAPH.read_text())
    assert len(correlate_exposure(graph)["findings"]) == 2
    result = blast_radius(graph, advisory_id=GHSA_PYYAML)
    assert _ids(result["affected"]["releases"]) == [
        "local://release_artifact/release-artifact-1"]
    assert _ids(result["affected"]["workloads"]) == [I_WEB]
    assert result["affected"]["contracts"] == []
    assert result["affected"]["analyses"] == []
    assert any(u["missing_link"] == "advisory -> contract/analysis"
               for u in result["unknown"])
    assert not any(u["missing_link"] == "release -> workload"
                   for u in result["unknown"])
    assert result["advisory_freshness"] == "fresh"
    # PYSEC's AFFECTS edge is stale: its release is labelled stale.
    result = blast_radius(graph, advisory_id=PYSEC_PYYAML)
    assert result["affected"]["releases"][0]["freshness"] == "stale"
    assert result["advisory_freshness"] == "stale"


def test_superseded_edges_never_members():
    """Only active edges put members in the radius; a superseded
    PROTECTS edge is counted, not listed."""
    nodes, edges = _direct_chain()
    nodes.append(_contract_node(CONTRACT_1))
    edges.append(_edge("e-protects", "PROTECTS", ("CONTRACT", CONTRACT_1),
                       ("RESOURCE", RELEASE_1), evidence_id="inv-0001",
                       status="superseded"))
    result = blast_radius(_graph(nodes, edges), advisory_id=GHSA_PYYAML)
    assert result["affected"]["contracts"] == []
    assert result["coverage"]["excluded_non_active_edges"] == 1
    assert any(u["missing_link"] == "advisory -> contract/analysis"
               for u in result["unknown"])


def test_instance_finding_contributes_component_and_scan_only():
    """An instance finding (no release leg) contributes its component
    and scan, but no release — and no contract/analysis expansion,
    since the expansion starts from affected releases."""
    nodes, edges = _direct_chain()
    # Move the scan onto i-web with no CONTAINS hop to a release.
    nodes.append(_resource_node(I_WEB, "ec2_instance", "web-server"))
    edges[2] = _edge("e-hasscan", "HAS_SCAN", ("RESOURCE", I_WEB),
                     ("SBOM_SCAN", SCAN_1), evidence_id=SCAN_1)
    nodes = [node for node in nodes if node["id"] != RELEASE_1]
    result = blast_radius(_graph(nodes, edges), advisory_id=GHSA_PYYAML)
    assert _ids(result["affected"]["components"]) == [PY_YAML]
    assert _ids(result["affected"]["scans"]) == [SCAN_1]
    assert result["affected"]["releases"] == []
    assert result["affected"]["contracts"] == []
    assert result["affected"]["analyses"] == []
    assert "scanned resource" in result["statement"]
    assert "scanned release artifact" not in result["statement"]


def test_blast_radius_is_deterministic_and_pure():
    nodes, edges = _direct_chain()
    nodes.append(_contract_node(CONTRACT_1))
    nodes.append(_analysis_node(ANALYSIS_1))
    edges.append(_edge("e-protects", "PROTECTS", ("CONTRACT", CONTRACT_1),
                       ("RESOURCE", RELEASE_1), evidence_id="inv-0001"))
    edges.append(_edge("e-assesses", "ASSESSES", ("ANALYSIS", ANALYSIS_1),
                       ("CONTRACT", CONTRACT_1), evidence_id="inv-0001"))
    graph = _graph(nodes, edges)
    before = copy.deepcopy(graph)
    first = blast_radius(graph, advisory_id=GHSA_PYYAML)
    second = blast_radius(graph, advisory_id=GHSA_PYYAML)
    assert first == second
    assert graph == before


def test_cap_fail_closed():
    nodes, edges = _direct_chain()
    nodes.append(_contract_node(CONTRACT_1))
    nodes.append(_analysis_node(ANALYSIS_1))
    edges.append(_edge("e-protects", "PROTECTS", ("CONTRACT", CONTRACT_1),
                       ("RESOURCE", RELEASE_1), evidence_id="inv-0001"))
    edges.append(_edge("e-assesses", "ASSESSES", ("ANALYSIS", ANALYSIS_1),
                       ("CONTRACT", CONTRACT_1), evidence_id="inv-0001"))
    with pytest.raises(BlastRadiusLimitError, match="more than 2 members"):
        blast_radius(_graph(nodes, edges), advisory_id=GHSA_PYYAML,
                     max_members=2)
