"""Tests for P3 slice 1: vulnerability-to-resource exposure correlation.

The fixtures are inventory security-graph responses in the exact shape
``security_graph.inventory_security_graph`` emits (schema version 6,
scope ``"saved_inventory_evidence"``): nodes carry
``type`` / ``id`` / ``kind`` / ``label`` / ``source_record_id`` /
``attributes``; edges carry ``id`` / ``type`` / ``source`` / ``target`` /
``status`` / ``freshness`` / ``provenance`` with ``classification`` /
``producer`` / ``producer_ref`` / ``evidence_kind`` / ``evidence_id`` /
``first_recorded_at`` / ``last_verified_at``.

Advisory / component / version data is REAL, taken from the genuine
E03 OSV scans (2026-12-03, verified and closed): PyYAML 5.3.1 carries
GHSA-8q59-q68h-6hv4 (critical, CVE-2020-14343, fixed in 5.4) and
PYSEC-2021-142 (severity unknown by design — its live OSV record carries
no severity — fixed version not recorded); requests 2.31.0 carries
GHSA-9wx4-h78v-vm56. The graph assembly — which scan contains which
component, which release the scan ran against — is a constructed fixture
following the projection's output contract; no finding in here is
invented, and no finding claims a real-world compromise. Ids are the
canonical ids: the correlator treats every id opaquely and never
un-redacts, so readable ids exercise the same code path as the
projection's redacted ones.

Nothing here touches a database, the network, or live AWS. Run with
plain pytest from ``p3-exposure/``: ``pytest backend/tests/test_exposure.py``.
"""

import pytest

from backend.app.exposure import (
    ExposureError,
    ExposureLimitError,
    correlate_exposure,
)

PY_YAML = "pkg:pypi/pyyaml@5.3.1"
REQUESTS = "pkg:pypi/requests@2.31.0"
GHSA_PYYAML = "GHSA-8q59-q68h-6hv4"
PYSEC_PYYAML = "PYSEC-2021-142"
GHSA_REQUESTS = "GHSA-9wx4-h78v-vm56"
SCAN_1 = "scan-0001"
SCAN_2 = "scan-0002"
RELEASE_1 = "local://release_artifact/payments-2.0"
RELEASE_2 = "local://release_artifact/payments-2.1"
WORKLOAD_1 = "local://ec2_instance/i-payments"


def _advisory_node(advisory_id, severity=None, fixed_version=None):
    return {
        "type": "ADVISORY", "id": advisory_id,
        "kind": advisory_id.split("-", 1)[0], "label": advisory_id,
        "source_record_id": advisory_id,
        "attributes": {"severity": severity, "fixed_version": fixed_version},
    }


def _component_node(component_id, name, version, ecosystem="pypi"):
    return {
        "type": "COMPONENT", "id": component_id, "kind": ecosystem,
        "label": name, "source_record_id": component_id,
        "attributes": {"name": name, "version": version,
                       "ecosystem": ecosystem, "purl": component_id},
    }


def _scan_node(scan_id, target, tool="osv", status="completed"):
    return {
        "type": "SBOM_SCAN", "id": scan_id, "kind": "sbom_scan",
        "label": target, "source_record_id": scan_id,
        "attributes": {"tool": tool, "status": status, "correction_notice": False},
    }


def _resource_node(resource_id, kind, label):
    return {
        "type": "RESOURCE", "id": resource_id, "kind": kind,
        "label": label, "source_record_id": resource_id,
    }


def _edge(edge_id, rel_type, source, target, status="active", freshness="fresh",
          classification="derived_fact", producer="scan_completion", evidence_id=None):
    return {
        "id": edge_id, "type": rel_type,
        "source": {"type": source[0], "id": source[1]},
        "target": {"type": target[0], "id": target[1]},
        "status": status, "freshness": freshness,
        "provenance": {
            "classification": classification, "producer": producer,
            "producer_ref": evidence_id or edge_id, "evidence_kind": "sbom_scan",
            "evidence_id": evidence_id or edge_id,
            "first_recorded_at": "2026-12-03T11:43:00Z",
            "last_verified_at": "2026-12-05T11:44:27Z",
        },
    }


def _graph(nodes, edges, inventory_id="inv-0001"):
    return {
        "schema_version": 6,
        "scope": "saved_inventory_evidence",
        "inventory": {"id": inventory_id, "origin": "import",
                      "collected_at": "2026-12-03T11:43:00Z", "reported_gap_count": 0},
        "as_of": "2026-12-05T11:44:27Z",
        "nodes": nodes,
        "edges": edges,
        "coverage": {"declared_relationships": 0, "projected_relationships": len(edges),
                     "out_of_scope_relationships": 0, "unresolved_relationships": 0,
                     "unprojectable_nodes": 0, "duplicate_node_records": 0,
                     "unpromoted_relationships": 0},
        "coverage_notes": "fixture",
        "provenance_notes": "fixture",
    }


def _pyyaml_chain(scan_id=SCAN_1, release_id=RELEASE_1, suffix=""):
    """One advisory -> component -> scan -> release chain, PyYAML 5.3.1."""
    nodes = [
        _advisory_node(GHSA_PYYAML, severity="critical", fixed_version="5.4"),
        _component_node(PY_YAML, "pyyaml", "5.3.1"),
        _scan_node(scan_id, release_id),
        _resource_node(release_id, "release_artifact", "payments-2.0"),
    ]
    edges = [
        _edge(f"e-affects{suffix}", "AFFECTS", ("ADVISORY", GHSA_PYYAML),
              ("COMPONENT", PY_YAML), evidence_id=scan_id),
        _edge(f"e-contains{suffix}", "CONTAINS", ("SBOM_SCAN", scan_id),
              ("COMPONENT", PY_YAML), evidence_id=scan_id),
        _edge(f"e-hasscan{suffix}", "HAS_SCAN", ("RESOURCE", release_id),
              ("SBOM_SCAN", scan_id), evidence_id=scan_id),
    ]
    return nodes, edges


def test_fixture_follows_the_projection_contract():
    nodes, edges = _pyyaml_chain()
    graph = _graph(nodes, edges)
    by_key = {(node["type"], node["id"]) for node in graph["nodes"]}
    for edge in graph["edges"]:
        assert (edge["source"]["type"], edge["source"]["id"]) in by_key
        assert (edge["target"]["type"], edge["target"]["id"]) in by_key
        assert edge["provenance"]["classification"] in {
            "observed", "imported_declaration", "derived_fact", "assumption", "unknown"}
    assert graph["schema_version"] == 6
    assert graph["scope"] == "saved_inventory_evidence"


def test_single_chain_finding():
    nodes, edges = _pyyaml_chain()
    result = correlate_exposure(_graph(nodes, edges))
    assert result["schema_version"] == 6
    assert result["scope"] == "vulnerability_exposure"
    assert result["inventory"]["id"] == "inv-0001"
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["affected_resource"] == {
        "type": "RESOURCE", "id": RELEASE_1,
        "kind": "release_artifact", "label": "payments-2.0"}
    assert finding["vulnerability"]["advisory_id"] == GHSA_PYYAML
    assert finding["vulnerability"]["severity"] == "critical"
    assert finding["vulnerability"]["fixed_version"] == "5.4"
    assert finding["vulnerability"]["component"] == {
        "id": PY_YAML, "name": "pyyaml", "version": "5.3.1",
        "ecosystem": "pypi", "purl": PY_YAML}
    assert finding["evidence"]["edge_ids"] == ["e-affects", "e-contains", "e-hasscan"]
    assert finding["evidence"]["evidence_ids"] == [SCAN_1, SCAN_1, SCAN_1]
    assert finding["evidence"]["scan_id"] == SCAN_1
    assert finding["freshness"] == "fresh"
    assert finding["followed_hop"] is None
    assert finding["edge_freshness"] == {
        "affects": "fresh", "contains": "fresh", "has_scan": "fresh"}
    assert finding["provenance"] == {
        "affects": "derived_fact", "contains": "derived_fact", "has_scan": "derived_fact"}
    assert finding["assumptions"]
    assert finding["unknown"][0]["missing_link"] == "release -> workload"
    assert "not an observed compromise" in finding["statement"]
    assert result["coverage"]["findings"] == 1
    assert result["coverage"]["affects_edges"] == 1
    assert result["coverage"]["releases_with_unknown_workload"] == 1


def test_multiple_advisories_on_one_component():
    nodes, edges = _pyyaml_chain()
    nodes.append(_advisory_node(PYSEC_PYYAML, severity="unknown", fixed_version=None))
    edges.append(_edge("e-affects-pysec", "AFFECTS", ("ADVISORY", PYSEC_PYYAML),
                       ("COMPONENT", PY_YAML), evidence_id=SCAN_1))
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 2
    # Deterministic order: sorted by (advisory, component, scan, release).
    assert [f["vulnerability"]["advisory_id"] for f in result["findings"]] == [
        GHSA_PYYAML, PYSEC_PYYAML]
    pysec = result["findings"][1]
    assert pysec["vulnerability"]["severity"] == "unknown"
    assert pysec["vulnerability"]["fixed_version"] is None


def test_component_in_two_scans_two_releases():
    nodes1, edges1 = _pyyaml_chain(SCAN_1, RELEASE_1, suffix="-1")
    nodes2, edges2 = _pyyaml_chain(SCAN_2, RELEASE_2, suffix="-2")
    # The advisory and component nodes are shared, not duplicated.
    nodes = nodes1 + [node for node in nodes2
                      if (node["type"], node["id"]) not in
                      {(n["type"], n["id"]) for n in nodes1}]
    result = correlate_exposure(_graph(nodes, edges1 + edges2))
    assert len(result["findings"]) == 2
    assert {f["evidence"]["scan_id"] for f in result["findings"]} == {SCAN_1, SCAN_2}
    assert {f["affected_resource"]["id"] for f in result["findings"]} == {RELEASE_1, RELEASE_2}


def test_no_findings_when_no_affects_edge():
    nodes = [_component_node(PY_YAML, "pyyaml", "5.3.1"),
             _scan_node(SCAN_1, RELEASE_1),
             _resource_node(RELEASE_1, "release_artifact", "payments-2.0")]
    edges = [
        _edge("e-contains", "CONTAINS", ("SBOM_SCAN", SCAN_1), ("COMPONENT", PY_YAML)),
        _edge("e-hasscan", "HAS_SCAN", ("RESOURCE", RELEASE_1), ("SBOM_SCAN", SCAN_1)),
    ]
    result = correlate_exposure(_graph(nodes, edges))
    assert result["findings"] == []
    assert result["coverage"]["findings"] == 0
    assert result["coverage"]["components_seen"] == 1
    assert result["coverage"]["contains_edges"] == 1
    assert result["coverage"]["has_scan_edges"] == 1


def test_stale_edge_still_reported_labelled_stale():
    nodes, edges = _pyyaml_chain()
    edges[0]["freshness"] = "stale"
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 1
    assert result["findings"][0]["freshness"] == "stale"
    assert result["findings"][0]["edge_freshness"]["affects"] == "stale"
    assert result["findings"][0]["edge_freshness"]["contains"] == "fresh"


def test_superseded_affects_edge_excluded_and_counted():
    nodes, edges = _pyyaml_chain()
    edges[0]["status"] = "superseded"
    result = correlate_exposure(_graph(nodes, edges))
    assert result["findings"] == []
    assert result["coverage"]["excluded_chain_links"] == 1
    assert result["excluded_chain_links"][0]["edge_id"] == "e-affects"
    assert result["excluded_chain_links"][0]["status"] == "superseded"
    assert result["excluded_chain_links_truncated"] is False


def test_invalidated_contains_breaks_chain():
    nodes, edges = _pyyaml_chain()
    edges[1]["status"] = "invalidated"
    result = correlate_exposure(_graph(nodes, edges))
    assert result["findings"] == []
    assert result["coverage"]["excluded_chain_links"] == 1
    assert result["excluded_chain_links"][0]["rel_type"] == "CONTAINS"


def test_missing_component_node_is_unresolved_not_a_finding():
    nodes, edges = _pyyaml_chain()
    nodes = [node for node in nodes if node["type"] != "COMPONENT"]
    result = correlate_exposure(_graph(nodes, edges))
    assert result["findings"] == []
    assert result["coverage"]["unresolved_chain_links"] == 1
    assert result["unresolved_chain_links"][0]["role"] == "affects"
    assert result["unresolved_chain_links"][0]["edge_id"] == "e-affects"


def test_workload_is_never_named_as_affected():
    nodes, edges = _pyyaml_chain()
    # A workload CONTAINS the release — a real stored edge — but exposure
    # stays on the release. The workload leg is unknown, not a finding.
    nodes.append(_resource_node(WORKLOAD_1, "ec2_instance", "i-payments"))
    edges.append(_edge("e-workload-contains", "CONTAINS", ("RESOURCE", WORKLOAD_1),
                       ("RESOURCE", RELEASE_1)))
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 1
    assert result["findings"][0]["affected_resource"]["id"] == RELEASE_1
    assert result["findings"][0]["unknown"][0]["missing_link"] == "release -> workload"


def test_non_release_has_scan_is_counted_not_a_finding():
    """Slice 2 supersedes the slice-1 rule: a HAS_SCAN from a non-release
    resource no longer yields no finding. The instance finding stands on
    its own when release attribution cannot be established; the release
    leg is UNKNOWN, not dropped."""
    nodes = [
        _advisory_node(GHSA_PYYAML, severity="critical", fixed_version="5.4"),
        _component_node(PY_YAML, "pyyaml", "5.3.1"),
        _scan_node(SCAN_1, RELEASE_1),
        _resource_node(WORKLOAD_1, "ec2_instance", "i-payments"),
    ]
    edges = [
        _edge("e-affects", "AFFECTS", ("ADVISORY", GHSA_PYYAML), ("COMPONENT", PY_YAML)),
        _edge("e-contains", "CONTAINS", ("SBOM_SCAN", SCAN_1), ("COMPONENT", PY_YAML)),
        _edge("e-hasscan", "HAS_SCAN", ("RESOURCE", WORKLOAD_1), ("SBOM_SCAN", SCAN_1)),
    ]
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["level"] == "instance"
    assert finding["affected_resource"]["id"] == WORKLOAD_1
    assert finding["affected_resource"]["kind"] == "ec2_instance"
    assert finding["followed_hop"] is None
    assert finding["release_attribution"]["status"] == "unknown"
    assert finding["release_attribution"]["releases"] == []
    assert "CONTAINS edge" in finding["release_attribution"]["would_need"]
    assert finding["evidence"]["release_node_id"] is None
    assert finding["evidence"]["scanned_resource_id"] == WORKLOAD_1
    assert result["coverage"]["has_scan_from_non_release"] == 1
    assert result["coverage"]["instance_findings"] == 1
    assert result["coverage"]["release_findings"] == 0


def test_wrong_scope_rejected():
    graph = _graph(*_pyyaml_chain())
    graph["scope"] = "workspace_relationship_evidence"
    with pytest.raises(ExposureError, match="scope"):
        correlate_exposure(graph)


def test_wrong_schema_version_rejected():
    graph = _graph(*_pyyaml_chain())
    graph["schema_version"] = 5
    with pytest.raises(ExposureError, match="schema version"):
        correlate_exposure(graph)


def test_malformed_entries_skipped_and_counted():
    nodes, edges = _pyyaml_chain()
    nodes = nodes + ["not-a-node", {"type": "COMPONENT"}]
    edges = edges + [None, {"type": "AFFECTS"}]
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 1
    assert result["coverage"]["unparsable_items"] == 4


def test_duplicate_chain_edges_deduped():
    nodes, edges = _pyyaml_chain()
    edges = edges + [dict(edge) for edge in edges]
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 1


def test_finding_id_is_deterministic():
    graph = _graph(*_pyyaml_chain())
    first = correlate_exposure(graph)["findings"][0]["id"]
    second = correlate_exposure(_graph(*_pyyaml_chain()))["findings"][0]["id"]
    assert first == second
    assert len(first) == 64 and all(c in "0123456789abcdef" for c in first)


def test_finding_never_claims_a_compromise():
    nodes, edges = _pyyaml_chain()
    nodes.append(_advisory_node(PYSEC_PYYAML, severity="unknown", fixed_version=None))
    edges.append(_edge("e-affects-pysec", "AFFECTS", ("ADVISORY", PYSEC_PYYAML),
                       ("COMPONENT", PY_YAML), evidence_id=SCAN_1))
    result = correlate_exposure(_graph(nodes, edges))
    assert result["findings"]
    for finding in result["findings"]:
        assert "not an observed compromise" in finding["statement"]
        assert "compromised" not in finding
        assert finding["affected_resource"]["kind"] == "release_artifact"
    assert "not an observed compromise" in " ".join(result["assumptions"])
    assert "Live AWS state" in " ".join(result["verification_scope"]["not_checked"])


def test_severity_none_is_carried_not_invented():
    nodes = [
        _advisory_node(GHSA_REQUESTS, severity=None, fixed_version=None),
        _component_node(REQUESTS, "requests", "2.31.0"),
        _scan_node(SCAN_1, RELEASE_1),
        _resource_node(RELEASE_1, "release_artifact", "payments-2.0"),
    ]
    edges = [
        _edge("e-affects", "AFFECTS", ("ADVISORY", GHSA_REQUESTS), ("COMPONENT", REQUESTS)),
        _edge("e-contains", "CONTAINS", ("SBOM_SCAN", SCAN_1), ("COMPONENT", REQUESTS)),
        _edge("e-hasscan", "HAS_SCAN", ("RESOURCE", RELEASE_1), ("SBOM_SCAN", SCAN_1)),
    ]
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 1
    assert result["findings"][0]["vulnerability"]["severity"] is None
    assert result["findings"][0]["vulnerability"]["fixed_version"] is None


def test_finding_limit_is_fail_closed():
    nodes = [_advisory_node(GHSA_PYYAML, severity="critical", fixed_version="5.4"),
             _component_node(PY_YAML, "pyyaml", "5.3.1")]
    edges = [_edge("e-affects", "AFFECTS", ("ADVISORY", GHSA_PYYAML), ("COMPONENT", PY_YAML))]
    for i in range(501):
        scan_id = f"scan-{i:04d}"
        release_id = f"local://release_artifact/rel-{i:04d}"
        nodes.append(_scan_node(scan_id, release_id))
        nodes.append(_resource_node(release_id, "release_artifact", f"rel-{i:04d}"))
        edges.append(_edge(f"e-contains-{i}", "CONTAINS", ("SBOM_SCAN", scan_id),
                           ("COMPONENT", PY_YAML)))
        edges.append(_edge(f"e-hasscan-{i}", "HAS_SCAN", ("RESOURCE", release_id),
                           ("SBOM_SCAN", scan_id)))
    with pytest.raises(ExposureLimitError, match="above the 500 bound"):
        correlate_exposure(_graph(nodes, edges))


# ------------------------------------------------------------------ slice 1b

import json as _json
from pathlib import Path as _Path

_P7_GRAPH = _Path(__file__).resolve().parents[3] / "p7-exposure-page" / "verify" / "graph-response.json"
I_WEB = "local://ec2_instance/i-web"
P7_RELEASE = "local://release_artifact/release-artifact-1"


def _followed_chain(scan_id=SCAN_1, release_id=RELEASE_1, scanned_id=I_WEB, suffix=""):
    """Slice-1b chain: the scan ran against an EC2 instance, which
    CONTAINS the release artifact. Mirrors the real P7 graph (e1–e5)."""
    nodes = [
        _advisory_node(GHSA_PYYAML, severity="critical", fixed_version="5.4"),
        _component_node(PY_YAML, "pyyaml", "5.3.1"),
        _scan_node(scan_id, release_id),
        _resource_node(scanned_id, "ec2_instance", "web-server"),
        _resource_node(release_id, "release_artifact", "app-release"),
    ]
    edges = [
        _edge(f"e-affects{suffix}", "AFFECTS", ("ADVISORY", GHSA_PYYAML),
              ("COMPONENT", PY_YAML), evidence_id=scan_id),
        _edge(f"e-contains{suffix}", "CONTAINS", ("SBOM_SCAN", scan_id),
              ("COMPONENT", PY_YAML), evidence_id=scan_id),
        _edge(f"e-hasscan{suffix}", "HAS_SCAN", ("RESOURCE", scanned_id),
              ("SBOM_SCAN", scan_id), evidence_id=scan_id),
        _edge(f"e-follow{suffix}", "CONTAINS", ("RESOURCE", scanned_id),
              ("RESOURCE", release_id), classification="observed",
              producer="cloud_import", evidence_id="inv-0001"),
    ]
    return nodes, edges


def test_p7_real_graph_returns_two_findings():
    """The real P7 graph case (verify/graph-response.json): the scan's
    HAS_SCAN edge comes from the EC2 instance i-web, not the release.
    Slice 1 returned 0 findings here; slice 1b must return the same 2
    findings the page derives (GHSA high + PYSEC medium, same component,
    same scan, same freshness) — formed on the release through the
    labeled followed hop. One deliberate difference from the page: the
    page names i-web as the finding's resource (with the protecting
    contract); slice 1b names the release artifact, with followed_hop
    naming i-web and edge e1, per Mohit's ruling."""
    if not _P7_GRAPH.exists():
        pytest.skip(f"P7 verify graph not present: {_P7_GRAPH}")
    graph = _json.loads(_P7_GRAPH.read_text())
    assert graph["schema_version"] == 6
    assert graph["scope"] == "saved_inventory_evidence"
    result = correlate_exposure(graph)
    assert len(result["findings"]) == 2
    by_advisory = {f["vulnerability"]["advisory_id"]: f for f in result["findings"]}
    assert set(by_advisory) == {"GHSA-8q59-q68h-6hv4", "PYSEC-2023-74"}
    ghsa = by_advisory["GHSA-8q59-q68h-6hv4"]
    assert ghsa["level"] == "release"
    assert ghsa["release_attribution"]["status"] == "attributed"
    assert ghsa["release_attribution"]["releases"] == [P7_RELEASE]
    assert ghsa["vulnerability"]["severity"] == "high"
    assert ghsa["vulnerability"]["fixed_version"] == "5.4"
    assert ghsa["vulnerability"]["component"]["id"] == "pkg:pypi/pyyaml@5.3.1"
    assert ghsa["evidence"]["scan_id"] == "scan-1"
    assert ghsa["affected_resource"]["id"] == P7_RELEASE
    assert ghsa["affected_resource"]["kind"] == "release_artifact"
    assert ghsa["followed_hop"] == {
        "intermediate_resource": {"type": "RESOURCE", "id": I_WEB,
                                  "kind": "ec2_instance", "label": "web-server"},
        "edge_id": "e1", "rel_type": "CONTAINS"}
    assert ghsa["evidence"]["edge_ids"] == ["e2", "e4", "e5", "e1"]
    assert ghsa["evidence"]["evidence_ids"] == ["scan-1", "scan-1", "scan-1", "probe-inv"]
    assert ghsa["freshness"] == "fresh"
    assert ghsa["edge_freshness"] == {
        "affects": "fresh", "contains": "fresh", "has_scan": "fresh",
        "followed_contains": "fresh"}
    assert ghsa["provenance"] == {
        "affects": "derived_fact", "contains": "derived_fact",
        "has_scan": "derived_fact", "followed_contains": "observed"}
    assert any("e1" in a and I_WEB in a for a in ghsa["assumptions"])
    assert "not an observed compromise" in ghsa["statement"]
    pysec = by_advisory["PYSEC-2023-74"]
    assert pysec["level"] == "release"
    assert pysec["release_attribution"]["status"] == "attributed"
    assert pysec["vulnerability"]["severity"] == "medium"
    assert pysec["vulnerability"]["fixed_version"] == "6.0"
    assert pysec["affected_resource"]["id"] == P7_RELEASE
    assert pysec["followed_hop"]["edge_id"] == "e1"
    assert pysec["freshness"] == "stale"
    assert pysec["edge_freshness"]["affects"] == "stale"
    assert result["coverage"]["findings"] == 2
    assert result["coverage"]["release_findings"] == 2
    assert result["coverage"]["instance_findings"] == 0
    assert result["coverage"]["findings_via_followed_hop"] == 2
    assert result["coverage"]["followed_hop_edges"] == 1
    assert result["coverage"]["scanned_resources_without_release"] == 0


def test_followed_hop_labels_the_intermediate():
    nodes, edges = _followed_chain()
    # The followed hop itself is stale: the finding is stale (worst of
    # the whole four-edge chain, including the extra edge).
    edges[3]["freshness"] = "stale"
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["affected_resource"]["id"] == RELEASE_1
    assert finding["followed_hop"] == {
        "intermediate_resource": {"type": "RESOURCE", "id": I_WEB,
                                  "kind": "ec2_instance", "label": "web-server"},
        "edge_id": "e-follow", "rel_type": "CONTAINS"}
    assert finding["evidence"]["edge_ids"] == [
        "e-affects", "e-contains", "e-hasscan", "e-follow"]
    assert finding["freshness"] == "stale"
    assert finding["edge_freshness"]["followed_contains"] == "stale"
    assert finding["provenance"]["followed_contains"] == "observed"
    assert any("e-follow" in a and I_WEB in a for a in finding["assumptions"])
    assert result["coverage"]["findings_via_followed_hop"] == 1
    assert result["coverage"]["followed_hop_edges"] == 1


def test_followed_hop_fans_out_to_two_releases():
    nodes, edges = _followed_chain()
    release2 = "local://release_artifact/payments-2.1"
    nodes.append(_resource_node(release2, "release_artifact", "payments-2.1"))
    edges.append(_edge("e-follow-2", "CONTAINS", ("RESOURCE", I_WEB),
                       ("RESOURCE", release2), classification="observed",
                       producer="cloud_import", evidence_id="inv-0001"))
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 2
    assert {f["affected_resource"]["id"] for f in result["findings"]} == {
        RELEASE_1, release2}
    assert result["coverage"]["findings_via_followed_hop"] == 2
    assert result["coverage"]["followed_hop_edges"] == 2


def test_scanned_resource_without_contains_to_release():
    """Slice 2: no CONTAINS to a release no longer means no finding.
    The instance finding stands, with the release leg UNKNOWN."""
    nodes, edges = _followed_chain()
    edges = [edge for edge in edges if edge["id"] != "e-follow"]
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["level"] == "instance"
    assert finding["affected_resource"]["id"] == I_WEB
    assert finding["release_attribution"]["status"] == "unknown"
    assert finding["release_attribution"]["releases"] == []
    assert result["coverage"]["scanned_resources_without_release"] == 1
    entry = result["scanned_resources_without_release"][0]
    assert entry["scan_id"] == SCAN_1
    assert entry["resource_id"] == I_WEB
    assert entry["has_scan_edge_id"] == "e-hasscan"
    assert result["coverage"]["has_scan_from_non_release"] == 1
    assert result["coverage"]["instance_findings"] == 1
    assert result["coverage"]["release_findings"] == 0


def test_contains_to_non_release_not_followed():
    """Slice 2: a CONTAINS to a non-release is still not followed — but
    the instance finding stands, with the release leg UNKNOWN."""
    nodes, edges = _followed_chain()
    other = "local://ec2_instance/i-other"
    nodes.append(_resource_node(other, "ec2_instance", "other"))
    edges = [edge for edge in edges if edge["id"] != "e-follow"]
    edges.append(_edge("e-follow-other", "CONTAINS", ("RESOURCE", I_WEB),
                       ("RESOURCE", other), classification="observed",
                       producer="cloud_import", evidence_id="inv-0001"))
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["level"] == "instance"
    assert finding["affected_resource"]["id"] == I_WEB
    assert finding["release_attribution"]["status"] == "unknown"
    assert result["coverage"]["contains_edges_not_to_release"] == 1
    assert result["coverage"]["scanned_resources_without_release"] == 1


def test_superseded_contains_not_followed():
    """Slice 2: a superseded CONTAINS is still not followed — but the
    instance finding stands, with the release leg UNKNOWN."""
    nodes, edges = _followed_chain()
    edges[3]["status"] = "superseded"
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["level"] == "instance"
    assert finding["affected_resource"]["id"] == I_WEB
    assert finding["release_attribution"]["status"] == "unknown"
    assert result["coverage"]["excluded_chain_links"] == 1
    assert result["excluded_chain_links"][0]["edge_id"] == "e-follow"
    assert result["excluded_chain_links"][0]["rel_type"] == "CONTAINS"
    assert result["excluded_chain_links"][0]["status"] == "superseded"
    assert result["coverage"]["scanned_resources_without_release"] == 1


def test_direct_finding_wins_over_followed_hop():
    nodes, edges = _followed_chain()
    # The same release is ALSO the direct HAS_SCAN source: one finding,
    # direct, not duplicated through the hop.
    edges.append(_edge("e-hasscan-direct", "HAS_SCAN", ("RESOURCE", RELEASE_1),
                       ("SBOM_SCAN", SCAN_1), evidence_id=SCAN_1))
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 1
    assert result["findings"][0]["followed_hop"] is None
    assert result["findings"][0]["evidence"]["edge_ids"] == [
        "e-affects", "e-contains", "e-hasscan-direct"]
    assert result["coverage"]["findings_via_followed_hop"] == 0


# ------------------------------------------------------------------ slice 2

def test_direct_release_attribution():
    nodes, edges = _pyyaml_chain()
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["level"] == "release"
    assert finding["affected_resource"]["id"] == RELEASE_1
    assert finding["release_attribution"]["status"] == "attributed"
    assert finding["release_attribution"]["releases"] == [RELEASE_1]
    assert "Direct HAS_SCAN" in finding["release_attribution"]["reason"]
    assert finding["evidence"]["scanned_resource_id"] == RELEASE_1
    assert finding["evidence"]["release_node_id"] == RELEASE_1
    assert result["coverage"]["release_findings"] == 1
    assert result["coverage"]["instance_findings"] == 0


def test_indirect_followed_release_attribution():
    nodes, edges = _followed_chain()
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["level"] == "release"
    assert finding["affected_resource"]["id"] == RELEASE_1
    assert finding["followed_hop"]["edge_id"] == "e-follow"
    assert finding["release_attribution"]["status"] == "attributed"
    assert finding["release_attribution"]["releases"] == [RELEASE_1]
    assert "CONTAINS edge" in finding["release_attribution"]["reason"]
    assert finding["evidence"]["scanned_resource_id"] == I_WEB
    assert finding["evidence"]["release_node_id"] == RELEASE_1
    assert result["coverage"]["release_findings"] == 1
    assert result["coverage"]["instance_findings"] == 0


def test_ambiguous_release_attribution_two_instances():
    """Two scanned instances yield different release sets for one scan:
    the deployment disagrees, so NO release is guessed. Both instance
    findings stand, each with the ambiguity stated."""
    release2 = "local://release_artifact/payments-2.1"
    other = "local://ec2_instance/i-other"
    nodes = [
        _advisory_node(GHSA_PYYAML, severity="critical", fixed_version="5.4"),
        _component_node(PY_YAML, "pyyaml", "5.3.1"),
        _scan_node(SCAN_1, RELEASE_1),
        _resource_node(I_WEB, "ec2_instance", "web-server"),
        _resource_node(other, "ec2_instance", "other"),
        _resource_node(RELEASE_1, "release_artifact", "payments-2.0"),
        _resource_node(release2, "release_artifact", "payments-2.1"),
    ]
    edges = [
        _edge("e-affects", "AFFECTS", ("ADVISORY", GHSA_PYYAML), ("COMPONENT", PY_YAML)),
        _edge("e-contains", "CONTAINS", ("SBOM_SCAN", SCAN_1), ("COMPONENT", PY_YAML)),
        _edge("e-hasscan-web", "HAS_SCAN", ("RESOURCE", I_WEB), ("SBOM_SCAN", SCAN_1)),
        _edge("e-hasscan-other", "HAS_SCAN", ("RESOURCE", other), ("SBOM_SCAN", SCAN_1)),
        _edge("e-follow-web", "CONTAINS", ("RESOURCE", I_WEB), ("RESOURCE", RELEASE_1),
              classification="observed", producer="cloud_import", evidence_id="inv-0001"),
        _edge("e-follow-other", "CONTAINS", ("RESOURCE", other), ("RESOURCE", release2),
              classification="observed", producer="cloud_import", evidence_id="inv-0001"),
    ]
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 2
    assert all(f["level"] == "instance" for f in result["findings"])
    assert {f["affected_resource"]["id"] for f in result["findings"]} == {I_WEB, other}
    for finding in result["findings"]:
        assert finding["release_attribution"]["status"] == "ambiguous"
        assert finding["release_attribution"]["candidates"] == [RELEASE_1, release2]
        assert "different release sets" in finding["release_attribution"]["reason"]
        assert "single deployment link" in finding["release_attribution"]["would_need"]
    assert result["coverage"]["release_findings"] == 0
    assert result["coverage"]["instance_findings"] == 2
    assert result["coverage"]["ambiguous_attributions"] == 1
    entry = result["ambiguous_attributions"][0]
    assert entry["kind"] == "followed"
    assert entry["scan_id"] == SCAN_1
    assert entry["candidates"] == [RELEASE_1, release2]


def test_ambiguous_direct_two_releases_claim_one_scan():
    """Two releases claim the same scan directly: one scan has one
    target, so the evidence conflicts and no release is guessed."""
    release2 = "local://release_artifact/payments-2.1"
    nodes = [
        _advisory_node(GHSA_PYYAML, severity="critical", fixed_version="5.4"),
        _component_node(PY_YAML, "pyyaml", "5.3.1"),
        _scan_node(SCAN_1, RELEASE_1),
        _resource_node(RELEASE_1, "release_artifact", "payments-2.0"),
        _resource_node(release2, "release_artifact", "payments-2.1"),
    ]
    edges = [
        _edge("e-affects", "AFFECTS", ("ADVISORY", GHSA_PYYAML), ("COMPONENT", PY_YAML)),
        _edge("e-contains", "CONTAINS", ("SBOM_SCAN", SCAN_1), ("COMPONENT", PY_YAML)),
        _edge("e-hasscan-1", "HAS_SCAN", ("RESOURCE", RELEASE_1), ("SBOM_SCAN", SCAN_1)),
        _edge("e-hasscan-2", "HAS_SCAN", ("RESOURCE", release2), ("SBOM_SCAN", SCAN_1)),
    ]
    result = correlate_exposure(_graph(nodes, edges))
    assert result["findings"] == []
    assert result["coverage"]["ambiguous_attributions"] == 1
    entry = result["ambiguous_attributions"][0]
    assert entry["kind"] == "direct"
    assert entry["candidates"] == [RELEASE_1, release2]
    assert "no release is guessed" in entry["reason"]


def test_duplicate_paths_deduped_to_one_finding():
    """The same (advisory, component, scan, release) reached through
    two instances that both contain the release is ONE finding; the
    second path is recorded as an alternate, not a duplicate finding."""
    other = "local://ec2_instance/i-other"
    nodes = [
        _advisory_node(GHSA_PYYAML, severity="critical", fixed_version="5.4"),
        _component_node(PY_YAML, "pyyaml", "5.3.1"),
        _scan_node(SCAN_1, RELEASE_1),
        _resource_node(I_WEB, "ec2_instance", "web-server"),
        _resource_node(other, "ec2_instance", "other"),
        _resource_node(RELEASE_1, "release_artifact", "payments-2.0"),
    ]
    edges = [
        _edge("e-affects", "AFFECTS", ("ADVISORY", GHSA_PYYAML), ("COMPONENT", PY_YAML)),
        _edge("e-contains", "CONTAINS", ("SBOM_SCAN", SCAN_1), ("COMPONENT", PY_YAML)),
        _edge("e-hasscan-a", "HAS_SCAN", ("RESOURCE", I_WEB), ("SBOM_SCAN", SCAN_1)),
        _edge("e-hasscan-b", "HAS_SCAN", ("RESOURCE", other), ("SBOM_SCAN", SCAN_1)),
        _edge("e-follow-a", "CONTAINS", ("RESOURCE", I_WEB), ("RESOURCE", RELEASE_1),
              classification="observed", producer="cloud_import", evidence_id="inv-0001"),
        _edge("e-follow-b", "CONTAINS", ("RESOURCE", other), ("RESOURCE", RELEASE_1),
              classification="observed", producer="cloud_import", evidence_id="inv-0001"),
    ]
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["level"] == "release"
    assert finding["affected_resource"]["id"] == RELEASE_1
    # Deterministic first path: the lowest has_scan edge id wins.
    assert finding["followed_hop"]["intermediate_resource"]["id"] == I_WEB
    assert finding["followed_hop"]["edge_id"] == "e-follow-a"
    assert len(finding["alternate_paths"]) == 1
    alternate = finding["alternate_paths"][0]
    assert alternate["followed_hop"]["intermediate_resource"]["id"] == other
    assert alternate["followed_hop"]["edge_id"] == "e-follow-b"
    assert alternate["edge_ids"] == ["e-affects", "e-contains", "e-hasscan-b", "e-follow-b"]
    assert result["coverage"]["duplicate_paths_merged"] == 1


def test_both_levels_in_one_response():
    """One advisory, two scans: scan-1 ran on an instance with no
    release leg (instance finding), scan-2 ran on a release directly
    (release finding). Both levels in one response, same evidence."""
    scan2 = "scan-2"
    nodes = [
        _advisory_node(GHSA_PYYAML, severity="critical", fixed_version="5.4"),
        _component_node(PY_YAML, "pyyaml", "5.3.1"),
        _scan_node(SCAN_1, RELEASE_1),
        _scan_node(scan2, RELEASE_1),
        _resource_node(I_WEB, "ec2_instance", "web-server"),
        _resource_node(RELEASE_1, "release_artifact", "payments-2.0"),
    ]
    edges = [
        _edge("e-affects", "AFFECTS", ("ADVISORY", GHSA_PYYAML), ("COMPONENT", PY_YAML)),
        _edge("e-contains-1", "CONTAINS", ("SBOM_SCAN", SCAN_1), ("COMPONENT", PY_YAML)),
        _edge("e-contains-2", "CONTAINS", ("SBOM_SCAN", scan2), ("COMPONENT", PY_YAML)),
        _edge("e-hasscan-1", "HAS_SCAN", ("RESOURCE", I_WEB), ("SBOM_SCAN", SCAN_1)),
        _edge("e-hasscan-2", "HAS_SCAN", ("RESOURCE", RELEASE_1), ("SBOM_SCAN", scan2)),
    ]
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 2
    by_level = {f["level"]: f for f in result["findings"]}
    assert by_level["instance"]["affected_resource"]["id"] == I_WEB
    assert by_level["instance"]["release_attribution"]["status"] == "unknown"
    assert by_level["release"]["affected_resource"]["id"] == RELEASE_1
    assert by_level["release"]["release_attribution"]["status"] == "attributed"
    assert result["coverage"]["instance_findings"] == 1
    assert result["coverage"]["release_findings"] == 1


def test_stale_release_attribution_stale_advisory():
    """A stale advisory (stale AFFECTS edge) still forms a release
    finding — labelled stale, attribution still attributed."""
    nodes, edges = _pyyaml_chain()
    edges[0]["freshness"] = "stale"
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["level"] == "release"
    assert finding["freshness"] == "stale"
    assert finding["edge_freshness"]["affects"] == "stale"
    assert finding["release_attribution"]["status"] == "attributed"


def test_finding_is_detected_exposure_not_attack_path():
    """Every finding — release level and instance level alike — says
    it is a detected exposure, not a verified modeled attack path."""
    if not _P7_GRAPH.exists():
        pytest.skip(f"P7 verify graph not present: {_P7_GRAPH}")
    graphs = [_json.loads(_P7_GRAPH.read_text())]
    nodes, edges = _followed_chain()
    edges = [edge for edge in edges if edge["id"] != "e-follow"]
    graphs.append(_graph(nodes, edges))
    for graph in graphs:
        for finding in correlate_exposure(graph)["findings"]:
            assert "Detected exposure" in finding["statement"]
            assert "not a verified modeled attack path" in finding["statement"]
            assert "not an observed compromise" in finding["statement"]
            assert any("detected exposure" in a for a in finding["assumptions"])
            assert any("not a verified modeled attack path" in a
                       for a in finding["assumptions"])


def test_instance_finding_statement_names_scanned_resource():
    """Slice 3 fix (register wording defect): an instance finding's
    scanned resource is not a release artifact, so its statement and
    assumptions must not say "scanned release artifact"."""
    nodes, edges = _followed_chain()
    edges = [edge for edge in edges if edge["id"] != "e-follow"]
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["level"] == "instance"
    assert "scanned resource" in finding["statement"]
    assert "scanned release artifact" not in finding["statement"]
    assert "Detected exposure" in finding["statement"]
    assert "not a verified modeled attack path" in finding["statement"]
    assert finding["assumptions"][0] == (
        "The component version recorded in the scan is the version "
        "present in the scanned resource.")
    assert not any("scanned release artifact" in a
                   for a in finding["assumptions"])
    # The envelope is response-wide, so it names the scanned resource
    # too and never presents the release as the only case.
    assert result["assumptions"][0].startswith(
        "The component version recorded in the scan is the version "
        "present in the scanned resource")


def test_release_finding_statement_names_release_artifact():
    """A release finding (direct or followed) keeps the release
    wording — the component version IS present in the scanned release
    artifact (directly, or through the followed hop)."""
    nodes, edges = _followed_chain()
    result = correlate_exposure(_graph(nodes, edges))
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["level"] == "release"
    assert "scanned release artifact" in finding["statement"]
    assert finding["assumptions"][0] == (
        "The component version recorded in the scan is the version "
        "present in the scanned release artifact.")
