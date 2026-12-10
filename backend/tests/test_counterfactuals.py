"""P3 slice 5 — counterfactuals over slices 1–4.

Tests are written against p3-plan.md §"Slice 5 — Counterfactuals"
before the module: a hypothetical delta (edge removals and/or edge
additions) is applied to an in-memory copy of the graph response, and
slice-1/2 correlation, slice-3 cut sets and slice-4 radius are
re-run on the copy. The before/after finding sets are returned with
the delta attached; every finding and the envelope are stamped
``counterfactual: true``; hypothetical additions carry provenance
``assumption`` with a named producer; nothing is written to the store.
This follows the PolicyRecheck pattern: hypothetical updated facts,
never a replacement for saved evidence. Fixtures are inventory graph
responses in the exact shape ``inventory_security_graph`` emits (same
builders as the slice-1/3/4 tests, kept here so this file is
self-contained).
"""

import copy
import json
from pathlib import Path

import pytest

from backend.app.blast_radius import blast_radius
from backend.app.counterfactuals import (
    CounterfactualLimitError,
    counterfactual,
)
from backend.app.cut_sets import cut_sets
from backend.app.exposure import ExposureError, correlate_exposure

GHSA_PYYAML = "GHSA-8q59-q68h-6hv4"
PYSEC_PYYAML = "PYSEC-2023-74"
PY_YAML = "pkg:pypi/pyyaml@5.3.1"
SCAN_1 = "scan-1"
RELEASE_1 = "local://release_artifact/payments-2.0"
I_WEB = "local://ec2_instance/i-web"
CONTRACT_1 = "contract-1"
ANALYSIS_1 = "analysis-1"
PRODUCER = "hypothetical:what-if-scan"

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


def _hypothetical_edge(edge_id, rel_type, source, target, producer=PRODUCER, **kwargs):
    edge = _edge(edge_id, rel_type, source, target, **kwargs)
    edge["provenance"] = {"classification": "assumption",
                          "producer": producer,
                          "evidence_id": "hypothetical"}
    return edge


def _graph(nodes, edges):
    return {"schema_version": 7, "scope": "saved_inventory_evidence",
            "inventory": {"id": "inv-0001",
                          "collected_at": "2026-12-07T00:00:00Z"},
            "as_of": "2026-12-07T00:00:00Z",
            "nodes": nodes, "edges": edges}


def _direct_chain(advisory_id=GHSA_PYYAML, suffix=""):
    nodes = [
        _advisory_node(advisory_id, severity="critical", fixed_version="5.4"),
        _component_node(PY_YAML, "pyyaml", "5.3.1"),
        _scan_node(SCAN_1, RELEASE_1),
        _resource_node(RELEASE_1, "release_artifact", "payments-2.0"),
    ]
    edges = [
        _edge(f"e-affects{suffix}", "AFFECTS", ("ADVISORY", advisory_id),
              ("COMPONENT", PY_YAML), evidence_id=SCAN_1),
        _edge(f"e-contains{suffix}", "CONTAINS", ("SBOM_SCAN", SCAN_1),
              ("COMPONENT", PY_YAML), evidence_id=SCAN_1),
        _edge(f"e-hasscan{suffix}", "HAS_SCAN", ("RESOURCE", RELEASE_1),
              ("SBOM_SCAN", SCAN_1), evidence_id=SCAN_1),
    ]
    return nodes, edges


def _stamped(findings):
    return [dict(finding, counterfactual=True) for finding in findings]


def test_removing_affects_edge_empties_findings():
    """Plan case (a): removing the AFFECTS edge of the only chain
    yields zero findings after, one before, with the delta recorded."""
    nodes, edges = _direct_chain()
    result = counterfactual(_graph(nodes, edges),
                            remove_edge_ids=["e-affects"], add_edges=[])
    assert result["counterfactual"] is True
    assert result["scope"] == "vulnerability_counterfactual"
    assert len(result["before"]["findings"]) == 1
    assert result["after"]["findings"] == []
    assert result["delta"]["remove_edge_ids"] == ["e-affects"]
    assert result["delta"]["add_edges"] == []
    assert result["changed"] is True
    assert result["note"] is None
    assert all(f["counterfactual"] is True
               for f in result["before"]["findings"])
    # The cut-set re-run follows the findings: three size-1 sets
    # (one per chain edge) before, none after.
    assert len(result["before"]["cut_sets"][GHSA_PYYAML]["cut_sets"]) == 3
    assert result["after"]["cut_sets"][GHSA_PYYAML]["cut_sets"] == []
    # The radius re-run follows too: release before, empty after.
    assert result["before"]["blast_radius"][GHSA_PYYAML]["affected"]["releases"]
    assert result["after"]["blast_radius"][GHSA_PYYAML]["affected"]["releases"] == []


def test_adding_edge_creates_finding_with_assumption_provenance():
    """Plan case (b): adding a hypothetical edge yields a finding
    stamped counterfactual: true whose provenance is assumption with
    the named hypothetical producer — and the original response is
    unchanged."""
    nodes, edges = _direct_chain()
    # No HAS_SCAN edge yet, so there is no finding at all.
    edges = [edge for edge in edges if edge["type"] != "HAS_SCAN"]
    graph = _graph(nodes, edges)
    before = copy.deepcopy(graph)
    hypothetical = _hypothetical_edge(
        "e-hyp-hasscan", "HAS_SCAN", ("RESOURCE", RELEASE_1),
        ("SBOM_SCAN", SCAN_1))
    result = counterfactual(graph, remove_edge_ids=[],
                            add_edges=[hypothetical])
    assert len(result["before"]["findings"]) == 0
    assert len(result["after"]["findings"]) == 1
    finding = result["after"]["findings"][0]
    assert finding["counterfactual"] is True
    assert finding["provenance"]["has_scan"] == "assumption"
    assert finding["evidence"]["edge_ids"] == [
        "e-affects", "e-contains", "e-hyp-hasscan"]
    assert result["delta"]["add_edges"][0]["provenance"] == {
        "classification": "assumption", "producer": PRODUCER,
        "evidence_id": "hypothetical"}
    assert result["delta"]["producers"] == [PRODUCER]
    assert result["changed"] is True
    assert graph == before


def test_no_change_states_it_plainly():
    """Plan case (c): a counterfactual that changes nothing states
    that plainly."""
    nodes, edges = _direct_chain()
    nodes.append(_contract_node(CONTRACT_1))
    edges.append(_edge("e-protects", "PROTECTS", ("CONTRACT", CONTRACT_1),
                       ("RESOURCE", RELEASE_1), evidence_id="inv-0001",
                       status="superseded"))
    result = counterfactual(_graph(nodes, edges),
                            remove_edge_ids=["e-protects"], add_edges=[])
    assert result["changed"] is False
    assert "changes nothing" in result["note"]
    assert result["before"]["findings"] == result["after"]["findings"]


def test_added_edge_without_provenance_rejected():
    """Plan case (d): an added edge with no provenance is rejected,
    not assumed — and so is one whose provenance is not an
    assumption with a named producer."""
    nodes, edges = _direct_chain()
    graph = _graph(nodes, edges)
    no_provenance = _edge("e-hyp", "HAS_SCAN", ("RESOURCE", RELEASE_1),
                          ("SBOM_SCAN", SCAN_1))
    del no_provenance["provenance"]
    with pytest.raises(ExposureError, match="provenance"):
        counterfactual(graph, remove_edge_ids=[], add_edges=[no_provenance])
    stored_provenance = _edge("e-hyp", "HAS_SCAN", ("RESOURCE", RELEASE_1),
                              ("SBOM_SCAN", SCAN_1))
    with pytest.raises(ExposureError, match="assumption"):
        counterfactual(graph, remove_edge_ids=[], add_edges=[stored_provenance])
    unnamed = _hypothetical_edge("e-hyp", "HAS_SCAN", ("RESOURCE", RELEASE_1),
                                 ("SBOM_SCAN", SCAN_1), producer="")
    with pytest.raises(ExposureError, match="producer"):
        counterfactual(graph, remove_edge_ids=[], add_edges=[unnamed])


def test_output_never_claims_stored_evidence():
    """Plan case (e): the output never claims the hypothetical is
    stored evidence."""
    nodes, edges = _direct_chain()
    result = counterfactual(_graph(nodes, edges),
                            remove_edge_ids=["e-affects"], add_edges=[])
    assert result["counterfactual"] is True
    assert "Detected exposure" in result["statement"]
    assert any("in-memory copy" in assumption
               and "Nothing in the store changed" in assumption
               for assumption in result["assumptions"])
    assert any("not saved evidence" in assumption
               for assumption in result["assumptions"])
    # The before findings are the stored baseline shown inside a
    # counterfactual response; their own provenance is unchanged.
    assert result["before"]["findings"][0]["provenance"]["affects"] == "derived_fact"


def test_before_after_agree_with_direct_reruns():
    """Before/after sets agree with direct re-runs of each correlator
    (correlation, cut sets, radius) on the original and the modified
    graph."""
    nodes, edges = _direct_chain()
    nodes.append(_contract_node(CONTRACT_1))
    nodes.append(_analysis_node(ANALYSIS_1))
    edges.append(_edge("e-protects", "PROTECTS", ("CONTRACT", CONTRACT_1),
                       ("RESOURCE", RELEASE_1), evidence_id="inv-0001"))
    edges.append(_edge("e-assesses", "ASSESSES", ("ANALYSIS", ANALYSIS_1),
                       ("CONTRACT", CONTRACT_1), evidence_id="inv-0001"))
    graph = _graph(nodes, edges)
    modified = copy.deepcopy(graph)
    modified["edges"] = [edge for edge in modified["edges"]
                         if edge["id"] != "e-protects"]
    result = counterfactual(graph, remove_edge_ids=["e-protects"],
                            add_edges=[])
    assert result["before"]["findings"] == _stamped(
        correlate_exposure(graph)["findings"])
    assert result["after"]["findings"] == _stamped(
        correlate_exposure(modified)["findings"])
    assert result["before"]["cut_sets"][GHSA_PYYAML] == cut_sets(
        graph, advisory_id=GHSA_PYYAML)
    assert result["after"]["cut_sets"][GHSA_PYYAML] == cut_sets(
        modified, advisory_id=GHSA_PYYAML)
    assert result["before"]["blast_radius"][GHSA_PYYAML] == blast_radius(
        graph, advisory_id=GHSA_PYYAML)
    assert result["after"]["blast_radius"][GHSA_PYYAML] == blast_radius(
        modified, advisory_id=GHSA_PYYAML)
    # The radius re-run shows the delta: the contract and analysis
    # leave the radius, while the findings (and their cut sets) are
    # untouched — the three re-runs are independent.
    assert result["before"]["blast_radius"][GHSA_PYYAML]["affected"]["contracts"]
    assert result["after"]["blast_radius"][GHSA_PYYAML]["affected"]["contracts"] == []
    assert result["after"]["blast_radius"][GHSA_PYYAML]["affected"]["analyses"] == []
    assert result["before"]["findings"] == result["after"]["findings"]
    assert result["changed"] is True


def test_removing_unknown_edge_rejected():
    nodes, edges = _direct_chain()
    with pytest.raises(ExposureError, match="not stored"):
        counterfactual(_graph(nodes, edges),
                       remove_edge_ids=["e-no-such-edge"], add_edges=[])


def test_added_edge_id_collision_rejected():
    nodes, edges = _direct_chain()
    collision = _hypothetical_edge("e-affects", "HAS_SCAN",
                                   ("RESOURCE", RELEASE_1),
                                   ("SBOM_SCAN", SCAN_1))
    with pytest.raises(ExposureError, match="already stored"):
        counterfactual(_graph(nodes, edges), remove_edge_ids=[],
                       add_edges=[collision])


def test_counterfactual_is_deterministic_and_pure():
    nodes, edges = _direct_chain()
    graph = _graph(nodes, edges)
    before = copy.deepcopy(graph)
    first = counterfactual(graph, remove_edge_ids=["e-affects"], add_edges=[])
    second = counterfactual(graph, remove_edge_ids=["e-affects"], add_edges=[])
    assert first == second
    assert graph == before


def test_cap_fail_closed():
    nodes, edges = _direct_chain()
    hypothetical = _hypothetical_edge(
        "e-hyp-hasscan", "HAS_SCAN", ("RESOURCE", RELEASE_1),
        ("SBOM_SCAN", SCAN_1))
    with pytest.raises(CounterfactualLimitError, match="more than 1"):
        counterfactual(_graph(nodes, edges),
                       remove_edge_ids=["e-affects"],
                       add_edges=[hypothetical], max_delta_edges=1)


def test_p7_real_graph():
    """The real P7 graph: removing GHSA's AFFECTS edge (e2) takes
    GHSA's findings out of the after set and empties its radius,
    while PYSEC's findings are untouched."""
    if not _P7_GRAPH.exists():
        pytest.skip(f"P7 verify graph not present: {_P7_GRAPH}")
    graph = json.loads(_P7_GRAPH.read_text())
    assert len(correlate_exposure(graph)["findings"]) == 2
    result = counterfactual(graph, remove_edge_ids=["e2"], add_edges=[])
    assert len(result["before"]["findings"]) == 2
    assert len(result["after"]["findings"]) == 1
    assert result["after"]["findings"][0]["vulnerability"]["advisory_id"] == PYSEC_PYYAML
    assert result["before"]["blast_radius"][GHSA_PYYAML]["affected"]["releases"]
    assert result["after"]["blast_radius"][GHSA_PYYAML]["affected"]["releases"] == []
    assert result["before"]["blast_radius"][PYSEC_PYYAML] == result["after"]["blast_radius"][PYSEC_PYYAML]
    assert result["changed"] is True


def test_rejects_unresolved_hypothetical_relationship():
    nodes, edges = _direct_chain()
    delta = _hypothetical_edge("edge", "HAS_SCAN", ("RESOURCE", "local://missing/asset"),
                               ("SBOM_SCAN", SCAN_1))
    with pytest.raises(ExposureError, match="absent"):
        counterfactual(_graph(nodes, edges), remove_edge_ids=[], add_edges=[delta])
