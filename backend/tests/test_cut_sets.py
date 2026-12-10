"""P3 slice 3 — cut sets over the slice-2 correlator.

Fixtures are inventory graph responses in the exact shape
``inventory_security_graph`` emits (same builders as test_exposure.py,
kept here so this file is self-contained). Advisory / component data
is real, from the genuine E03 OSV scans (PyYAML 5.3.1).
"""

import copy

import pytest

from backend.app.cut_sets import CutSetLimitError, cut_sets, verify_cut_set
from backend.app.exposure import ExposureError, correlate_exposure

GHSA_PYYAML = "GHSA-8q59-q68h-6hv4"
PYSEC_PYYAML = "PYSEC-2023-74"
PY_YAML = "pkg:pypi/pyyaml@5.3.1"
REQUESTS = "pkg:pypi/requests@2.31.0"
SCAN_1 = "scan-1"
SCAN_2 = "scan-2"
RELEASE_1 = "local://release_artifact/payments-2.0"
RELEASE_2 = "local://release_artifact/payments-2.1"
I_WEB = "local://ec2_instance/i-web"
I_OTHER = "local://ec2_instance/i-other"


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
    return {"schema_version": 7, "scope": "saved_inventory_evidence",
            "inventory": {"id": "inv-0001",
                          "collected_at": "2026-12-07T00:00:00Z"},
            "as_of": "2026-12-07T00:00:00Z",
            "nodes": nodes, "edges": edges}


def _direct_chain(advisory_id=GHSA_PYYAML, scan_id=SCAN_1, release_id=RELEASE_1,
                  suffix=""):
    """One advisory, one scan, one release: chain [affects, contains, has_scan]."""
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


def _followed_chain():
    """The scan ran on i-web, which CONTAINS the release: chain
    [affects, contains, has_scan, followed_contains]."""
    nodes = [
        _advisory_node(GHSA_PYYAML, severity="critical", fixed_version="5.4"),
        _component_node(PY_YAML, "pyyaml", "5.3.1"),
        _scan_node(SCAN_1, RELEASE_1),
        _resource_node(I_WEB, "ec2_instance", "web-server"),
        _resource_node(RELEASE_1, "release_artifact", "payments-2.0"),
    ]
    edges = [
        _edge("e-affects", "AFFECTS", ("ADVISORY", GHSA_PYYAML),
              ("COMPONENT", PY_YAML), evidence_id=SCAN_1),
        _edge("e-contains", "CONTAINS", ("SBOM_SCAN", SCAN_1),
              ("COMPONENT", PY_YAML), evidence_id=SCAN_1),
        _edge("e-hasscan", "HAS_SCAN", ("RESOURCE", I_WEB),
              ("SBOM_SCAN", SCAN_1), evidence_id=SCAN_1),
        _edge("e-follow", "CONTAINS", ("RESOURCE", I_WEB),
              ("RESOURCE", RELEASE_1), classification="observed",
              producer="cloud_import", evidence_id="inv-0001"),
    ]
    return nodes, edges


def _two_disjoint_chains():
    """Two independent findings with disjoint chains: different
    advisories, different components, different scans, different
    releases. (Two advisories over the SAME component would
    cross-combine — each would form a finding through both scans.)"""
    nodes1, edges1 = _direct_chain(advisory_id=GHSA_PYYAML, scan_id=SCAN_1,
                                   release_id=RELEASE_1, suffix="-1")
    nodes2, edges2 = _direct_chain(advisory_id=PYSEC_PYYAML, scan_id=SCAN_2,
                                   release_id=RELEASE_2, suffix="-2")
    nodes2 = [dict(node, id=REQUESTS, label="requests 2.31.0",
                   attributes={"name": "requests", "version": "2.31.0",
                               "ecosystem": "pypi", "purl": REQUESTS})
              if node["id"] == PY_YAML else node for node in nodes2]
    edges2 = [dict(edge, target={"type": "COMPONENT", "id": REQUESTS})
              if edge["type"] in ("AFFECTS", "CONTAINS") else edge
              for edge in edges2]
    nodes = nodes1 + [node for node in nodes2 if node["id"] not in
                      {n["id"] for n in nodes1}]
    return _graph(nodes, edges1 + edges2)


def _finding_ids(graph):
    return [finding["id"] for finding in correlate_exposure(graph)["findings"]]


def _independent_rerun(graph, edge_ids):
    """Independent check: re-run the correlator with edges removed."""
    removed = set(edge_ids)
    copied = copy.deepcopy(graph)
    copied["edges"] = [edge for edge in copied["edges"]
                       if edge.get("id") not in removed]
    return correlate_exposure(copied)["findings"]


def test_one_edge_cut_direct_finding():
    nodes, edges = _direct_chain()
    graph = _graph(nodes, edges)
    baseline = correlate_exposure(graph)
    assert len(baseline["findings"]) == 1
    result = cut_sets(graph, advisory_id=GHSA_PYYAML)
    assert result["scope"] == "vulnerability_cut_sets"
    assert result["target"]["advisory_id"] == GHSA_PYYAML
    assert len(result["cut_sets"]) == 3
    by_edges = {tuple(edge["edge_id"] for edge in s["edges"])
                for s in result["cut_sets"]}
    assert by_edges == {("e-affects",), ("e-contains",), ("e-hasscan",)}
    for cut in result["cut_sets"]:
        assert cut["verified"] == {"eliminates": True, "minimal": True,
                                   "by_rerun": True}
        assert cut["target_finding_ids"] == [baseline["findings"][0]["id"]]
        assert "NOT a recommendation" in result["statement"]
        assert "not a recommendation" in cut["meaning"]
        # Independent re-run: the finding is really gone.
        assert _independent_rerun(graph, [e["edge_id"] for e in cut["edges"]]) == []
    roles = {edge["edge_id"]: edge["role"]
             for s in result["cut_sets"] for edge in s["edges"]}
    assert roles == {"e-affects": "affects", "e-contains": "contains",
                     "e-hasscan": "has_scan"}
    assert result["evaluations"] <= 10


def test_one_edge_cut_followed_hop_finding():
    """Cutting the CONTAINS hop and cutting the HAS_SCAN edge are
    different size-1 sets, both verified by re-run."""
    nodes, edges = _followed_chain()
    graph = _graph(nodes, edges)
    baseline = correlate_exposure(graph)
    assert len(baseline["findings"]) == 1
    target_id = baseline["findings"][0]["id"]
    result = cut_sets(graph, advisory_id=GHSA_PYYAML)
    by_edges = {tuple(edge["edge_id"] for edge in s["edges"])
                for s in result["cut_sets"]}
    assert ("e-follow",) in by_edges
    assert ("e-hasscan",) in by_edges
    assert ("e-affects",) in by_edges
    assert ("e-contains",) in by_edges
    assert len(result["cut_sets"]) == 4
    for cut in result["cut_sets"]:
        assert cut["verified"]["minimal"] is True
        # Independent re-run: the release finding is gone. (Cutting the
        # hop leaves the exposure standing at instance level — the
        # finding drops a level, it does not vanish entirely.)
        remaining = _independent_rerun(graph, [e["edge_id"] for e in cut["edges"]])
        assert all(f["id"] != target_id for f in remaining)
    hop_cut = next(s for s in result["cut_sets"]
                   if [e["edge_id"] for e in s["edges"]] == ["e-follow"])
    assert hop_cut["edges"][0]["role"] == "followed_contains"
    assert "followed CONTAINS hop" in hop_cut["meaning"]
    assert "from local://ec2_instance/i-web to release" in hop_cut["meaning"]
    remaining = _independent_rerun(graph, ["e-follow"])
    assert len(remaining) == 1
    assert remaining[0]["level"] == "instance"
    assert remaining[0]["affected_resource"]["id"] == I_WEB
    assert remaining[0]["release_attribution"]["status"] == "unknown"


def test_two_edge_minimal_set_no_single_edge_suffices():
    """Two independent findings (disjoint chains: different advisories,
    different components, different scans, different releases). No
    single edge eliminates both; every minimal set has one edge from
    each chain."""
    graph = _two_disjoint_chains()
    baseline = correlate_exposure(graph)
    assert len(baseline["findings"]) == 2
    target_ids = _finding_ids(graph)
    result = cut_sets(graph, finding_ids=target_ids)
    assert result["target"]["finding_ids"] == sorted(target_ids)
    assert all(len(s["edges"]) == 2 for s in result["cut_sets"])
    assert len(result["cut_sets"]) == 9  # 3 chain edges x 3 chain edges
    assert ("e-affects-1", "e-affects-2") in {
        tuple(e["edge_id"] for e in s["edges"]) for s in result["cut_sets"]}
    for cut in result["cut_sets"]:
        edge_ids = [e["edge_id"] for e in cut["edges"]]
        assert any(eid.endswith("-1") for eid in edge_ids)
        assert any(eid.endswith("-2") for eid in edge_ids)
        assert cut["finding_ids"] == sorted(target_ids)
        # Independent re-run: both findings gone.
        assert _independent_rerun(graph, edge_ids) == []
        # Minimality, checked by the verifier: no single edge suffices.
        verdict = verify_cut_set(graph, target_finding_ids=target_ids,
                                 edge_ids=edge_ids)
        assert verdict["eliminates"] is True
        assert verdict["minimal"] is True
    # And no size-1 set exists at all.
    assert not any(len(s["edges"]) == 1 for s in result["cut_sets"])


def test_non_minimal_set_rejected():
    nodes, edges = _direct_chain()
    graph = _graph(nodes, edges)
    target_ids = _finding_ids(graph)
    verdict = verify_cut_set(graph, target_finding_ids=target_ids,
                             edge_ids=["e-affects", "e-contains"])
    assert verdict["eliminates"] is True
    assert verdict["minimal"] is False
    assert verdict["non_minimal_witness"] == ["e-affects"]
    assert verdict["proper_subsets_checked"] == 3
    verdict = verify_cut_set(graph, target_finding_ids=target_ids,
                             edge_ids=["e-affects"])
    assert verdict["eliminates"] is True
    assert verdict["minimal"] is True
    assert verdict["non_minimal_witness"] is None
    # A set that does not eliminate is not minimal either.
    graph2 = _two_disjoint_chains()
    both = _finding_ids(graph2)
    by_advisory = {f["vulnerability"]["advisory_id"]: f["id"]
                   for f in correlate_exposure(graph2)["findings"]}
    verdict = verify_cut_set(graph2, target_finding_ids=both,
                             edge_ids=["e-affects-1"])
    assert verdict["eliminates"] is False
    assert verdict["minimal"] is False
    assert verdict["surviving_finding_ids"] == [by_advisory[PYSEC_PYYAML]]


def test_cut_eliminates_one_finding_not_another_sharing_edge():
    """Two advisories, one scan, one release: the chains share the
    CONTAINS and HAS_SCAN edges and differ in the AFFECTS edge.
    Cutting one AFFECTS edge kills one finding, not the other."""
    nodes, edges = _direct_chain()
    edges.append(_edge("e-affects-2", "AFFECTS", ("ADVISORY", PYSEC_PYYAML),
                       ("COMPONENT", PY_YAML), evidence_id=SCAN_1))
    nodes.append(_advisory_node(PYSEC_PYYAML, severity="medium", fixed_version="6.0"))
    graph = _graph(nodes, edges)
    baseline = correlate_exposure(graph)
    assert len(baseline["findings"]) == 2
    by_advisory = {f["vulnerability"]["advisory_id"]: f["id"]
                   for f in baseline["findings"]}
    ghsa_id, pysec_id = by_advisory[GHSA_PYYAML], by_advisory[PYSEC_PYYAML]
    # The verifier: cutting e-affects eliminates GHSA only.
    verdict = verify_cut_set(graph, target_finding_ids=[ghsa_id],
                             edge_ids=["e-affects"])
    assert verdict["eliminates"] is True
    assert verdict["eliminated_finding_ids"] == [ghsa_id]
    verdict = verify_cut_set(graph, target_finding_ids=[ghsa_id, pysec_id],
                             edge_ids=["e-affects"])
    assert verdict["eliminates"] is False
    assert verdict["surviving_finding_ids"] == [pysec_id]
    # The enumerator: a cut for GHSA that also kills PYSEC says so.
    result = cut_sets(graph, advisory_id=GHSA_PYYAML)
    shared_cut = next(s for s in result["cut_sets"]
                      if [e["edge_id"] for e in s["edges"]] == ["e-contains"])
    assert shared_cut["finding_ids"] == sorted([ghsa_id, pysec_id])
    assert shared_cut["target_finding_ids"] == [ghsa_id]
    # Independent re-run: cutting e-affects leaves PYSEC standing.
    remaining = _independent_rerun(graph, ["e-affects"])
    assert [f["id"] for f in remaining] == [pysec_id]


def test_empty_advisory_no_cut_sets():
    nodes, edges = _direct_chain()
    graph = _graph(nodes, edges)
    result = cut_sets(graph, advisory_id="GHSA-0000-no-such-advisory")
    assert result["cut_sets"] == []
    assert result["findings"] == []
    assert result["target"]["finding_ids"] == []
    assert "nothing to cut" in result["note"]
    # An advisory with no findings at all (no AFFECTS edge) is the same.
    nodes2, edges2 = _direct_chain()
    edges2 = [edge for edge in edges2 if edge["type"] != "AFFECTS"]
    result = cut_sets(_graph(nodes2, edges2), advisory_id=GHSA_PYYAML)
    assert result["cut_sets"] == []
    assert "nothing to cut" in result["note"]


def test_unknown_attribution_cut_set_says_so():
    """An instance finding (release leg UNKNOWN) still gets cut sets —
    but the cut says it eliminates the instance finding only and says
    nothing about any release."""
    nodes, edges = _followed_chain()
    edges = [edge for edge in edges if edge["id"] != "e-follow"]
    graph = _graph(nodes, edges)
    baseline = correlate_exposure(graph)
    assert len(baseline["findings"]) == 1
    assert baseline["findings"][0]["level"] == "instance"
    assert baseline["findings"][0]["release_attribution"]["status"] == "unknown"
    result = cut_sets(graph, advisory_id=GHSA_PYYAML)
    assert len(result["cut_sets"]) == 3
    assert result["attribution_note"] is not None
    assert "UNKNOWN" in result["attribution_note"]
    assert "says nothing about any release" in result["attribution_note"]
    for cut in result["cut_sets"]:
        assert cut["attribution_note"] is not None
        assert cut["findings"][0]["release_attribution_status"] == "unknown"
        assert cut["findings"][0]["level"] == "instance"


def test_ambiguous_attribution_cut_set_says_so():
    """Two instances yielding different release sets: the instance
    findings are ambiguous. A shared edge cuts both; the cut says the
    attribution is AMBIGUOUS and does not resolve it."""
    release2 = RELEASE_2
    nodes = [
        _advisory_node(GHSA_PYYAML, severity="critical", fixed_version="5.4"),
        _component_node(PY_YAML, "pyyaml", "5.3.1"),
        _scan_node(SCAN_1, RELEASE_1),
        _resource_node(I_WEB, "ec2_instance", "web-server"),
        _resource_node(I_OTHER, "ec2_instance", "other"),
        _resource_node(RELEASE_1, "release_artifact", "payments-2.0"),
        _resource_node(release2, "release_artifact", "payments-2.1"),
    ]
    edges = [
        _edge("e-affects", "AFFECTS", ("ADVISORY", GHSA_PYYAML), ("COMPONENT", PY_YAML)),
        _edge("e-contains", "CONTAINS", ("SBOM_SCAN", SCAN_1), ("COMPONENT", PY_YAML)),
        _edge("e-hasscan-web", "HAS_SCAN", ("RESOURCE", I_WEB), ("SBOM_SCAN", SCAN_1)),
        _edge("e-hasscan-other", "HAS_SCAN", ("RESOURCE", I_OTHER), ("SBOM_SCAN", SCAN_1)),
        _edge("e-follow-web", "CONTAINS", ("RESOURCE", I_WEB), ("RESOURCE", RELEASE_1),
              classification="observed", producer="cloud_import", evidence_id="inv-0001"),
        _edge("e-follow-other", "CONTAINS", ("RESOURCE", I_OTHER), ("RESOURCE", release2),
              classification="observed", producer="cloud_import", evidence_id="inv-0001"),
    ]
    graph = _graph(nodes, edges)
    baseline = correlate_exposure(graph)
    assert len(baseline["findings"]) == 2
    assert all(f["release_attribution"]["status"] == "ambiguous"
               for f in baseline["findings"])
    result = cut_sets(graph, advisory_id=GHSA_PYYAML)
    assert result["attribution_note"] is not None
    assert "AMBIGUOUS" in result["attribution_note"]
    assert "does not resolve the ambiguity" in result["attribution_note"]
    # The shared AFFECTS edge cuts both instance findings at once.
    assert ("e-affects",) in {tuple(e["edge_id"] for e in s["edges"])
                              for s in result["cut_sets"]}
    for cut in result["cut_sets"]:
        assert cut["attribution_note"] is not None


def test_cap_fail_closed():
    nodes, edges = _direct_chain()
    graph = _graph(nodes, edges)
    with pytest.raises(CutSetLimitError, match="more than 1 minimal"):
        cut_sets(graph, advisory_id=GHSA_PYYAML, max_sets=1)
    # A max_set_size too small to eliminate returns no sets with a note,
    # not a partial or invented set.
    graph2 = _two_disjoint_chains()
    result = cut_sets(graph2, finding_ids=_finding_ids(graph2), max_set_size=1)
    assert result["cut_sets"] == []
    assert "No cut set of size <= 1" in result["note"]


def test_only_active_edges_can_be_cut():
    nodes, edges = _direct_chain()
    graph = _graph(nodes, edges)
    target_ids = _finding_ids(graph)
    with pytest.raises(ExposureError, match="not a stored edge"):
        verify_cut_set(graph, target_finding_ids=target_ids,
                       edge_ids=["no-such-edge"])
    # A superseded edge is rejected, and it never appears in a set.
    nodes2, edges2 = _followed_chain()
    edges2[3]["status"] = "superseded"
    graph2 = _graph(nodes2, edges2)
    with pytest.raises(ExposureError, match="not active"):
        verify_cut_set(graph2, target_finding_ids=_finding_ids(graph2),
                       edge_ids=["e-follow"])
    result = cut_sets(graph2, advisory_id=GHSA_PYYAML)
    assert all("e-follow" not in [e["edge_id"] for e in s["edges"]]
               for s in result["cut_sets"])
    # ...but the instance finding still has cut sets (its live edges).
    assert len(result["cut_sets"]) == 3


def test_cut_sets_are_deterministic():
    nodes, edges = _followed_chain()
    graph = _graph(nodes, edges)
    first = cut_sets(graph, advisory_id=GHSA_PYYAML)
    second = cut_sets(graph, advisory_id=GHSA_PYYAML)
    assert first == second
    edge_lists = [[e["edge_id"] for e in s["edges"]] for s in first["cut_sets"]]
    assert edge_lists == sorted(edge_lists)


def test_input_graph_not_mutated():
    nodes, edges = _followed_chain()
    graph = _graph(nodes, edges)
    before = copy.deepcopy(graph)
    cut_sets(graph, advisory_id=GHSA_PYYAML)
    verify_cut_set(graph, target_finding_ids=_finding_ids(graph),
                   edge_ids=["e-follow"])
    assert graph == before


def test_finding_id_targeting():
    nodes, edges = _direct_chain()
    edges.append(_edge("e-affects-2", "AFFECTS", ("ADVISORY", PYSEC_PYYAML),
                       ("COMPONENT", PY_YAML), evidence_id=SCAN_1))
    nodes.append(_advisory_node(PYSEC_PYYAML, severity="medium", fixed_version="6.0"))
    graph = _graph(nodes, edges)
    by_advisory = {f["vulnerability"]["advisory_id"]: f["id"]
                   for f in correlate_exposure(graph)["findings"]}
    result = cut_sets(graph, finding_ids=[by_advisory[PYSEC_PYYAML]])
    assert result["target"]["finding_ids"] == [by_advisory[PYSEC_PYYAML]]
    assert all(s["target_finding_ids"] == [by_advisory[PYSEC_PYYAML]]
               for s in result["cut_sets"])
    with pytest.raises(ExposureError, match="exactly one target"):
        cut_sets(graph)
    with pytest.raises(ExposureError, match="Unknown finding id"):
        cut_sets(graph, finding_ids=["no-such-finding"])


@pytest.mark.parametrize("fixture", [_direct_chain, _followed_chain, _two_disjoint_chains])
def test_fast_cut_set_checks_agree_with_full_correlator(fixture):
    fixture_result = fixture()
    graph = fixture_result if isinstance(fixture_result, dict) else _graph(*fixture_result)
    target = _finding_ids(graph)
    reference = cut_sets(graph, finding_ids=target)
    optimized = cut_sets(graph, finding_ids=target, fast_direct=True)
    assert optimized.pop("evaluations") <= reference.pop("evaluations")
    assert optimized == reference


@pytest.mark.parametrize("fast_direct", [False, True])
def test_cut_sets_include_alternate_direct_scan_edges(fast_direct):
    nodes, edges = _direct_chain()
    edges.append({**edges[-1], "id": "e-hasscan-alt"})
    graph = _graph(nodes, edges)
    finding_ids = _finding_ids(graph)
    alternate_cut = ["e-hasscan", "e-hasscan-alt"]
    result = cut_sets(graph, finding_ids=finding_ids, fast_direct=fast_direct)
    assert [cut["target_finding_ids"] for cut in result["cut_sets"]] == [finding_ids] * 3
    assert [[edge["edge_id"] for edge in cut["edges"]] for cut in result["cut_sets"]] == [
        ["e-affects"], ["e-contains"], alternate_cut]
    assert verify_cut_set(graph, target_finding_ids=finding_ids, edge_ids=alternate_cut)["minimal"]


def test_direct_witness_prune_keeps_followed_alternate_paths():
    nodes, edges = _followed_chain()
    edges.append(_edge("e-direct", "HAS_SCAN", ("RESOURCE", RELEASE_1), ("SBOM_SCAN", SCAN_1)))
    graph = _graph(nodes, edges)
    ids = _finding_ids(graph)
    reference = cut_sets(graph, finding_ids=ids)
    optimized = cut_sets(graph, finding_ids=ids, fast_direct=True)
    assert optimized.pop("evaluations") <= reference.pop("evaluations")
    assert optimized == reference
    assert any({edge["edge_id"] for edge in cut["edges"]} == {"e-direct", "e-follow"}
               for cut in optimized["cut_sets"])
    assert all(verify_cut_set(graph, target_finding_ids=ids,
                              edge_ids=[edge["edge_id"] for edge in cut["edges"]])["minimal"]
               for cut in optimized["cut_sets"])


def test_truncated_alternate_path_listing_cannot_certify_enumeration():
    nodes, edges = _direct_chain()
    edges.extend({**edges[-1], "id": f"alternate-{index}"} for index in range(12))
    graph = _graph(nodes, edges)
    assert correlate_exposure(graph)["findings"][0]["alternate_paths_truncated"]
    with pytest.raises(CutSetLimitError, match="Alternate paths"):
        cut_sets(graph, finding_ids=_finding_ids(graph), fast_direct=True)
