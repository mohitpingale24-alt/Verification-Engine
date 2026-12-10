"""Measure Exposure Chains on the Mac: cut-sets + counterfactual on the
exact D2 perf graph (2,000 nodes / 4,000 edges, 100 advisories, 500
release findings), built exactly as verify/test-derivation.ts builds it.

Run from the Mac backend dir, with the same python3 that runs the
backend tests:
    cd /Users/mohit/College/ERI-v4/backend && python3 measure_exposure_chains.py

Read-only: imports the Mac's own app modules and runs them in memory.
No server, no DB, no writes. Prints which cut_sets module it loaded
(fixed or un-fixed) so the same script serves as the before-landing
baseline and the after-landing check.

Expected before the fix lands: cut-sets LIMIT at ~4 s (unknown),
counterfactual LIMIT at ~10 s. Expected after: cut-sets complete
~1-2 s, 1 evaluation, 1 set {c-a-0}; counterfactual complete in
~6 s, inside its 10 s deadline. The counterfactual route deadline is
10 s (landed via the merged main.py, Addendum 404; the design's H5
value); the cut-sets route stays at 4 s.
The baseline correlate line is the load indicator: on a quiet
machine it is ~1 s; if it reads far above that, the machine was
loaded and the timings are contention-affected -- re-run when quiet.
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from app import cut_sets as cut_sets_mod
from app.counterfactuals import CounterfactualLimitError, counterfactual
from app.cut_sets import CutSetLimitError, cut_sets
from app.exposure import correlate_exposure

BASE = json.loads('{"schema_version":7,"scope":"saved_inventory_evidence","inventory":{"id":"probe-inv","origin":"collection","collected_at":"2026-12-06T00:00:00Z","reported_gap_count":0},"as_of":"2026-12-07T06:35:32.296947+00:00","nodes":[{"type":"ADVISORY","id":"GHSA-8q59-q68h-6hv4","kind":"GHSA","label":"GHSA-8q59-q68h-6hv4","source_record_id":"GHSA-8q59-q68h-6hv4","attributes":{"severity":"high","fixed_version":"5.4"}},{"type":"ADVISORY","id":"PYSEC-2023-74","kind":"PYSEC","label":"PYSEC-2023-74","source_record_id":"PYSEC-2023-74","attributes":{"severity":"medium","fixed_version":"6.0"}},{"type":"COMPONENT","id":"pkg:pypi/pyyaml@5.3.1","kind":"PyPI","label":"pyyaml","source_record_id":"pkg:pypi/pyyaml@5.3.1","attributes":{"name":"pyyaml","version":"5.3.1","ecosystem":"PyPI","purl":"pkg:pypi/pyyaml@5.3.1"}},{"type":"CONTRACT","id":"contract-1","kind":"contract","label":"web-recovery","source_record_id":"contract-1","attributes":{"version":1}},{"type":"PRINCIPAL","id":"arn:aws:iam::123456789012:user/deployer","kind":"principal","label":"deployer","source_record_id":"arn:aws:iam::123456789012:user/deployer"},{"type":"RESOURCE","id":"local://ec2_instance/i-web","kind":"ec2_instance","label":"web-server","source_record_id":"i-web"},{"type":"RESOURCE","id":"local://release_artifact/release-artifact-1","kind":"release_artifact","label":"app-release","source_record_id":"release-artifact-1"},{"type":"SBOM_SCAN","id":"scan-1","kind":"sbom_scan","label":"release-artifact-1","source_record_id":"scan-1","attributes":{"tool":"syft","status":"completed","correction_notice":false}}],"edges":[{"id":"e1","type":"CONTAINS","source":{"type":"RESOURCE","id":"local://ec2_instance/i-web"},"target":{"type":"RESOURCE","id":"local://release_artifact/release-artifact-1"},"status":"active","freshness":"fresh","provenance":{"classification":"observed","producer":"cloud_import","producer_ref":"probe","evidence_kind":"inventory","evidence_id":"probe-inv","first_recorded_at":"2026-12-07T05:38:52.296947+00:00","last_verified_at":"2026-12-07T05:45:32.296947+00:00"}},{"id":"e2","type":"AFFECTS","source":{"type":"ADVISORY","id":"GHSA-8q59-q68h-6hv4"},"target":{"type":"COMPONENT","id":"pkg:pypi/pyyaml@5.3.1"},"status":"active","freshness":"fresh","provenance":{"classification":"derived_fact","producer":"advisory_refresh","producer_ref":"probe","evidence_kind":"sbom_scan","evidence_id":"scan-1","first_recorded_at":"2026-12-07T05:38:52.296947+00:00","last_verified_at":"2026-12-07T05:45:32.296947+00:00"}},{"id":"e3","type":"AFFECTS","source":{"type":"ADVISORY","id":"PYSEC-2023-74"},"target":{"type":"COMPONENT","id":"pkg:pypi/pyyaml@5.3.1"},"status":"active","freshness":"stale","provenance":{"classification":"derived_fact","producer":"advisory_refresh","producer_ref":"probe","evidence_kind":"sbom_scan","evidence_id":"scan-1","first_recorded_at":"2026-12-07T05:38:52.296947+00:00","last_verified_at":"2026-12-07T05:35:32.296947+00:00"}},{"id":"e4","type":"CONTAINS","source":{"type":"SBOM_SCAN","id":"scan-1"},"target":{"type":"COMPONENT","id":"pkg:pypi/pyyaml@5.3.1"},"status":"active","freshness":"fresh","provenance":{"classification":"derived_fact","producer":"scan_completion","producer_ref":"probe","evidence_kind":"sbom_scan","evidence_id":"scan-1","first_recorded_at":"2026-12-07T05:38:52.296947+00:00","last_verified_at":"2026-12-07T05:45:32.296947+00:00"}},{"id":"e5","type":"HAS_SCAN","source":{"type":"RESOURCE","id":"local://ec2_instance/i-web"},"target":{"type":"SBOM_SCAN","id":"scan-1"},"status":"active","freshness":"fresh","provenance":{"classification":"derived_fact","producer":"scan_completion","producer_ref":"probe","evidence_kind":"sbom_scan","evidence_id":"scan-1","first_recorded_at":"2026-12-07T05:38:52.296947+00:00","last_verified_at":"2026-12-07T05:45:32.296947+00:00"}},{"id":"e6","type":"PROTECTS","source":{"type":"CONTRACT","id":"contract-1"},"target":{"type":"RESOURCE","id":"local://ec2_instance/i-web"},"status":"active","freshness":"fresh","provenance":{"classification":"derived_fact","producer":"contract_creation","producer_ref":"probe","evidence_kind":"contract","evidence_id":"contract-1","first_recorded_at":"2026-12-07T05:38:52.296947+00:00","last_verified_at":"2026-12-07T05:45:32.296947+00:00"}}],"coverage":{"declared_relationships":1,"projected_relationships":6,"out_of_scope_relationships":0,"unresolved_relationships":1,"unprojectable_nodes":0,"duplicate_node_records":0,"unpromoted_relationships":0},"coverage_notes":"Counter families are per-universe: declared_relationships counts relationships declared in the inventory payload; projected/out_of_scope/unresolved_relationships count stored DomainRelationship rows; unpromoted_relationships is the declared relationships never stored as rows (declared minus promoted-declared rows). Increment 1 scope: edges are attributed from inventory, analysis, contract and sbom_scan evidence (evidence ids derived from this inventory\'s foreign keys and payload release ids). COLLECTED_FROM / DATA_SOURCE legs need collection_run evidence and are not projected yet; evidence-review and evidence-monitor legs need their own evidence kinds and are not projected yet.","provenance_notes":"Provenance classes are read-time classifications from (producer, origin) per plan \\u00a72.3: observed = a fact a live collector run saw; imported_declaration = a fact supplied by file import; derived_fact = a fact the application computed (scan, contract, analysis, review or monitor). Origin is the promoting run\'s data source kind: the writer uses producer cloud_import for every promotion, so the producer alone cannot distinguish a live observation from a file declaration. assumption is unpopulated today and never returned; unknown is a query-time answer only and is never written onto an edge.","attribution":{"binding":"current","prior_binding":"unknown","projection_sha256":"cc6afbe32ec728551186e740c85aadc53502619681c7d69e0e960141de51eb2f"}}')


def build_perf_graph():
    base = dict(BASE)
    nodes, edges = [], []
    for a in range(100):
        nodes.append({"type": "ADVISORY", "id": f"GHSA-c-{a}", "kind": "advisory",
                      "label": f"GHSA-c-{a}", "source_record_id": None,
                      "attributes": {"severity": "high" if a % 2 else "medium",
                                     "fixed_version": "9.9"}})
        nodes.append({"type": "COMPONENT", "id": f"pkg:pypi/d{a}@1.0", "kind": "component",
                      "label": f"pkg:pypi/d{a}@1.0", "source_record_id": None,
                      "attributes": {"name": f"d{a}", "version": "1.0", "fixed_version": "9.9"}})
        edges.append({"id": f"c-a-{a}", "type": "AFFECTS",
                      "source": {"type": "ADVISORY", "id": f"GHSA-c-{a}"},
                      "target": {"type": "COMPONENT", "id": f"pkg:pypi/d{a}@1.0"},
                      "status": "active", "freshness": "fresh",
                      "provenance": {"classification": "derived_fact", "evidence_id": "probe-inv"}})
        for i in range(5):
            nodes.append({"type": "SBOM_SCAN", "id": f"scan-c-{a}-{i}", "kind": "scan",
                          "label": f"scan-c-{a}-{i}", "source_record_id": None, "attributes": {}})
            nodes.append({"type": "RESOURCE", "id": f"local://ec2_instance/c{a}-{i}",
                          "kind": "ec2_instance", "label": f"c{a}-{i}",
                          "source_record_id": None, "attributes": {}})
            nodes.append({"type": "RESOURCE", "id": f"local://release_artifact/cr{a}-{i}",
                          "kind": "release_artifact", "label": f"cr{a}-{i}",
                          "source_record_id": None, "attributes": {}})
            edges.append({"id": f"c-s-{a}-{i}", "type": "CONTAINS",
                          "source": {"type": "SBOM_SCAN", "id": f"scan-c-{a}-{i}"},
                          "target": {"type": "COMPONENT", "id": f"pkg:pypi/d{a}@1.0"},
                          "status": "active", "freshness": "fresh",
                          "provenance": {"classification": "derived_fact", "evidence_id": "probe-inv"}})
            edges.append({"id": f"c-h-{a}-{i}", "type": "HAS_SCAN",
                          "source": {"type": "RESOURCE", "id": f"local://ec2_instance/c{a}-{i}"},
                          "target": {"type": "SBOM_SCAN", "id": f"scan-c-{a}-{i}"},
                          "status": "active", "freshness": "fresh",
                          "provenance": {"classification": "derived_fact", "evidence_id": "probe-inv"}})
            edges.append({"id": f"c-f-{a}-{i}", "type": "CONTAINS",
                          "source": {"type": "RESOURCE", "id": f"local://ec2_instance/c{a}-{i}"},
                          "target": {"type": "RESOURCE", "id": f"local://release_artifact/cr{a}-{i}"},
                          "status": "active", "freshness": "fresh",
                          "provenance": {"classification": "observed", "evidence_id": "probe-inv"}})
    for i in range(300):
        nodes.append({"type": "RESOURCE", "id": f"local://ec2_instance/pad-{i}",
                      "kind": "ec2_instance", "label": f"pad-{i}",
                      "source_record_id": None, "attributes": {}})
    for i in range(2400):
        edges.append({"id": f"c-x-{i}", "type": "CONTAINS",
                      "source": {"type": "RESOURCE", "id": f"local://ec2_instance/pad-{i % 300}"},
                      "target": {"type": "RESOURCE", "id": f"local://ec2_instance/pad-{(i + 1) % 300}"},
                      "status": "active", "freshness": "fresh",
                      "provenance": {"classification": "observed", "evidence_id": "probe-inv"}})
    base["nodes"] = nodes
    base["edges"] = edges
    return base


def main():
    print("cut_sets module:", cut_sets_mod.__file__)
    print("fixed module (_chain_witness in source):",
          "_chain_witness" in Path(cut_sets_mod.__file__).read_text())
    graph = build_perf_graph()
    assert len(graph["nodes"]) == 2000 and len(graph["edges"]) == 4000
    t0 = time.monotonic()
    baseline = correlate_exposure(graph)
    print(f"baseline correlate: {(time.monotonic() - t0) * 1000:.0f} ms, "
          f"{len(baseline['findings'])} findings, "
          f"GHSA-c-0: {sum(1 for f in baseline['findings'] if f['vulnerability']['advisory_id'] == 'GHSA-c-0')}")
    t0 = time.monotonic()
    try:
        result = cut_sets(graph, advisory_id="GHSA-c-0", max_set_size=3,
                          max_sets=100, max_evaluations=100,
                          deadline=time.monotonic() + 4, fast_direct=True)
        print(f"cut-sets (route call): COMPLETE in {(time.monotonic() - t0) * 1000:.0f} ms, "
              f"evaluations={result['evaluations']}, "
              f"sets={[[e['edge_id'] for e in s['edges']] for s in result['cut_sets']]}")
    except CutSetLimitError as exc:
        print(f"cut-sets (route call): LIMIT after {(time.monotonic() - t0) * 1000:.0f} ms: {exc}")
    t0 = time.monotonic()
    try:
        result = counterfactual(graph, remove_edge_ids=["c-a-0"], add_edges=[],
                                advisory_id="GHSA-c-0", deadline=time.monotonic() + 10)
        print(f"counterfactual (route call): COMPLETE in {(time.monotonic() - t0) * 1000:.0f} ms, "
              f"changed={result['changed']}, coverage={result['coverage']}")
    except (CounterfactualLimitError, CutSetLimitError) as exc:
        print(f"counterfactual (route call): LIMIT after {(time.monotonic() - t0) * 1000:.0f} ms: {exc}")


if __name__ == "__main__":
    main()
