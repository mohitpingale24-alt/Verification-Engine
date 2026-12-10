#!/usr/bin/env python3
"""Regenerate the wide-graph derivation references.

CORRECTED PICTURE (2026-12-08, measured from the landed Mac module):
the fixed module does NOT return {aw-a} via the route on the wide
graph. The size-1 pass finds {aw-a} in 1 evaluation (~0.9 s), but the
full enumeration at max_set_size=3 grinds through C(1501,3) ~ 563M
combinations (size-2 alone is ~3.8 s) and the route's 4 s deadline
trips first -- CutSetLimitError, nothing returned. Even a 10 s
deadline trips. The evaluation cap (100) no longer bounds the
enumeration, because the prefilter suppresses re-runs: the combination
loop itself is unbounded, and that is a follow-up for MacBook (the
loop needs its own bound), not a reference problem. D2 is unaffected
(16 candidates, C(16,3)=560, completes in ~2 s inside the deadline).

So the wide-graph reference records the ROUTE's behaviour: the
deadline limit. The harness's mirror assertion (fails closed at
budget 100) still stands, and the route agrees with it on the outcome
(unknown) -- they differ only on the mechanism.

Module: the LANDED Mac cut_sets.py (Hold 18), md5
85367e5325a339298d3b059791cc15d2, pulled from the Mac
(uploads/EBDB102D-50E9-48F1-A439-9233A0B05394/cut_sets.py), plus the
Mac correlator (measure/macpkg/exposure.py, md5 c5099f10...) and the
relationships stub (measure/macpkg/relationships.py). Nothing on the
Mac is touched.

Graph: the harness's wide graph, verbatim (test-derivation.ts wide
section; same builder as measure/parity_check.py build_wide_graph):
1 advisory, 1 component, 500 scans, 1,501 candidate chain edges.

Writes (next to this script, the probe convention):
  wide.json                  — the wide graph itself
  wide-cutsets-limit-ref.json — the route outcome:
      {"error_type": "CutSetLimitError",
       "message": "Cut-set search reached its time limit"}
Also prints the size-1 evidence ({aw-a}, 1 evaluation), the size-2
wall time, and an independent verify_cut_set({aw-a}) check; none of
those are written.
"""
import importlib
import json
import shutil
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
MEASURE = HERE.parent / "measure"
UPLOADS = Path.home() / "uploads" / "EBDB102D-50E9-48F1-A439-9233A0B05394"
PKG = Path("/var/tmp/probe_wide_pkg")


def build_wide_graph():
    """The harness's wide graph (test-derivation.ts)."""
    base = json.loads((HERE / "graph-response.json").read_text())
    nodes, edges = [], []
    nodes.append({"type": "ADVISORY", "id": "GHSA-wide-1", "kind": "advisory",
                  "label": "GHSA-wide-1", "source_record_id": None,
                  "attributes": {"severity": "high", "fixed_version": "9.9"}})
    nodes.append({"type": "COMPONENT", "id": "pkg:pypi/wide@1.0", "kind": "component",
                  "label": "pkg:pypi/wide@1.0", "source_record_id": None,
                  "attributes": {"name": "wide", "version": "1.0", "fixed_version": "9.9"}})
    edges.append({"id": "aw-a", "type": "AFFECTS",
                  "source": {"type": "ADVISORY", "id": "GHSA-wide-1"},
                  "target": {"type": "COMPONENT", "id": "pkg:pypi/wide@1.0"},
                  "status": "active", "freshness": "fresh",
                  "provenance": {"classification": "derived_fact", "evidence_id": "probe-inv"}})
    for i in range(500):
        nodes.append({"type": "SBOM_SCAN", "id": f"scan-wide-{i}", "kind": "scan",
                      "label": f"scan-wide-{i}", "source_record_id": None, "attributes": {}})
        nodes.append({"type": "RESOURCE", "id": f"local://ec2_instance/w-{i}",
                      "kind": "ec2_instance", "label": f"w-{i}",
                      "source_record_id": None, "attributes": {}})
        nodes.append({"type": "RESOURCE", "id": f"local://release_artifact/r-{i}",
                      "kind": "release_artifact", "label": f"r-{i}",
                      "source_record_id": None, "attributes": {}})
        edges.append({"id": f"aw-c-{i}", "type": "CONTAINS",
                      "source": {"type": "SBOM_SCAN", "id": f"scan-wide-{i}"},
                      "target": {"type": "COMPONENT", "id": "pkg:pypi/wide@1.0"},
                      "status": "active", "freshness": "fresh",
                      "provenance": {"classification": "derived_fact", "evidence_id": "probe-inv"}})
        edges.append({"id": f"aw-h-{i}", "type": "HAS_SCAN",
                      "source": {"type": "RESOURCE", "id": f"local://ec2_instance/w-{i}"},
                      "target": {"type": "SBOM_SCAN", "id": f"scan-wide-{i}"},
                      "status": "active", "freshness": "fresh",
                      "provenance": {"classification": "derived_fact", "evidence_id": "probe-inv"}})
        edges.append({"id": f"aw-f-{i}", "type": "CONTAINS",
                      "source": {"type": "RESOURCE", "id": f"local://ec2_instance/w-{i}"},
                      "target": {"type": "RESOURCE", "id": f"local://release_artifact/r-{i}"},
                      "status": "active", "freshness": "fresh",
                      "provenance": {"classification": "observed", "evidence_id": "probe-inv"}})
    wide = dict(base)
    wide["nodes"] = nodes
    wide["edges"] = edges
    wide["coverage"] = base["coverage"]
    return wide


def main():
    cut_sets_src = UPLOADS / "cut_sets.py"
    assert cut_sets_src.exists(), f"missing landed Mac module: {cut_sets_src}"
    if PKG.exists():
        shutil.rmtree(PKG)
    PKG.mkdir(parents=True)
    (PKG / "__init__.py").write_text("")
    shutil.copyfile(cut_sets_src, PKG / "cut_sets.py")
    shutil.copyfile(MEASURE / "macpkg" / "exposure.py", PKG / "exposure.py")
    shutil.copyfile(MEASURE / "macpkg" / "relationships.py", PKG / "relationships.py")
    sys.path.insert(0, str(PKG.parent))
    cut_sets_mod = importlib.import_module("probe_wide_pkg.cut_sets")

    wide = build_wide_graph()
    print(f"wide graph: {len(wide['nodes'])} nodes, {len(wide['edges'])} edges")
    assert len(wide["nodes"]) == 1502 and len(wide["edges"]) == 1501
    (HERE / "wide.json").write_text(json.dumps(wide, indent=2))

    # Route behaviour: the route's parameters + 4 s deadline. Expect the
    # deadline limit -- the size-2/size-3 enumeration outruns it.
    import time as _time
    try:
        cut_sets_mod.cut_sets(
            wide, advisory_id="GHSA-wide-1", max_set_size=3, max_sets=100,
            max_evaluations=100, deadline=_time.monotonic() + 4, fast_direct=True)
        print("route (+4s): UNEXPECTEDLY COMPLETE (no limit)")
    except Exception as exc:  # noqa: BLE001 -- the expected limit error
        ref = {"error_type": type(exc).__name__, "message": str(exc)}
        (HERE / "wide-cutsets-limit-ref.json").write_text(json.dumps(ref, indent=2))
        print(f"route (+4s): {ref['error_type']}: {ref['message']}")

    # Size-1 evidence: the fix works at size-1 (fast, 1 evaluation).
    t0 = time.time()
    one = cut_sets_mod.cut_sets(
        wide, advisory_id="GHSA-wide-1", max_set_size=1, max_sets=100,
        max_evaluations=100, fast_direct=True)
    print(f"size-1 only: {time.time() - t0:.1f}s, "
          f"sets={[[e['edge_id'] for e in s['edges']] for s in one['cut_sets']]}, "
          f"evaluations={one['evaluations']}")

    # Size-2 wall time (sizes 1+2): shows the enumeration cost growth.
    t0 = time.time()
    two = cut_sets_mod.cut_sets(
        wide, advisory_id="GHSA-wide-1", max_set_size=2, max_sets=100,
        max_evaluations=100, fast_direct=True)
    print(f"sizes 1+2: {time.time() - t0:.1f}s, "
          f"sets={[[e['edge_id'] for e in s['edges']] for s in two['cut_sets']]}, "
          f"evaluations={two['evaluations']}")

    # Independent check that {aw-a} really eliminates the target.
    corr = cut_sets_mod.correlate_exposure(wide)
    target_ids = [f["id"] for f in corr["findings"]
                  if f["vulnerability"]["advisory_id"] == "GHSA-wide-1"]
    check = cut_sets_mod.verify_cut_set(
        wide, target_finding_ids=target_ids, edge_ids=["aw-a"])
    print(f"verify_cut_set(['aw-a']): {check}")


if __name__ == "__main__":
    main()
