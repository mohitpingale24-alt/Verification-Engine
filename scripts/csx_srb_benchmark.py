"""CSX-SRB extended benchmark runner (Beta).

Extends the accepted CSX-SRB runner (scripts/benchmark_csx_srb.py)
WITHOUT modifying it: it imports the base runner's measure,
reference_detail helpers, state_controls, and graph_controls, and
adds six project-specific benchmark case families:

  identity_cases        -- exposure must not misattribute findings
                           to identity nodes (PRINCIPAL /
                           SERVICE_IDENTITY), and must not crash
                           on them
  network_cases         -- blast radius follows stored edges only;
                           no inferred workload membership
  exposure_cases        -- the correlator + cut sets on generated
                           chains, at increasing sizes
  formal_categories     -- per-category match rates + explicit-vs-
                           symbolic agreement, aggregated from the
                           two reference drivers (reused, not
                           duplicated)
  policy_cases          -- Stage-1 synthesis on one forced seeded
                           chain: the cheapest plan-preserving
                           control must win, the recovery-breaking
                           control must be rejected
  requalification_cases -- manifest-level soundness: the incremental
                           verdict set must equal the complete
                           verdict set (V_i == V_c'), plus the
                           index-build timing curve

Run from the checkout root:

    python -m scripts.csx_srb_benchmark > csx-srb-benchmark-results.json

It prints the results JSON to stdout (redirect it, as with the base
runner) and writes the run manifest to
``csx-srb-benchmark-manifest.json`` in the current directory.

Every expectation in the six families is construction knowledge:
computed from what the generator built, never from a run of the
function under test. A mismatch fails the run loudly, with the case
named. See reference-models.md for the independence proof.

Limits, stated in the output: the families measure the pure
functions (correlator, cut sets, blast radius, Stage-1 synthesis,
manifest checking) on generated inputs, not the live app; policy
cases are Stage 1 only (candidates labelled "not re-verified" --
Stage 2 re-verification is the P5 integration suite's job, not this
runner's); identity/network cases measure the correlator/radius,
not the graph projection (which needs the database). These are
measurements with the implementation version pinned, not final
performance claims (P10: no final claims against an incomplete or
changing implementation).
"""

import json
from pathlib import Path
import platform
import subprocess
import sys
from time import monotonic
import uuid

import z3

from backend.app.blast_radius import blast_radius
from backend.app.cut_sets import cut_sets
from backend.app.exposure import SUPPORTED_SCHEMA_VERSION, correlate_exposure
from backend.app.policy_synthesis import synthesize
from backend.validation.manifests import build_manifest, check_manifest
from scripts.benchmark_csx_srb import graph_controls, measure, state_controls
from scripts.csx_srb_manifest import (
    build_run_manifest,
    canonical_sha256,
    file_sha256,
)

GENERATOR_VERSION = "csx-srb-benchmark-cases-v1"
SEED = "csx-srb-v1"

# --- generated graph construction (P7 fixture shape, parameterised) --------

_STAMP = "2026-12-07T00:00:00Z"


def _prov(classification, producer, evidence_kind, evidence_id):
    return {"classification": classification, "producer": producer,
            "producer_ref": "csx-srb", "evidence_kind": evidence_kind,
            "evidence_id": evidence_id, "first_recorded_at": _STAMP,
            "last_verified_at": _STAMP}


def _advisory(index, *, stale=False):
    adv = f"GHSA-CSX-{index:03d}"
    return {
        "type": "ADVISORY", "id": adv, "kind": "GHSA", "label": adv,
        "source_record_id": adv,
        "attributes": {"severity": "high", "fixed_version": "5.4"},
    }, adv


def build_exposure_graph(n_advisories, *, stale_every=2):
    """One component, one scan, one instance, one release, N advisories.

    Chain per advisory: RESOURCE(instance) --HAS_SCAN--> SBOM_SCAN
    --CONTAINS--> COMPONENT <--AFFECTS-- ADVISORY, plus one followed
    hop RESOURCE(instance) --CONTAINS--> RESOURCE(release).
    Construction knowledge: exactly N release findings (one per
    advisory, all via the followed hop), 0 instance findings.
    Every `stale_every`-th advisory edge is stale.
    """
    nodes = [
        {"type": "COMPONENT", "id": "pkg:pypi/csxlib@1.0.0", "kind": "PyPI",
         "label": "csxlib", "source_record_id": "pkg:pypi/csxlib@1.0.0",
         "attributes": {"name": "csxlib", "version": "1.0.0",
                        "ecosystem": "PyPI", "purl": "pkg:pypi/csxlib@1.0.0"}},
        {"type": "RESOURCE", "id": "local://ec2_instance/csx-web",
         "kind": "ec2_instance", "label": "csx-web",
         "source_record_id": "csx-web"},
        {"type": "RESOURCE", "id": "local://release_artifact/csx-release-1",
         "kind": "release_artifact", "label": "csx-release",
         "source_record_id": "csx-release-1"},
        {"type": "SBOM_SCAN", "id": "scan-csx", "kind": "sbom_scan",
         "label": "csx-release-1", "source_record_id": "scan-csx",
         "attributes": {"tool": "syft", "status": "completed",
                        "correction_notice": False}},
    ]
    edges = [
        {"id": "x-has-scan", "type": "HAS_SCAN",
         "source": {"type": "RESOURCE", "id": "local://ec2_instance/csx-web"},
         "target": {"type": "SBOM_SCAN", "id": "scan-csx"},
         "status": "active", "freshness": "fresh",
         "provenance": _prov("derived_fact", "scan_completion", "sbom_scan", "scan-csx")},
        {"id": "x-contains-scan", "type": "CONTAINS",
         "source": {"type": "SBOM_SCAN", "id": "scan-csx"},
         "target": {"type": "COMPONENT", "id": "pkg:pypi/csxlib@1.0.0"},
         "status": "active", "freshness": "fresh",
         "provenance": _prov("derived_fact", "scan_completion", "sbom_scan", "scan-csx")},
        {"id": "x-contains-release", "type": "CONTAINS",
         "source": {"type": "RESOURCE", "id": "local://ec2_instance/csx-web"},
         "target": {"type": "RESOURCE", "id": "local://release_artifact/csx-release-1"},
         "status": "active", "freshness": "fresh",
         "provenance": _prov("observed", "cloud_import", "inventory", "csx-inv")},
    ]
    advisories = []
    for index in range(n_advisories):
        node, adv = _advisory(index, stale=(stale_every and (index + 1) % stale_every == 0))
        nodes.append(node)
        advisories.append(adv)
        edges.append({
            "id": f"x-affects-{index}", "type": "AFFECTS",
            "source": {"type": "ADVISORY", "id": adv},
            "target": {"type": "COMPONENT", "id": "pkg:pypi/csxlib@1.0.0"},
            "status": "active",
            "freshness": "stale" if (stale_every and (index + 1) % stale_every == 0) else "fresh",
            "provenance": _prov("derived_fact", "advisory_refresh", "sbom_scan", "scan-csx")})
    return {
        "schema_version": SUPPORTED_SCHEMA_VERSION,
        "scope": "saved_inventory_evidence",
        "inventory": {"id": "csx-inv", "origin": "generated",
                      "collected_at": _STAMP, "reported_gap_count": 0},
        "as_of": _STAMP, "nodes": nodes, "edges": edges,
    }


def with_attribution(graph):
    """Stamp the graph with its own fingerprint, as synthesize's
    validate_graph requires: every proposal records the fingerprint
    of the graph it was computed from. The fingerprint is the
    canonical hash of the graph's nodes + edges as passed (never
    self-referential -- attribution itself is excluded)."""
    fingerprint = canonical_sha256(
        {"nodes": graph["nodes"], "edges": graph["edges"]})
    graph["attribution"] = {"binding": "current",
                            "prior_binding": "unknown",
                            "projection_sha256": fingerprint}
    return graph


# --- reference drivers (reused as subprocesses, as the base runner does) ---

def reference_detail(module):
    completed = subprocess.run([sys.executable, "-m", module, "--timeout", "60"],
                               check=True, capture_output=True, text=True, timeout=70)
    return json.loads(completed.stdout)


def formal_categories(details):
    """Per-category match rates + explicit-vs-symbolic agreement,
    aggregated from the drivers' own JSON (no checker re-run)."""
    forty_two, thirty_three = details
    both_legs = 0
    for row in forty_two["cases"]:
        if (row["explicit"]["status"] == "complete"
                and row["bounded_smt"]["status"] != "unknown"):
            both_legs += 1
    categories = {}
    for row in thirty_three["cases"]:
        bucket = categories.setdefault(row["category"], {"matched": 0, "cases": 0})
        bucket["cases"] += 1
        bucket["matched"] += 1 if row["matched"] else 0
    return {
        "agreement_42": {
            "matched": sum(row["matched"] for row in forty_two["cases"]),
            "cases": len(forty_two["cases"]),
            "both_legs_verdict": both_legs,
            "median_seconds_per_case": round(
                forty_two["duration_seconds"] / max(len(forty_two["cases"]), 1), 6)},
        "categories_33": categories,
        "agreement_33": {
            "matched": sum(row["matched"] for row in thirty_three["cases"]),
            "cases": len(thirty_three["cases"]),
            "median_seconds_per_case": round(
                thirty_three["duration_seconds"] / max(len(thirty_three["cases"]), 1), 6)},
    }


# --- family 1: identity security -------------------------------------------

def identity_cases():
    """Adding identity nodes must not change the finding set and must
    not crash the correlator. Construction knowledge: the base graph
    has exactly 1 release finding; the identity nodes add 0."""
    base = build_exposure_graph(1)
    expected, _ = measure(lambda: correlate_exposure(base))
    assert len(expected["findings"]) == 1, (
        f"identity base graph: expected 1 finding, got {len(expected['findings'])}")
    base_ids = sorted(f["id"] for f in expected["findings"])
    augmented = build_exposure_graph(1)
    augmented["nodes"] += [
        {"type": "PRINCIPAL", "id": "arn:aws:iam::123456789012:user/csx-deployer",
         "kind": "principal", "label": "csx-deployer",
         "source_record_id": "arn:aws:iam::123456789012:user/csx-deployer"},
        {"type": "PRINCIPAL", "id": "arn:aws:iam::123456789012:role/csx-builder",
         "kind": "principal", "label": "csx-builder",
         "source_record_id": "arn:aws:iam::123456789012:role/csx-builder"},
        {"type": "CONTRACT", "id": "contract-csx", "kind": "contract",
         "label": "csx-recovery", "source_record_id": "contract-csx",
         "attributes": {"version": 1}},
        {"type": "SERVICE_IDENTITY", "id": "local://service/mac-collector/csx-daemon",
         "kind": "service_identity", "label": "csx-daemon",
         "source_record_id": "csx-daemon",
         "attributes": {"label": "csx-daemon", "program": "/usr/sbin/csx-daemon",
                        "state": "running", "type": "daemon",
                        "domain": "system", "username": "root"}},
        {"type": "DATA_SOURCE", "id": "local://data_source/mac-collector",
         "kind": "mac_service_identity", "label": "mac-collector",
         "source_record_id": "mac-collector"},
    ]
    augmented["edges"] += [
        {"id": "x-recovers-1", "type": "RECOVERS_VIA",
         "source": {"type": "PRINCIPAL", "id": "arn:aws:iam::123456789012:user/csx-deployer"},
         "target": {"type": "CONTRACT", "id": "contract-csx"},
         "status": "active", "freshness": "fresh",
         "provenance": _prov("derived_fact", "contract_creation", "contract", "contract-csx")},
        {"id": "x-recovers-2", "type": "RECOVERS_VIA",
         "source": {"type": "PRINCIPAL", "id": "arn:aws:iam::123456789012:role/csx-builder"},
         "target": {"type": "CONTRACT", "id": "contract-csx"},
         "status": "active", "freshness": "fresh",
         "provenance": _prov("derived_fact", "contract_creation", "contract", "contract-csx")},
        {"id": "x-collected-from", "type": "COLLECTED_FROM",
         "source": {"type": "SERVICE_IDENTITY", "id": "local://service/mac-collector/csx-daemon"},
         "target": {"type": "DATA_SOURCE", "id": "local://data_source/mac-collector"},
         "status": "active", "freshness": "fresh",
         "provenance": _prov("observed", "collection_persistence", "collection_run", "csx-run")},
    ]
    result, elapsed = measure(lambda: correlate_exposure(augmented))
    got_ids = sorted(f["id"] for f in result["findings"])
    assert got_ids == base_ids, (
        f"identity nodes changed the finding set: {base_ids} -> {got_ids}")
    return {"base_findings": len(base_ids), "augmented_findings": len(got_ids),
            "identity_nodes_added": 5, "identity_edges_added": 3,
            "findings_unchanged": got_ids == base_ids, **elapsed}


# --- family 2: network security --------------------------------------------

def network_cases():
    """Blast radius follows stored edges only. Chain: workload w2
    --CONTAINS--> workload w1 --CONTAINS--> release; contract
    --PROTECTS--> release; and the scanned instance csx-web itself
    --CONTAINS--> the release (the followed hop). Construction
    knowledge: the radius holds the component, the scan, the
    release, w1, csx-web, and the contract. w2 is NOT a member --
    its edge points at w1, not at the release, and membership is
    never inferred."""
    graph = build_exposure_graph(1)
    graph["nodes"] += [
        {"type": "RESOURCE", "id": "local://ec2_instance/csx-w1",
         "kind": "ec2_instance", "label": "csx-w1", "source_record_id": "csx-w1"},
        {"type": "RESOURCE", "id": "local://container/csx-w2",
         "kind": "container", "label": "csx-w2", "source_record_id": "csx-w2"},
        {"type": "CONTRACT", "id": "contract-csx", "kind": "contract",
         "label": "csx-recovery", "source_record_id": "contract-csx",
         "attributes": {"version": 1}},
    ]
    graph["edges"] += [
        {"id": "x-w1-release", "type": "CONTAINS",
         "source": {"type": "RESOURCE", "id": "local://ec2_instance/csx-w1"},
         "target": {"type": "RESOURCE", "id": "local://release_artifact/csx-release-1"},
         "status": "active", "freshness": "fresh",
         "provenance": _prov("observed", "cloud_import", "inventory", "csx-inv")},
        {"id": "x-w2-w1", "type": "CONTAINS",
         "source": {"type": "RESOURCE", "id": "local://container/csx-w2"},
         "target": {"type": "RESOURCE", "id": "local://ec2_instance/csx-w1"},
         "status": "active", "freshness": "fresh",
         "provenance": _prov("observed", "cloud_import", "inventory", "csx-inv")},
        {"id": "x-protects", "type": "PROTECTS",
         "source": {"type": "CONTRACT", "id": "contract-csx"},
         "target": {"type": "RESOURCE", "id": "local://release_artifact/csx-release-1"},
         "status": "active", "freshness": "fresh",
         "provenance": _prov("derived_fact", "contract_creation", "contract", "contract-csx")},
    ]
    expected_members = {
        "pkg:pypi/csxlib@1.0.0", "scan-csx",
        "local://release_artifact/csx-release-1",
        "local://ec2_instance/csx-w1", "local://ec2_instance/csx-web",
        "contract-csx",
    }
    result, elapsed = measure(
        lambda: blast_radius(graph, advisory_id="GHSA-CSX-000"))
    members = set()
    for bucket in ("components", "scans", "releases", "workloads",
                   "contracts", "analyses"):
        for member in result.get("affected", {}).get(bucket, []):
            members.add(member.get("id", member) if isinstance(member, dict) else member)
    assert members == expected_members, (
        f"network radius mismatch: expected {sorted(expected_members)}, got {sorted(members)}")
    assert "local://container/csx-w2" not in members, "w2 was inferred into the radius"
    return {"members": sorted(members), "expected_members": sorted(expected_members),
            "w2_excluded": "local://container/csx-w2" not in members, **elapsed}


# --- family 3: exposure analysis -------------------------------------------

def exposure_cases():
    """Correlator + cut sets on generated chains at increasing sizes.
    Construction knowledge: N advisories -> N release findings, 0
    instance findings; a single-chain finding has exactly 4 size-1
    cut sets (its chain edges: HAS_SCAN, CONTAINS-scan, AFFECTS,
    followed CONTAINS)."""
    rows = []
    for size in (1, 3, 10):
        graph = build_exposure_graph(size)
        result, elapsed = measure(lambda: correlate_exposure(graph))
        release = [f for f in result["findings"] if f.get("level") == "release"]
        instance = [f for f in result["findings"] if f.get("level") == "instance"]
        assert len(release) == size, (
            f"exposure size {size}: expected {size} release findings, "
            f"got {len(release)}")
        assert not instance, (
            f"exposure size {size}: expected 0 instance findings, got {len(instance)}")
        rows.append({"advisories": size, "release_findings": len(release),
                     "instance_findings": 0,
                     "stale_findings": sum(
                         1 for f in release if f.get("freshness") == "stale"),
                     **elapsed})
    single = build_exposure_graph(1)
    findings = correlate_exposure(single)["findings"]
    assert len(findings) == 1
    sets, elapsed = measure(lambda: cut_sets(single, finding_ids=[findings[0]["id"]]))
    size_one = [s for s in sets.get("cut_sets", sets.get("sets", []))
                if len(s.get("edge_ids", s.get("edges", []))) == 1]
    assert len(size_one) == 4, (
        f"exposure cut sets: expected 4 size-1 sets, got {len(size_one)}")
    rows.append({"advisories": 1, "size_one_cut_sets": len(size_one), **elapsed})
    return rows


# --- family 5: recovery-aware policy synthesis ------------------------------

def _plan_sets():
    atoms = [
        {"id": "dest", "kind": "destination"},
        {"id": "val", "kind": "validation_contract"},
        {"id": "point", "kind": "recovery_point"},
        {"id": "key", "kind": "key"},
    ]
    return [{
        "resource_id": "local://release_artifact/csx-release-1",
        "contract_id": "contract-csx",
        "baseline_verdict": "holds",
        "bounds": {"attack_depth": 3, "recovery_depth": 3,
                   "max_states": 4096, "timeout_seconds": 30},
        "plans": [
            {"backup_id": "b1", "atoms": list(atoms)},
            {"backup_id": "b2", "atoms": list(atoms)},
        ],
        "validation_actions": [],
    }]


def _controls():
    return [
        {"id": "cut-affects", "provenance": "mapping_table",
         "edge_ids": ["x-affects-0"], "cost": 1},
        {"id": "cut-contains", "provenance": "mapping_table",
         "edge_ids": ["x-contains-scan"], "cost": 5},
        {"id": "kill-key", "provenance": "mapping_table",
         "edge_ids": [], "falsifies_atoms": ["key"], "cost": 0},
    ]


def policy_cases():
    """Stage-1 synthesis on one forced seeded chain. Construction
    knowledge: exactly one finding; c1 (cut the AFFECTS edge, cost
    1) is the unique cheapest plan-preserving control that closes
    it; c2 costs more; c3 falsifies the key atom, so every subset
    containing it violates C1 (no surviving plan) and is rejected.
    Expected top candidate: cut_ids ["cut-affects"], 1 finding
    closed, cost_total 1, plans surviving. Stage 1 only -- the
    candidates are labelled "not re-verified" by the module."""
    graph = build_exposure_graph(1)
    findings_output = correlate_exposure(graph)
    assert len(findings_output["findings"]) == 1
    finding_id = findings_output["findings"][0]["id"]
    with_attribution(graph)
    result, elapsed = measure(lambda: synthesize(
        graph, findings_output, _plan_sets(), _controls(),
        deadline_seconds=10, solver_timeout_ms=5000))
    assert result["status"] == "stage1_only", (
        f"policy: expected stage1_only, got {result['status']!r}")
    top = result["closest"]
    assert top["cut_ids"] == ["cut-affects"], (
        f"policy: expected top cut ['cut-affects'], got {top['cut_ids']}")
    assert top["findings_closed"] == [finding_id], (
        f"policy: expected 1 finding closed, got {top['findings_closed']}")
    assert top["cost_total"] == 1, (
        f"policy: expected cost_total 1, got {top['cost_total']}")
    assert top["verification"] == "not re-verified"
    return {"status": result["status"], "method": result["method"],
            "top_cut_ids": top["cut_ids"],
            "findings_closed": len(top["findings_closed"]),
            "cost_total": top["cost_total"],
            "alternatives": len(result["alternatives"]),
            "verification": top["verification"], **elapsed}


# --- family 6: dependency-scoped requalification ----------------------------

def requalification_cases():
    """Manifest-level soundness: the incremental verdict set must
    equal the complete verdict set (V_i == V_c'). Construction
    knowledge: the affected set is exactly the records listing the
    changed dependency. Plus the index-build timing curve."""
    rows = []
    for size, pool in ((100, 20), (1000, 200), (5000, 1000)):
        manifests = {}
        for index in range(size):
            deps = {f"edge:dep-{(index + k) % pool}": {"sha256": "aa" * 32}
                    for k in range(3)}
            manifests[f"bench-{index}"] = build_manifest(
                f"bench-{index}", "formal_property", dependencies=deps)
        reverse_index, index_elapsed = measure(lambda: {
            dep: {rid for rid, manifest in manifests.items()
                  if dep in manifest["dependencies"]}
            for dep in {d for manifest in manifests.values()
                        for d in manifest["dependencies"]}})
        changed_dep = "edge:dep-7"
        expected_affected = sorted(
            rid for rid, manifest in manifests.items()
            if changed_dep in manifest["dependencies"])
        current = {dep: ("bb" * 32 if dep == changed_dep else "aa" * 32)
                   for dep in {d for manifest in manifests.values()
                              for d in manifest["dependencies"]}}
        incremental = {rid: check_manifest(manifests[rid], current)["state"]
                       for rid in reverse_index.get(changed_dep, set())}
        complete = {rid: check_manifest(manifest, current)["state"]
                    for rid, manifest in manifests.items()}
        incremental_full = {rid: complete[rid] if rid in incremental
                            else "current" for rid in complete}
        assert incremental_full == complete, (
            f"requalification size {size}: incremental != complete")
        stale = [rid for rid, state in complete.items() if state == "stale"]
        assert sorted(stale) == expected_affected, (
            f"requalification size {size}: affected set mismatch")
        rows.append({"manifests": size, "dependencies": pool,
                     "affected": len(expected_affected),
                     "incremental_equals_complete": incremental_full == complete,
                     "index_build": index_elapsed})
    return rows


# --- runner -----------------------------------------------------------------

def _frozen_tree():
    commit = "uncommitted-tree"
    try:
        done = subprocess.run(["git", "rev-parse", "HEAD"],
                              capture_output=True, text=True, timeout=10)
        if done.returncode == 0 and done.stdout.strip():
            commit = done.stdout.strip()
    except Exception:
        pass
    migration_head = None
    versions = Path("backend/migrations/versions")
    if versions.is_dir():
        heads = []
        for path in versions.glob("*.py"):
            text = path.read_text(errors="ignore")
            for line in text.splitlines():
                line = line.strip()
                if line.startswith("revision"):
                    heads.append(line.split("=", 1)[1].strip().strip("\"'"))
        if heads:
            migration_head = max(heads)
    fingerprints = {"engine_fingerprint": None,
                    "extended_fingerprint": None, "app_fingerprint": None}
    scope = Path("backend/validation/refinement_scope.py")
    if scope.is_file():
        text = scope.read_text(errors="ignore")
        import re
        for key in fingerprints:
            match = re.search(rf"{key.upper()}\s*=\s*[\"']([0-9a-f]{{64}})[\"']", text)
            if match:
                fingerprints[key] = match.group(1)
    return {"commit": commit, "migration_head": migration_head,
            "graph_schema": SUPPORTED_SCHEMA_VERSION, **fingerprints}


def main():
    assert Path("backend/validation/recovery_properties.py").is_file(), \
        "Run from the checkout root"
    details = [reference_detail(module) for module in (
        "backend.validation.validate_recovery_properties",
        "backend.validation.validate_extended_recovery_models",
    )]
    output = {
        "dataset": "CSX-SRB",
        "input_classification":
            "generated_finite_models_and_graph_controls_and_project_cases",
        "environment": {"python": platform.python_version(),
                        "platform": platform.system(),
                        "architecture": platform.machine(),
                        "z3": z3.get_version_string()},
        "reference_agreement": [
            {"scope": detail["scope"], "cases": len(detail["cases"]),
             "matched": sum(row["matched"] for row in detail["cases"]),
             "runner_seconds": detail["duration_seconds"]}
            for detail in details],
        "state_controls": state_controls(),
        "graph_controls": graph_controls(),
        "identity_cases": identity_cases(),
        "network_cases": network_cases(),
        "exposure_cases": exposure_cases(),
        "formal_categories": formal_categories(details),
        "policy_cases": policy_cases(),
        "requalification_cases": requalification_cases(),
        "limits": [
            "Families measure the pure functions on generated inputs, not the live app.",
            "Policy cases are Stage 1 only; candidates are labelled not re-verified.",
            "Identity/network cases measure the correlator/radius, not the graph projection.",
            "Measurements carry the implementation version pinned in the run manifest; "
            "they are not final performance claims.",
            "42 + 33 agreement is finite evidence, not general correctness (Gate 17 open).",
        ],
    }
    import backend.app.blast_radius as blast_radius_mod
    import backend.app.cut_sets as cut_sets_mod
    import backend.app.exposure as exposure_mod
    import backend.app.policy_synthesis as policy_mod
    import backend.validation.manifests as manifests_mod
    import backend.validation.recovery_properties as recovery_mod
    import scripts.benchmark_csx_srb as base_mod
    import scripts.csx_srb_manifest as manifest_mod
    implementation = {
        "backend/app/exposure.py": file_sha256(exposure_mod.__file__),
        "backend/app/cut_sets.py": file_sha256(cut_sets_mod.__file__),
        "backend/app/blast_radius.py": file_sha256(blast_radius_mod.__file__),
        "backend/app/policy_synthesis.py": file_sha256(policy_mod.__file__),
        "backend/validation/manifests.py": file_sha256(manifests_mod.__file__),
        "backend/validation/recovery_properties.py": file_sha256(recovery_mod.__file__),
    }
    inputs = {
        "file:backend/validation/validate_recovery_properties.py": {
            "sha256": file_sha256(
                Path("backend/validation/validate_recovery_properties.py")),
            "kind": "reference_driver", "input_class": "reference_verdict"},
        "file:backend/validation/external_recovery_model.py": {
            "sha256": file_sha256(
                Path("backend/validation/external_recovery_model.py")),
            "kind": "reference_model", "input_class": "reference_verdict"},
        "file:backend/validation/validate_extended_recovery_models.py": {
            "sha256": file_sha256(
                Path("backend/validation/validate_extended_recovery_models.py")),
            "kind": "reference_driver", "input_class": "reference_verdict"},
        "file:backend/validation/extended_recovery_models.py": {
            "sha256": file_sha256(
                Path("backend/validation/extended_recovery_models.py")),
            "kind": "reference_model", "input_class": "reference_verdict"},
        "model:csx-srb-project-cases": {
            "sha256": canonical_sha256(
                {"generator": GENERATOR_VERSION, "seed": SEED,
                 "families": ["identity", "network", "exposure", "formal",
                              "policy", "requalification"]}),
            "kind": "generated_cases", "input_class": "generated_model"},
    }
    manifest = build_run_manifest(
        run_id=str(uuid.uuid4()), runner="scripts/csx_srb_benchmark.py",
        runner_sha256=file_sha256(Path("scripts/csx_srb_benchmark.py")),
        environment=output["environment"], frozen_tree=_frozen_tree(),
        inputs=inputs,
        reference_outputs={
            "reference:42": {"sha256": canonical_sha256(details[0])},
            "reference:33": {"sha256": canonical_sha256(details[1])}},
        base_runner_sha256=file_sha256(Path("scripts/benchmark_csx_srb.py")),
        implementation=implementation)
    Path("csx-srb-benchmark-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True))
    print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
