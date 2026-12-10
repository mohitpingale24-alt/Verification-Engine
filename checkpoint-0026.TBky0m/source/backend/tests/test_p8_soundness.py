"""P8 group D: the soundness experiment (design §8.3).

The experiment: seed a chain, run COMPLETE verification, apply
one drift event, run INCREMENTAL requalification, run COMPLETE
verification again on the same post-drift inputs, and require the
verdict sets to be IDENTICAL (V_i == V_c'). The verdict set is
keyed by tracked result id: a result present before the drift but
absent after it is verdict "withdrawn" in BOTH sets (withdrawal is
a verdict, not an absence -- otherwise the sets could never be
compared). A test that cannot fail proves nothing, so the negative
control (d) runs the same experiment against a deliberately broken
increment (a detector that drops one family) and requires the
mismatch to be caught.

Verdicts here are real: findings from correlate_exposure over a
real graph response, formal properties from the real checker over
real scenarios.
"""
from backend.app.change_detection import detect_changes
from backend.app.requalification import execute_rerun, requalify
from backend.validation import manifests


def _graph(fixed_version="5.4", affects_status="active"):
    return {
        "schema_version": 7, "scope": "saved_inventory_evidence",
        "nodes": [
            {"id": "GHSA-8q59-q68h-6hv4", "type": "ADVISORY",
             "attributes": {"severity": "critical",
                            "fixed_version": fixed_version,
                            "cve_id": "CVE-2020-14343"}},
            {"id": "comp-1", "type": "COMPONENT",
             "attributes": {"name": "pyyaml", "version": "5.3.1",
                            "ecosystem": "PyPI", "purl": "pkg:pypi/pyyaml@5.3.1"}},
            {"id": "scan-1", "type": "SBOM_SCAN"},
            {"id": "rel-1", "type": "RESOURCE", "kind": "release_artifact",
             "label": "app-2.0"}],
        "edges": [
            {"id": "e-aff", "type": "AFFECTS", "status": affects_status,
             "source": {"type": "ADVISORY", "id": "GHSA-8q59-q68h-6hv4"},
             "target": {"type": "COMPONENT", "id": "comp-1"},
             "provenance": {"classification": "derived_fact",
                            "evidence_id": "scan-1"}},
            {"id": "e-con", "type": "CONTAINS", "status": "active",
             "source": {"type": "SBOM_SCAN", "id": "scan-1"},
             "target": {"type": "COMPONENT", "id": "comp-1"},
             "provenance": {"classification": "observed",
                            "evidence_id": "scan-1"}},
            {"id": "e-scan", "type": "HAS_SCAN", "status": "active",
             "source": {"type": "RESOURCE", "id": "rel-1"},
             "target": {"type": "SBOM_SCAN", "id": "scan-1"},
             "provenance": {"classification": "observed",
                            "evidence_id": "scan-1"}}],
    }


def _snapshot(graph, fingerprint="f" * 64, scenarios_sha="s" * 64):
    return {
        "edges": {e["id"]: {"sha256": manifests.canonical_sha256(e)}
                  for e in graph["edges"]},
        "advisories": {"GHSA-8q59-q68h-6hv4": {
            "sha256": manifests.canonical_sha256(
                graph["nodes"][0]["attributes"])}},
        "engine": {"refinement_fingerprint": {"sha256": fingerprint}},
        "files": {"validation/recovery_properties.py": {"sha256": "c" * 64},
                  "validation/external_recovery_model.py": {
                      "sha256": scenarios_sha}},
    }


def _finding_manifest(graph):
    from backend.app.exposure import correlate_exposure
    finding = correlate_exposure(graph)["findings"][0]
    manifest = manifests.build_manifest(
        finding["id"], "exposure_finding",
        dependencies={
            "edge:e-aff": {"sha256": manifests.canonical_sha256(graph["edges"][0])},
            "edge:e-con": {"sha256": manifests.canonical_sha256(graph["edges"][1])},
            "edge:e-scan": {"sha256": manifests.canonical_sha256(graph["edges"][2])},
            "advisory:GHSA-8q59-q68h-6hv4": {
                "sha256": manifests.canonical_sha256(graph["nodes"][0]["attributes"])},
        })
    manifest["verdict"] = "exposed"
    return manifest, finding


def _prop_manifest(fingerprint="f" * 64, scenarios_sha="s" * 64):
    manifest = manifests.build_manifest(
        "prop-1", "formal_property",
        dependencies={
            "file:validation/recovery_properties.py": {"sha256": "c" * 64},
            "file:validation/external_recovery_model.py": {"sha256": scenarios_sha},
            "engine:refinement_fingerprint": {"sha256": fingerprint}})
    manifest["verdict"] = "matched"
    return manifest


def _scenarios():
    from backend.validation.external_recovery_model import generated_scenarios
    return list(generated_scenarios())[:3]


def _complete_verdicts(before_graph, after_graph, scenarios):
    """Complete verification on the post-drift inputs, over the
    tracked result ids: a finding present before but absent after
    is verdict "withdrawn"."""
    from backend.app.exposure import correlate_exposure
    before_ids = {f["id"] for f in correlate_exposure(before_graph)["findings"]}
    after_ids = {f["id"] for f in correlate_exposure(after_graph)["findings"]}
    verdicts = {fid: ("exposed" if fid in after_ids else "withdrawn")
                for fid in before_ids}
    outcome = execute_rerun("recrosscheck",
                            inputs={"scenarios": scenarios, "timeout": 30})
    verdicts["prop-1"] = outcome["verdict"]
    return verdicts


def _current_hashes(manifest_list, after_graph, after_snapshot):
    current = {}
    for manifest in manifest_list:
        for dep_id in manifest["dependencies"]:
            if dep_id.startswith("edge:"):
                edge = next(e for e in after_graph["edges"]
                            if f"edge:{e['id']}" == dep_id)
                current[dep_id] = manifests.canonical_sha256(edge)
            elif dep_id.startswith("advisory:"):
                current[dep_id] = manifests.canonical_sha256(
                    after_graph["nodes"][0]["attributes"])
            elif dep_id == "engine:refinement_fingerprint":
                current[dep_id] = after_snapshot["engine"]["refinement_fingerprint"]["sha256"]
            elif dep_id.startswith("file:"):
                current[dep_id] = after_snapshot["files"][dep_id[5:]]["sha256"]
            else:
                current[dep_id] = manifest["dependencies"][dep_id]["sha256"]
    return current


def _incremental_verdicts(after_graph, scenarios, change_set, manifest_list,
                          current_hashes):
    plan = requalify(change_set, manifest_list, current_hashes)
    assert plan["decision"] == "incremental", plan
    verdicts = {}
    by_record = {m["record"]: m for m in manifest_list}
    for record in plan["preserved"]:
        verdicts[record] = by_record[record].get("verdict")
    for rerun in plan["reruns"]:
        if rerun["action"] == "recorrelate":
            outcome = execute_rerun("recorrelate", inputs={
                "graph_response": after_graph,
                "finding_identity": ("GHSA-8q59-q68h-6hv4", "comp-1",
                                     "scan-1", "rel-1")})
            verdicts[rerun["record"]] = outcome["verdict"]
        elif rerun["action"] == "recrosscheck":
            outcome = execute_rerun("recrosscheck",
                                    inputs={"scenarios": scenarios,
                                            "timeout": 30})
            verdicts[rerun["record"]] = outcome["verdict"]
        else:  # pragma: no cover - no other action in this experiment
            raise AssertionError(rerun)
    return verdicts, plan


def _run_experiment(before_graph, after_graph, before_scenarios,
                    after_scenarios, *, after_fingerprint="f" * 64,
                    drop_families=None):
    finding_manifest, _ = _finding_manifest(before_graph)
    manifest_list = [finding_manifest, _prop_manifest()]
    before = _snapshot(before_graph)
    after = _snapshot(after_graph, fingerprint=after_fingerprint)
    detected = detect_changes(before, after)
    if drop_families:
        detected = {"changes": [c for c in detected["changes"]
                                if c["family"] not in drop_families],
                    "noise": detected["noise"], "unboundable": False}
    current = _current_hashes(manifest_list, after_graph, after)
    v_i, plan = _incremental_verdicts(
        after_graph, after_scenarios, detected["changes"], manifest_list,
        current)
    v_c = _complete_verdicts(before_graph, after_graph, after_scenarios)
    return v_i, v_c, plan


def test_s3_fixed_version_drift_sound():
    scenarios = _scenarios()
    v_i, v_c, plan = _run_experiment(
        _graph(fixed_version="5.4"), _graph(fixed_version="5.5"),
        scenarios, scenarios)
    assert v_i == v_c
    assert len(plan["affected"]) == 1  # the finding re-ran; prop-1 preserved
    assert plan["preserved"] == ["prop-1"]
    assert set(v_i.values()) == {"exposed", "matched"}


def test_s3_edge_invalidation_flips_the_verdict_soundly():
    scenarios = _scenarios()
    v_i, v_c, plan = _run_experiment(
        _graph(), _graph(affects_status="superseded"),
        scenarios, scenarios)
    assert v_i == v_c
    assert set(v_i.values()) == {"withdrawn", "matched"}


def test_s6_fingerprint_drift_sound():
    scenarios = _scenarios()
    v_i, v_c, plan = _run_experiment(
        _graph(), _graph(), scenarios, scenarios,
        after_fingerprint="g" * 64)
    assert v_i == v_c
    assert plan["affected"] == ["prop-1"]
    assert set(v_i.values()) == {"exposed", "matched"}


def test_multi_family_drift_sound():
    scenarios = _scenarios()
    v_i, v_c, plan = _run_experiment(
        _graph(fixed_version="5.4"), _graph(fixed_version="5.5"),
        scenarios, scenarios, after_fingerprint="g" * 64)
    assert v_i == v_c
    assert len(plan["affected"]) == 2  # finding (S3) + prop-1 (S6)


def test_noop_drift_invalidates_nothing():
    before = _graph()
    after = _graph()
    before_snap = _snapshot(before)
    after_snap = _snapshot(after)
    after_snap["edges"]["e-aff"] = dict(after_snap["edges"]["e-aff"],
                                        collected_at=999)
    detected = detect_changes(before_snap, after_snap)
    assert detected["changes"] == []
    assert detected["noise"]


def test_negative_control_broken_detector_is_caught():
    # D(d): a detector that drops the S5 family sees no change at
    # all -- but the current hashes disagree with the manifest, so
    # preservation cannot be established. The increment must fail
    # closed (full re-run), never silently preserve the stale
    # verdict. And had it preserved anyway, its verdict set would
    # be wrong: exposed where complete verification says withdrawn.
    scenarios = _scenarios()
    finding_manifest, _ = _finding_manifest(_graph())
    manifest_list = [finding_manifest, _prop_manifest()]
    before = _snapshot(_graph())
    after = _snapshot(_graph(affects_status="superseded"))
    detected = detect_changes(before, after)
    assert [c["family"] for c in detected["changes"]] == ["S5"]
    dropped = [c for c in detected["changes"] if c["family"] != "S5"]
    current = _current_hashes(manifest_list, _graph(affects_status="superseded"), after)
    plan = requalify(dropped, manifest_list, current)
    assert plan["decision"] == "full_rerun"
    assert plan["reason"] == "preservation_failed_without_change"
    v_c = _complete_verdicts(_graph(), _graph(affects_status="superseded"),
                             scenarios)
    would_be = {finding_manifest["record"]: "exposed", "prop-1": "matched"}
    assert would_be != v_c
    assert set(v_c.values()) == {"withdrawn", "matched"}
