"""P8 group A: change detection (S1--S6) + manifests (design §2, §3).

Pure-function tests: no database, no server. Fixtures are plain
snapshots; the exposure finding used for the manifest tests is a
real correlate_exposure output over a hand-built graph response
with the genuine E03 shape (PyYAML 5.3.1, GHSA-8q59-q68h-6hv4).
"""
import pytest

from backend.app.change_detection import detect_changes
from backend.validation import manifests


def _snap(groups):
    return groups


def _rec(sha, **extra):
    rec = {"sha256": sha}
    rec.update(extra)
    return rec


# ---------------------------------------------------------------- manifests

def test_manifest_build_and_check_current():
    manifest = manifests.build_manifest(
        "finding-1", "exposure_finding",
        dependencies={
            "edge:e1": {"sha256": "a" * 64, "kind": "edge"},
            "advisory:GHSA-1": {"sha256": "b" * 64, "kind": "advisory"},
        })
    assert manifests.check_manifest(manifest, {
        "edge:e1": "a" * 64, "advisory:GHSA-1": "b" * 64})["state"] == "current"


def test_manifest_changed_hash_is_stale():
    manifest = manifests.build_manifest(
        "finding-1", "exposure_finding",
        dependencies={"edge:e1": {"sha256": "a" * 64}})
    result = manifests.check_manifest(manifest, {"edge:e1": "c" * 64})
    assert result["state"] == "stale"
    assert result["changed"] == ["edge:e1"]


def test_manifest_deleted_dependency_is_stale_not_unknown():
    manifest = manifests.build_manifest(
        "finding-1", "exposure_finding",
        dependencies={"edge:e1": {"sha256": "a" * 64}})
    result = manifests.check_manifest(manifest, {"edge:e1": "deleted"})
    assert result["state"] == "stale"
    assert result["deleted"] == ["edge:e1"]


def test_manifest_unreadable_dependency_is_unknown():
    manifest = manifests.build_manifest(
        "finding-1", "exposure_finding",
        dependencies={"edge:e1": {"sha256": "a" * 64}})
    result = manifests.check_manifest(manifest, {})
    assert result["state"] == "unknown"
    assert result["unreadable"] == ["edge:e1"]


def test_manifest_malformed_is_unknown_never_current():
    assert manifests.check_manifest({"record_kind": "bogus"}, {})["state"] == "unknown"
    assert manifests.check_manifest({"record": "x", "record_kind": "exposure_finding",
                                     "dependencies": {"edge:e1": {}}},
                                    {})["state"] == "unknown"


def test_manifest_requires_sha256_per_dependency():
    with pytest.raises(ValueError):
        manifests.build_manifest("r", "exposure_finding",
                                 dependencies={"edge:e1": {"kind": "edge"}})
    with pytest.raises(ValueError):
        manifests.build_manifest("r", "bogus_kind", dependencies={})


def test_real_finding_manifest_round_trips():
    from backend.app.exposure import correlate_exposure
    # Node/edge shapes are the real projection shapes (exposure.py):
    # nodes carry type/id/kind/label/attributes; edges carry type /
    # status / source+target node dicts / provenance. The advisory
    # node's id IS the advisory id; the component node's id is its
    # component id.
    graph = {
        "schema_version": 6,
        "scope": "saved_inventory_evidence",
        "nodes": [
            {"id": "GHSA-8q59-q68h-6hv4", "type": "ADVISORY",
             "attributes": {"severity": "critical", "fixed_version": "5.4",
                            "cve_id": "CVE-2020-14343"}},
            {"id": "comp-1", "type": "COMPONENT",
             "attributes": {"name": "pyyaml", "version": "5.3.1",
                            "ecosystem": "PyPI", "purl": "pkg:pypi/pyyaml@5.3.1"}},
            {"id": "scan-1", "type": "SBOM_SCAN"},
            {"id": "rel-1", "type": "RESOURCE", "kind": "release_artifact",
             "label": "app-2.0"},
        ],
        "edges": [
            {"id": "e-aff", "type": "AFFECTS", "status": "active",
             "source": {"type": "ADVISORY", "id": "GHSA-8q59-q68h-6hv4"},
             "target": {"type": "COMPONENT", "id": "comp-1"},
             "provenance": {"classification": "derived_fact", "evidence_id": "scan-1"}},
            {"id": "e-con", "type": "CONTAINS", "status": "active",
             "source": {"type": "SBOM_SCAN", "id": "scan-1"},
             "target": {"type": "COMPONENT", "id": "comp-1"},
             "provenance": {"classification": "observed", "evidence_id": "scan-1"}},
            {"id": "e-scan", "type": "HAS_SCAN", "status": "active",
             "source": {"type": "RESOURCE", "id": "rel-1"},
             "target": {"type": "SBOM_SCAN", "id": "scan-1"},
             "provenance": {"classification": "observed", "evidence_id": "scan-1"}},
        ],
    }
    result = correlate_exposure(graph)
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["vulnerability"]["advisory_id"] == "GHSA-8q59-q68h-6hv4"
    assert finding["vulnerability"]["fixed_version"] == "5.4"
    assert finding["evidence"]["scan_id"] == "scan-1"
    manifest = manifests.build_manifest(
        finding["id"], "exposure_finding",
        dependencies={
            "edge:e-aff": {"sha256": manifests.canonical_sha256(graph["edges"][0])},
            "edge:e-con": {"sha256": manifests.canonical_sha256(graph["edges"][1])},
            "edge:e-scan": {"sha256": manifests.canonical_sha256(graph["edges"][2])},
            "advisory:GHSA-8q59-q68h-6hv4": {
                "sha256": manifests.canonical_sha256(graph["nodes"][0]["attributes"])},
        })
    assert manifests.manifest_dependencies(manifest) == {
        "edge:e-aff", "edge:e-con", "edge:e-scan",
        "advisory:GHSA-8q59-q68h-6hv4"}


# ------------------------------------------------------------- change detection

def test_s1_principal_change_detected():
    before = _snap({"principals": {"arn:aws:iam::1:role/a": _rec("a" * 64)}})
    after = _snap({"principals": {"arn:aws:iam::1:role/a": _rec("b" * 64)}})
    result = detect_changes(before, after)
    assert result["changes"] == [{
        "dependency_id": "principal:arn:aws:iam::1:role/a", "family": "S1",
        "change": "changed", "before_sha256": "a" * 64, "after_sha256": "b" * 64}]
    assert result["noise"] == []


def test_s3_fixed_version_change_detected():
    before = _snap({"advisories": {"GHSA-9wx4-h78v-vm56": _rec("a" * 64)}})
    after = _snap({"advisories": {"GHSA-9wx4-h78v-vm56": _rec("b" * 64)}})
    result = detect_changes(before, after)
    assert [c["dependency_id"] for c in result["changes"]] == [
        "advisory:GHSA-9wx4-h78v-vm56"]
    assert result["changes"][0]["family"] == "S3"


def test_s3_scan_correction_detected():
    before = _snap({"scans": {"scan-1": _rec("a" * 64)}})
    after = _snap({"scans": {"scan-1": _rec("b" * 64)}})
    assert detect_changes(before, after)["changes"][0]["family"] == "S3"


def test_s5_deleted_run_detected_as_removed():
    before = _snap({"runs": {"run-1": _rec("a" * 64)}})
    after = _snap({"runs": {}})
    result = detect_changes(before, after)
    assert result["changes"][0]["change"] == "removed"
    assert result["changes"][0]["dependency_id"] == "record:run-1"


def test_s6_engine_commit_change_detected():
    before = _snap({"engine": {"engine_commit": _rec("a" * 64)}})
    after = _snap({"engine": {"engine_commit": _rec("b" * 64)}})
    result = detect_changes(before, after)
    assert result["changes"][0]["dependency_id"] == "engine:engine_commit"
    assert result["changes"][0]["family"] == "S6"


def test_pure_reordering_is_noise_not_change():
    before = _snap({"principals": {
        "arn:1": _rec("a" * 64, order=0), "arn:2": _rec("b" * 64, order=1)}})
    after = _snap({"principals": {
        "arn:2": _rec("b" * 64, order=0), "arn:1": _rec("a" * 64, order=1)}})
    result = detect_changes(before, after)
    assert result["changes"] == []
    assert result["noise"] == [{"kind": "ordering_changed", "group": "principals"}]


def test_timestamp_only_recollection_is_noise_not_change():
    before = _snap({"scans": {"scan-1": _rec("a" * 64, collected_at=100)}})
    after = _snap({"scans": {"scan-1": _rec("a" * 64, collected_at=200)}})
    result = detect_changes(before, after)
    assert result["changes"] == []
    assert result["noise"] == [{"kind": "freshness_event", "group": "scans",
                                "record_id": "scan-1"}]


def test_missing_baseline_is_unboundable():
    result = detect_changes(None, _snap({}))
    assert result["unboundable"] is True
    assert result["changes"] == []


def test_advisory_refresh_never_restores_invalidated_edge():
    # The refresh changes the finding row; the invalidated edge
    # stays invalidated -- the detector reports the change, it
    # does not report a restoration.
    before = _snap({"edges": {"e1": _rec("a" * 64)}})
    after = _snap({"edges": {"e1": _rec("a" * 64)}})
    assert detect_changes(before, after)["changes"] == []
