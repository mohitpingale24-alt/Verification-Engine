"""Tests for the two CSX-SRB runners.

Run from the checkout root:
  PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages:scripts \
    python3 -m pytest scripts/test_csx_srb_runners.py -q -p no:cacheprovider
and the same with `python -O` in place of `python3`.

Covers:
- L-10: one test per replaced assert (22), each asserting
  RuntimeError (not AssertionError) with the case named, plus the
  nothing-written-on-failure ordering for both mains.
- L-8: the true migration head from the `down_revision` chain
  (mid-chain high id, real heads, three broken chains, the prose-
  line regression, the git resolution), via `_migration_head` and
  `_frozen_tree` in `csx_srb_manifest`, shared by both runners.
- M-1: the base run manifest shape (9 pinned items), its
  build/check round-trip, mismatch -> stale/unknown, and the
  builder refusing malformed input; plus the structure of the
  produced `csx-srb-base-manifest.json` when present.

The runners are loaded from the files in scripts/ with stubbed
`backend.*` modules (the pure functions they call are rigged per
test through the runner module's own globals, which is exactly
the patch point each check guards). No network, no database, no
real benchmark run.
"""

import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

import csx_srb_manifest as manifest_mod
from csx_srb_manifest import (
    DELETED,
    build_run_manifest,
    canonical_sha256,
    check_run_manifest,
    file_sha256,
    _frozen_tree,
    _migration_head,
)

WORKDIR = Path(__file__).resolve().parent
ENV = {"python": "3.12.3", "platform": "Linux", "architecture": "x86_64", "z3": "5.4.1"}
TREE = {"commit": "7cce5b0", "migration_head": "0026", "graph_schema": 7,
        "engine_fingerprint": "a" * 64, "extended_fingerprint": "b" * 64,
        "app_fingerprint": "c" * 64}


# --- stub backend packages + runner loading -------------------------------

def _module(name, **attrs):
    mod = types.ModuleType(name)
    for key, value in attrs.items():
        setattr(mod, key, value)
    sys.modules[name] = mod
    return mod


def _fake_check_recovery_properties(transitions, deadline=None):
    size = max(transitions.goal) + 1
    return {"status": "complete" if size <= 4096 else "unknown",
            "inevitable_recovery": {"holds": True}}


def _fake_bounded_failure_check(model, steps=None, deadline=None):
    return {"status": "counterexample"}


def _fake_correlate_exposure(graph):
    return {"findings": []}


def _load_runners():
    """Load both runners with stubbed backends; returns (base, ext)."""
    backend = _module("backend")
    backend.__path__ = []
    app = _module("backend.app")
    app.__path__ = []
    validation = _module("backend.validation")
    validation.__path__ = []
    _module("backend.app.exposure", SUPPORTED_SCHEMA_VERSION=7,
            correlate_exposure=_fake_correlate_exposure)
    _module("backend.app.blast_radius",
            blast_radius=lambda graph, advisory_id=None: {"affected": {}})
    _module("backend.app.cut_sets",
            cut_sets=lambda graph, finding_ids=None: {"cut_sets": []})
    _module("backend.app.policy_synthesis",
            synthesize=lambda *args, **kwargs: {
                "status": "stage1_only",
                "closest": {"cut_ids": ["cut-affects"],
                            "findings_closed": ["f1"], "cost_total": 1,
                            "verification": "not re-verified"},
                "method": "stub", "alternatives": []})
    _module("backend.validation.recovery_properties",
            check_recovery_properties=_fake_check_recovery_properties,
            bounded_failure_check=_fake_bounded_failure_check)
    _module("backend.validation.manifests",
            build_manifest=lambda rid, kind, dependencies=None: {
                "id": rid, "dependencies": dict(dependencies or {})},
            check_manifest=lambda manifest, current: {"state": "current"})
    scripts = _module("scripts")
    scripts.__path__ = [str(WORKDIR)]
    sys.modules["scripts.csx_srb_manifest"] = manifest_mod

    def load(name, filename):
        spec = importlib.util.spec_from_file_location(name, WORKDIR / filename)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
        return mod

    base = load("scripts.benchmark_csx_srb", "benchmark_csx_srb.py")
    ext = load("scripts.csx_srb_benchmark", "csx_srb_benchmark.py")
    return base, ext


BASE, EXT = _load_runners()


def _release_findings(n):
    return {"findings": [{"id": f"r{i}", "level": "release"} for i in range(n)]}


# --- L-10: base runner (B1--B5) --------------------------------------------

def test_b1_explicit_status_mismatch_raises_runtime_error(monkeypatch):
    monkeypatch.setattr(
        BASE, "check_recovery_properties",
        lambda transitions, deadline=None: {
            "status": "unknown",
            "inevitable_recovery": {"holds": True}})
    with pytest.raises(RuntimeError) as excinfo:
        BASE.state_controls()
    message = str(excinfo.value)
    assert "state_controls" in message and "size 16" in message
    assert "complete" in message and "unknown" in message


def test_b2_inevitable_recovery_not_holding_raises(monkeypatch):
    monkeypatch.setattr(
        BASE, "check_recovery_properties",
        lambda transitions, deadline=None: {
            "status": "complete",
            "inevitable_recovery": {"holds": False}})
    with pytest.raises(RuntimeError) as excinfo:
        BASE.state_controls()
    message = str(excinfo.value)
    assert "state_controls" in message and "size 16" in message
    assert "holds" in message and "False" in message


def test_b3_no_counterexample_raises(monkeypatch):
    monkeypatch.setattr(
        BASE, "bounded_failure_check",
        lambda model, steps=None, deadline=None: {"status": "complete"})
    with pytest.raises(RuntimeError) as excinfo:
        BASE.state_controls()
    message = str(excinfo.value)
    assert "state_controls" in message and "size 4" in message
    assert "counterexample" in message


def test_b4_unexpected_finding_raises(monkeypatch):
    monkeypatch.setattr(
        BASE, "correlate_exposure",
        lambda graph: {"findings": [{"id": "x"}]})
    with pytest.raises(RuntimeError) as excinfo:
        BASE.graph_controls()
    message = str(excinfo.value)
    assert "graph_controls" in message and "size 10" in message
    assert "expected 0 findings, got 1" in message


def test_b5_main_from_wrong_directory_raises_and_writes_nothing(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(RuntimeError, match="Run from the checkout root"):
        BASE.main()
    assert not (tmp_path / "csx-srb-base-manifest.json").exists()


# --- L-10: extended runner (E1--E17) ---------------------------------------

def test_e1_identity_base_graph_finding_count_raises(monkeypatch):
    monkeypatch.setattr(EXT, "correlate_exposure", lambda graph: {"findings": []})
    with pytest.raises(RuntimeError) as excinfo:
        EXT.identity_cases()
    message = str(excinfo.value)
    assert "identity" in message and "expected 1 finding, got 0" in message


def test_e2_identity_nodes_changing_findings_raises(monkeypatch):
    # measure() calls the operation 4 times per site, so the fake
    # answers by call count: the first 4 calls are the base graph,
    # the next 4 the augmented graph.
    calls = {"n": 0}

    def fake_correlate(graph):
        calls["n"] += 1
        return {"findings": [{"id": "a"}]} if calls["n"] <= 4 else {"findings": [{"id": "b"}]}

    monkeypatch.setattr(EXT, "correlate_exposure", fake_correlate)
    with pytest.raises(RuntimeError) as excinfo:
        EXT.identity_cases()
    message = str(excinfo.value)
    assert "identity" in message and "changed the finding set" in message
    assert "['a']" in message and "['b']" in message


def test_e3_network_radius_mismatch_raises(monkeypatch):
    monkeypatch.setattr(EXT, "blast_radius", lambda graph, advisory_id=None: {
        "affected": {
            "components": ["pkg:pypi/csxlib@1.0.0"], "scans": ["scan-csx"],
            "releases": ["local://release_artifact/csx-release-1"],
            "workloads": ["local://ec2_instance/csx-w1"],
            "contracts": ["contract-csx"], "analyses": []}})
    with pytest.raises(RuntimeError) as excinfo:
        EXT.network_cases()
    message = str(excinfo.value)
    assert "network" in message and "radius mismatch" in message
    assert "local://ec2_instance/csx-web" in message


def test_e4_w2_in_radius_raises_naming_w2(monkeypatch):
    # E4 is shadowed by E3 by construction: w2 in the radius makes
    # the member set unequal, so E3 fires first -- and its message
    # names w2 (in the got list). The run still fails naming w2.
    monkeypatch.setattr(EXT, "blast_radius", lambda graph, advisory_id=None: {
        "affected": {
            "components": ["pkg:pypi/csxlib@1.0.0"], "scans": ["scan-csx"],
            "releases": ["local://release_artifact/csx-release-1"],
            "workloads": ["local://ec2_instance/csx-w1",
                          "local://ec2_instance/csx-web",
                          "local://container/csx-w2"],
            "contracts": ["contract-csx"], "analyses": []}})
    with pytest.raises(RuntimeError) as excinfo:
        EXT.network_cases()
    message = str(excinfo.value)
    assert "network" in message and "w2" in message


def test_e5_release_finding_count_raises(monkeypatch):
    monkeypatch.setattr(EXT, "correlate_exposure", lambda graph: {"findings": []})
    with pytest.raises(RuntimeError) as excinfo:
        EXT.exposure_cases()
    message = str(excinfo.value)
    assert "exposure" in message and "exposure size 1" in message
    assert "expected 1 release findings, got 0" in message


def test_e6_instance_finding_raises(monkeypatch):
    monkeypatch.setattr(EXT, "correlate_exposure", lambda graph: {"findings": [
        {"id": "r0", "level": "release"}, {"id": "i0", "level": "instance"}]})
    with pytest.raises(RuntimeError) as excinfo:
        EXT.exposure_cases()
    message = str(excinfo.value)
    assert "exposure" in message and "exposure size 1" in message
    assert "expected 0 instance findings, got 1" in message


def _sized_correlate(final):
    """A correlate_exposure fake for exposure_cases: measure()
    calls it 4 times per size (1, 3, 10), then once directly for
    the single case -- so the first 12 calls answer by size and
    the 13th returns `final`."""
    calls = {"n": 0}

    def fake_correlate(graph):
        calls["n"] += 1
        if calls["n"] <= 4:
            return _release_findings(1)
        if calls["n"] <= 8:
            return _release_findings(3)
        if calls["n"] <= 12:
            return _release_findings(10)
        return final

    return fake_correlate


def test_e7_single_case_finding_count_raises(monkeypatch):
    monkeypatch.setattr(EXT, "correlate_exposure", _sized_correlate({"findings": []}))
    with pytest.raises(RuntimeError) as excinfo:
        EXT.exposure_cases()
    message = str(excinfo.value)
    assert "exposure" in message and "expected 1 finding, got 0" in message


def test_e8_cut_set_count_raises(monkeypatch):
    monkeypatch.setattr(EXT, "correlate_exposure",
                        _sized_correlate({"findings": [{"id": "f1"}]}))
    monkeypatch.setattr(EXT, "cut_sets", lambda graph, finding_ids=None: {
        "cut_sets": [{"edge_ids": ["a"]}, {"edge_ids": ["b"]},
                     {"edge_ids": ["c"]}]})
    with pytest.raises(RuntimeError) as excinfo:
        EXT.exposure_cases()
    message = str(excinfo.value)
    assert "exposure" in message and "expected 4 size-1 sets, got 3" in message


def _policy_correlate(graph):
    return {"findings": [{"id": "f1"}]}


def test_e9_policy_finding_count_raises(monkeypatch):
    monkeypatch.setattr(EXT, "correlate_exposure", lambda graph: {"findings": []})
    with pytest.raises(RuntimeError) as excinfo:
        EXT.policy_cases()
    message = str(excinfo.value)
    assert "policy" in message and "expected 1 finding, got 0" in message


def test_e10_policy_status_raises(monkeypatch):
    monkeypatch.setattr(EXT, "correlate_exposure", _policy_correlate)
    monkeypatch.setattr(EXT, "synthesize",
                        lambda *args, **kwargs: {"status": "complete"})
    with pytest.raises(RuntimeError) as excinfo:
        EXT.policy_cases()
    message = str(excinfo.value)
    assert "policy" in message and "stage1_only" in message


def test_e11_policy_top_cut_raises(monkeypatch):
    monkeypatch.setattr(EXT, "correlate_exposure", _policy_correlate)
    monkeypatch.setattr(EXT, "synthesize", lambda *args, **kwargs: {
        "status": "stage1_only",
        "closest": {"cut_ids": ["other"], "findings_closed": ["f1"],
                    "cost_total": 1, "verification": "not re-verified"}})
    with pytest.raises(RuntimeError) as excinfo:
        EXT.policy_cases()
    message = str(excinfo.value)
    assert "policy" in message and "cut-affects" in message


def test_e12_policy_findings_closed_raises(monkeypatch):
    monkeypatch.setattr(EXT, "correlate_exposure", _policy_correlate)
    monkeypatch.setattr(EXT, "synthesize", lambda *args, **kwargs: {
        "status": "stage1_only",
        "closest": {"cut_ids": ["cut-affects"], "findings_closed": [],
                    "cost_total": 1, "verification": "not re-verified"}})
    with pytest.raises(RuntimeError) as excinfo:
        EXT.policy_cases()
    message = str(excinfo.value)
    assert "policy" in message and "1 finding closed" in message


def test_e13_policy_cost_raises(monkeypatch):
    monkeypatch.setattr(EXT, "correlate_exposure", _policy_correlate)
    monkeypatch.setattr(EXT, "synthesize", lambda *args, **kwargs: {
        "status": "stage1_only",
        "closest": {"cut_ids": ["cut-affects"], "findings_closed": ["f1"],
                    "cost_total": 2, "verification": "not re-verified"}})
    with pytest.raises(RuntimeError) as excinfo:
        EXT.policy_cases()
    message = str(excinfo.value)
    assert "policy" in message and "cost_total" in message


def test_e14_policy_verification_label_raises(monkeypatch):
    monkeypatch.setattr(EXT, "correlate_exposure", _policy_correlate)
    monkeypatch.setattr(EXT, "synthesize", lambda *args, **kwargs: {
        "status": "stage1_only",
        "closest": {"cut_ids": ["cut-affects"], "findings_closed": ["f1"],
                    "cost_total": 1, "verification": "re-verified"}})
    with pytest.raises(RuntimeError) as excinfo:
        EXT.policy_cases()
    message = str(excinfo.value)
    assert "policy" in message and "not re-verified" in message


def _requal_manifests(monkeypatch, stale_when):
    monkeypatch.setattr(
        EXT, "build_manifest",
        lambda rid, kind, dependencies=None: {
            "id": rid, "dependencies": dict(dependencies or {})})
    monkeypatch.setattr(
        EXT, "check_manifest",
        lambda manifest, current: {
            "state": "stale" if stale_when(manifest) else "current"})


def test_e15_incremental_not_equal_complete_raises(monkeypatch):
    # A manifest carrying dep-8 but not dep-7 is stale in the
    # complete pass but absent from the incremental pass.
    _requal_manifests(
        monkeypatch, lambda m: "edge:dep-8" in m["dependencies"])
    with pytest.raises(RuntimeError) as excinfo:
        EXT.requalification_cases()
    message = str(excinfo.value)
    assert "requalification" in message and "incremental != complete" in message


def test_e16_affected_set_mismatch_raises(monkeypatch):
    # Every dep-7 manifest is stale except bench-5, so the stale
    # set is one short of the expected affected set -- while the
    # incremental and complete verdicts still agree per record.
    _requal_manifests(
        monkeypatch,
        lambda m: "edge:dep-7" in m["dependencies"] and m["id"] != "bench-5")
    with pytest.raises(RuntimeError) as excinfo:
        EXT.requalification_cases()
    message = str(excinfo.value)
    assert "requalification" in message and "affected set mismatch" in message


def test_e17_main_from_wrong_directory_raises_and_writes_nothing(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    # The live main() parses argparse before the checkout-root guard,
    # so the harness's own argv (pytest's) must not leak in — stub it
    # to the bare invocation, as a real run would have.
    monkeypatch.setattr(sys, "argv", ["csx_srb_benchmark.py"])
    with pytest.raises(RuntimeError, match="Run from the checkout root"):
        EXT.main()
    assert not (tmp_path / "csx-srb-benchmark-manifest.json").exists()


# --- L-8: the true migration head -------------------------------------------

def _versions_dir(tmp_path, chain):
    """Write scratch migration files: chain is [(revision, down)]
    with down None for the base."""
    versions = tmp_path / "versions"
    versions.mkdir()
    for revision, down in chain:
        down_line = "None" if down is None else f'"{down}"'
        (versions / f"{revision}_test.py").write_text(
            f'revision = "{revision}"\ndown_revision = {down_line}\n')
    return versions


def test_l8_mid_chain_high_id_is_not_the_head(tmp_path):
    chain = [("0022", None), ("0023", "0022"), ("0024", "0023"),
             ("0025", "0024"), ("0026", "0025"), ("0027", "0026"),
             ("0030", "0027"), ("0028", "0030")]
    versions = _versions_dir(tmp_path, chain)
    ids = [revision for revision, _ in chain]
    assert max(ids) == "0030"  # the old method picks the mid-chain id
    assert _migration_head(versions) == "0028"


def test_l8_real_head_dev_v4():
    versions = WORKDIR / ".." / ".." / "dev-v4" / "backend" / "migrations" / "versions"
    if not versions.is_dir():
        pytest.skip("dev-v4 tree not present in this checkout")
    assert _migration_head(versions) == "0022"


def test_l8_real_head_p5_proposals_build():
    versions = (WORKDIR / ".." / ".." / "p5-proposals-implementation" / "build"
                / "backend" / "migrations" / "versions")
    if not versions.is_dir():
        pytest.skip("p5 proposals build tree not present in this checkout")
    assert _migration_head(versions) == "0028"


def test_l8_branch_raises_naming_both_heads(tmp_path):
    versions = _versions_dir(tmp_path, [
        ("0026", None), ("0027", "0026"),
        ("0028", "0027"), ("0029", "0027")])
    with pytest.raises(ValueError) as excinfo:
        _migration_head(versions)
    message = str(excinfo.value)
    assert "0028" in message and "0029" in message


def test_l8_dangling_parent_raises_naming_revision_and_parent(tmp_path):
    # The dangling revision is the base-most file: 0027's parent
    # 0099 has no file, and 0028 is the single head, so the walk
    # reaches the missing parent instead of a branch.
    versions = _versions_dir(tmp_path, [
        ("0027", "0099"), ("0028", "0027")])
    with pytest.raises(ValueError) as excinfo:
        _migration_head(versions)
    message = str(excinfo.value)
    assert "0027" in message and "0099" in message


def test_l8_cycle_raises_naming_the_cycle(tmp_path):
    versions = _versions_dir(tmp_path, [
        ("0026", "0027"), ("0027", "0026"), ("0028", "0027")])
    with pytest.raises(ValueError) as excinfo:
        _migration_head(versions)
    assert "cycle" in str(excinfo.value)


def test_l8_revision_without_down_revision_raises_naming_the_file(tmp_path):
    versions = tmp_path / "versions"
    versions.mkdir()
    (versions / "0026_test.py").write_text(
        'revision = "0026"\ndown_revision = None\n')
    (versions / "0027_test.py").write_text('revision = "0027"\n')
    with pytest.raises(ValueError) as excinfo:
        _migration_head(versions)
    message = str(excinfo.value)
    assert "0027" in message and "0027_test.py" in message


def test_l8_prose_lines_are_ignored(tmp_path):
    # The exact lines that crash the old prefix scraper: the 0015
    # docstring line and the 0028 comment line. Both are ignored.
    versions = tmp_path / "versions"
    versions.mkdir()
    (versions / "0014_test.py").write_text(
        'revision = "0014"\ndown_revision = None\n')
    (versions / "0015_test.py").write_text(
        '"""Docstring."""\n'
        'revision (status flips, new rows, deleted rows) are kept: new rows\n'
        'down_revision 0027 (Addendum 366 rules the P9 collision: ...)\n'
        'revision = "0015"\n'
        'down_revision = "0014"\n')
    assert _migration_head(versions) == "0015"


def test_l8_empty_tree_has_no_head(tmp_path):
    assert _migration_head(tmp_path / "does-not-exist") is None
    empty = tmp_path / "versions"
    empty.mkdir()
    assert _migration_head(empty) is None


class _FakeProcess:
    def __init__(self, returncode=0, stdout=""):
        self.returncode = returncode
        self.stdout = stdout


class _FakeSubprocess:
    def __init__(self):
        self.argv = None

    def run(self, argv, **kwargs):
        self.argv = argv
        return _FakeProcess(stdout="deadbeef\n")


class _FakeShutil:
    def __init__(self, git_path):
        self._git_path = git_path

    def which(self, name):
        assert name == "git"
        return self._git_path


def _scratch_tree_with_versions(tmp_path):
    versions = _versions_dir(tmp_path, [("0001", None), ("0002", "0001")])
    return versions


def test_l8_git_resolved_to_absolute_path(monkeypatch, tmp_path):
    _scratch_tree_with_versions(tmp_path)
    fake_subprocess = _FakeSubprocess()
    monkeypatch.setattr(manifest_mod, "subprocess", fake_subprocess)
    monkeypatch.setattr(manifest_mod, "shutil", _FakeShutil("/usr/bin/git"))
    monkeypatch.chdir(tmp_path)
    # The versions dir is tmp_path/versions, not the checkout path,
    # so point _frozen_tree at it by running from a fake root.
    (tmp_path / "backend").mkdir()
    (tmp_path / "backend" / "migrations").mkdir()
    import shutil as real_shutil
    real_shutil.move(str(tmp_path / "versions"),
                     str(tmp_path / "backend" / "migrations" / "versions"))
    tree = _frozen_tree(graph_schema=7)
    assert fake_subprocess.argv[0] == "/usr/bin/git"
    assert tree["commit"] == "deadbeef"
    assert tree["migration_head"] == "0002"
    assert tree["graph_schema"] == 7


def test_l8_git_absent_is_honest_and_head_still_computed(monkeypatch, tmp_path):
    (tmp_path / "backend" / "migrations").mkdir(parents=True)
    versions = _versions_dir(tmp_path, [("0001", None), ("0002", "0001")])
    import shutil as real_shutil
    real_shutil.move(str(versions),
                     str(tmp_path / "backend" / "migrations" / "versions"))
    monkeypatch.setattr(manifest_mod, "shutil", _FakeShutil(None))
    monkeypatch.chdir(tmp_path)
    tree = _frozen_tree(graph_schema=7)
    assert tree["commit"] == "uncommitted-tree"
    assert tree["migration_head"] == "0002"


def test_runners_share_computed_fingerprints(monkeypatch, tmp_path):
    scope = tmp_path / "backend/validation/refinement_scope.py"
    scope.parent.mkdir(parents=True)
    scope.write_text(f'REVIEWED_EXTENDED_FINGERPRINT = "{"0" * 64}"\n')
    module = types.ModuleType("backend.validation.refinement_scope")
    module.refinement_fingerprint = lambda path: TREE["engine_fingerprint"]
    module.extended_refinement_fingerprint = lambda path: TREE["extended_fingerprint"]
    module.app_refinement_fingerprint = lambda path: TREE["app_fingerprint"]
    monkeypatch.setitem(sys.modules, module.__name__, module)
    monkeypatch.chdir(tmp_path)
    assert BASE._frozen_tree is EXT._frozen_tree
    tree = BASE._frozen_tree(graph_schema=7)
    for field in ("engine_fingerprint", "extended_fingerprint", "app_fingerprint"):
        assert tree[field] == TREE[field]


# --- M-1: the base run manifest ---------------------------------------------

def _base_manifest(tmp_path):
    """A base-shape manifest over scratch files: runner + 2
    implementation modules + 4 reference files + 2 driver outputs
    = 9 pinned items."""
    impl_dir = tmp_path / "impl"
    impl_dir.mkdir()
    exposure = impl_dir / "exposure.py"
    exposure.write_text("# exposure\n")
    recovery = impl_dir / "recovery_properties.py"
    recovery.write_text("# recovery\n")
    ref_dir = tmp_path / "ref"
    ref_dir.mkdir()
    inputs = {}
    for name in ("validate_recovery_properties.py", "external_recovery_model.py",
                 "validate_extended_recovery_models.py", "extended_recovery_models.py"):
        target = ref_dir / name
        target.write_text(f"# {name}\n")
        inputs[f"file:backend/validation/{name}"] = {
            "sha256": file_sha256(target), "kind": "reference_driver",
            "input_class": "reference_verdict"}
    details = ({"scope": "42", "cases": [{"matched": True}]},
               {"scope": "33", "cases": [{"matched": True}]})
    return build_run_manifest(
        run_id="test-base-run", runner="scripts/benchmark_csx_srb.py",
        runner_sha256="66" * 32, environment=ENV, frozen_tree=TREE,
        inputs=inputs,
        reference_outputs={
            "reference:42": {"sha256": canonical_sha256(details[0])},
            "reference:33": {"sha256": canonical_sha256(details[1])}},
        base_runner_sha256=None,
        implementation={
            "file:backend/app/exposure.py": file_sha256(exposure),
            "file:backend/validation/recovery_properties.py": file_sha256(recovery),
            "file:scripts/csx_srb_manifest.py": file_sha256(
                Path(__file__).with_name("csx_srb_manifest.py")),
        }), {"exposure": exposure, "recovery": recovery,
             "ref_dir": ref_dir, "details": details}


def test_m1_base_manifest_round_trip_is_current(tmp_path):
    manifest, files = _base_manifest(tmp_path)
    assert manifest["base_runner_sha256"] is None
    assert manifest["runner"] == "scripts/benchmark_csx_srb.py"
    assert len(manifest["implementation"]) == 3
    assert len(manifest["inputs"]) == 4
    assert len(manifest["reference_outputs"]) == 2
    hashes = {"file:backend/app/exposure.py": file_sha256(files["exposure"]),
              "file:backend/validation/recovery_properties.py":
                  file_sha256(files["recovery"]),
              "file:scripts/csx_srb_manifest.py": file_sha256(
                  Path(__file__).with_name("csx_srb_manifest.py"))}
    hashes.update({dep: facts["sha256"]
                   for dep, facts in manifest["inputs"].items()})
    hashes.update({dep: facts["sha256"]
                   for dep, facts in manifest["reference_outputs"].items()})
    assert check_run_manifest(manifest, hashes)["state"] == "current"


def test_m1_base_manifest_mismatch_is_stale(tmp_path):
    manifest, files = _base_manifest(tmp_path)
    hashes = {"file:backend/app/exposure.py": "99" * 32,
              "file:backend/validation/recovery_properties.py":
                  file_sha256(files["recovery"]),
              "file:scripts/csx_srb_manifest.py": file_sha256(
                  Path(__file__).with_name("csx_srb_manifest.py"))}
    hashes.update({dep: facts["sha256"]
                   for dep, facts in manifest["inputs"].items()})
    hashes.update({dep: facts["sha256"]
                   for dep, facts in manifest["reference_outputs"].items()})
    result = check_run_manifest(manifest, hashes)
    assert result["state"] == "stale"
    assert result["changed"] == ["file:backend/app/exposure.py"]


def test_m1_base_manifest_unreadable_is_unknown(tmp_path):
    manifest, files = _base_manifest(tmp_path)
    hashes = {"file:backend/app/exposure.py": file_sha256(files["exposure"])}
    result = check_run_manifest(manifest, hashes)
    assert result["state"] == "unknown"
    assert "file:backend/validation/recovery_properties.py" in result["unreadable"]
    assert "file:backend/validation/validate_recovery_properties.py" in result["unreadable"]


def test_m1_builder_refuses_malformed_base_manifest(tmp_path):
    manifest, files = _base_manifest(tmp_path)
    with pytest.raises(ValueError, match="no sha256"):
        build_run_manifest(
            run_id="r", runner="scripts/benchmark_csx_srb.py",
            runner_sha256="66" * 32, environment=ENV, frozen_tree=TREE,
            inputs={"file:x.py": {"kind": "module", "input_class": "reference_verdict"}},
            reference_outputs={}, implementation={})
    with pytest.raises(ValueError, match="valid input_class"):
        build_run_manifest(
            run_id="r", runner="scripts/benchmark_csx_srb.py",
            runner_sha256="66" * 32, environment=ENV, frozen_tree=TREE,
            inputs={"file:x.py": {"sha256": "11" * 32, "input_class": "bogus"}},
            reference_outputs={}, implementation={})


def test_m1_produced_base_manifest_shape():
    produced = WORKDIR.parent / "csx-srb-base-manifest.json"
    if not produced.is_file():
        pytest.skip("csx-srb-base-manifest.json not produced yet")
    manifest = json.loads(produced.read_text())
    assert manifest["manifest_id"].startswith("csx-srb-run-")
    assert manifest["runner"] == "scripts/benchmark_csx_srb.py"
    assert manifest["base_runner_sha256"] is None
    assert manifest["state"] == "current"
    assert sorted(manifest["implementation"]) == [
        "file:backend/app/exposure.py",
        "file:backend/validation/recovery_properties.py",
        "file:scripts/csx_srb_manifest.py"]
    assert sorted(manifest["inputs"]) == [
        "file:backend/validation/extended_recovery_models.py",
        "file:backend/validation/external_recovery_model.py",
        "file:backend/validation/validate_extended_recovery_models.py",
        "file:backend/validation/validate_recovery_properties.py"]
    assert sorted(manifest["reference_outputs"]) == ["reference:33", "reference:42"]
