"""Tests for the machine-checkable R2 obligations (Mac version).

Runs against the Mac's landed refinement file
(``backend/validation/refinement_scope.py``: original five-file table
+ P8 extended table, reviewed pin ``70bc8a53...`` (promoted
2026-12-09 by the owner's explicit decision, Hold 33 landed),
app pin REVIEWED ``3c2308da...``) and the Mac's manifest checker
(``backend/validation/qualification_manifest.py``).

Env: CSX_REFINE_QUAL_ENGINE (engine dir) and
CSX_REFINE_QUAL_BACKEND (backend dir, the dir holding app/ and
validation/), as the Mac's own refinement tests use. The two
crosscheck manifests are read from their landed paths by default
(backend/validation/extended-crosscheck.manifest.json and
runtime/qualification/resume-243bd37/next-increments/formal/
property-crosscheck.manifest.json, both rebased onto the Mac);
CSX_OBLIGATIONS_MANIFESTS names a single dir holding both instead,
and CSX_OBLIGATIONS_CHECKOUT names the checkout root used as the
manifest base.
"""
import json
import os
import shutil
from pathlib import Path

import pytest

from backend.validation import refinement_scope as scope
from backend.validation.qualification_manifest import (
    check_manifest,
    manifest_entry,
)
from backend.validation.refinement_obligations import (
    ENTRY_POINTS,
    KNOWN_CALLERS,
    OBLIGATIONS,
    TEMPLATE_LIBRARY_FINGERPRINT,
    obligation_status,
)

BACKEND = Path(os.getenv("CSX_REFINE_QUAL_BACKEND", Path(__file__).resolve().parents[1]))
ENGINE = Path(os.getenv("CSX_REFINE_QUAL_ENGINE", BACKEND / "app" / "engine"))
CHECKOUT = Path(os.getenv("CSX_OBLIGATIONS_CHECKOUT", Path(__file__).resolve().parents[2]))
BACKEND_ROOT = Path(os.getenv("CSX_OBLIGATIONS_BACKEND_ROOT", BACKEND))

PINNED_FILES = sorted(set(scope.EXTENDED_SEMANTICS) | set(scope.APP_SEMANTICS))


def _manifest_paths():
    override = os.getenv("CSX_OBLIGATIONS_MANIFESTS")
    if override:
        base = Path(override)
        return [base / "extended-crosscheck.manifest.json",
                base / "property-crosscheck.manifest.json"]
    return [BACKEND / "validation" / "extended-crosscheck.manifest.json",
            CHECKOUT / "runtime" / "qualification" / "resume-243bd37"
            / "next-increments" / "formal" / "property-crosscheck.manifest.json"]


def _assemble_backend_dir(tmp_path):
    """The backend dir the pins are computed over: the 12 pinned
    files, copied from the Mac backend. exist_ok: one test may
    assemble several times into the same tmp dir."""
    backend = tmp_path / "backend"
    for rel in PINNED_FILES:
        target = backend / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(BACKEND / rel, target)
    return backend


def _assemble_engine_dir(tmp_path):
    engine = tmp_path / "engine"
    engine.mkdir(parents=True, exist_ok=True)
    for filename in scope.SEMANTICS:
        shutil.copyfile(ENGINE / filename, engine / filename)
    return engine


def _status(tmp_path, *, engine_dir=None, backend_dir=None,
            backend_root=None, manifest_paths=None):
    return obligation_status(
        engine_dir if engine_dir is not None else _assemble_engine_dir(tmp_path),
        backend_dir if backend_dir is not None else _assemble_backend_dir(tmp_path),
        backend_root if backend_root is not None else BACKEND_ROOT,
        CHECKOUT,
        manifest_paths if manifest_paths is not None else _manifest_paths(),
    )


def _obligation(report, obligation_id):
    return next(ob for ob in report["obligations"] if ob["id"] == obligation_id)


def _premise(report, premise_id):
    for ob in report["obligations"]:
        for premise in ob["premises"]:
            if premise["id"] == premise_id:
                return premise
    raise AssertionError(f"no premise {premise_id}")


def test_promoted_pins_keep_refinement_open(tmp_path):
    # Promoted 2026-12-09 by the owner's explicit decision (ExposureCutSets
    # pin correction, MacBook independent review PASS): engine, extended,
    # and app pins all match their reviewed pins, so the overall is open
    # and O1-P3 passes.
    report = _status(tmp_path)
    assert report["overall"] == "open", report
    assert report["statements_match"] is True
    assert [ob["statement"] for ob in OBLIGATIONS] == list(scope.OPEN_OBLIGATIONS)
    assert report["template_library"]["state"] == "current"
    assert report["template_library"]["actual"] == TEMPLATE_LIBRARY_FINGERPRINT
    assert _premise(report, "O1-P3")["passed"]
    assert "match their reviewed pins" in _premise(report, "O1-P3")["detail"]
    assert _premise(report, "O2-P2")["passed"]
    assert _premise(report, "O2-P3")["passed"]
    assert {ob["status"] for ob in report["obligations"]} <= {"open", "stale"}


def test_template_library_change_fails_closed(tmp_path):
    """The tripwire: any change to the template library -- a template
    added to OPERATION_SCOPE, or an operation renamed inside
    Model.attacks -- reopens all three obligations. The library is the
    closed case basis all three are stated over."""
    first = tmp_path / "first"
    engine = _assemble_engine_dir(first)
    path = engine / "analysis.py"
    before = path.read_text()
    path.write_text(before.replace('"iam:PassRole"',
                                   '"iam:PassRole",\n    "iam:CreateRole"', 1))
    report = _status(first, engine_dir=engine)
    assert report["overall"] == "stale", report
    assert report["template_library"]["state"] == "stale"
    assert report["template_library"]["actual"] != TEMPLATE_LIBRARY_FINGERPRINT
    for obligation_id in ("O1", "O2", "O3"):
        assert _obligation(report, obligation_id)["status"] == "stale"

    second = tmp_path / "second"
    engine = _assemble_engine_dir(second)
    path = engine / "analysis.py"
    before = path.read_text()
    path.write_text(before.replace('"kms:DisableKey", key_id',
                                   '"kms:DisableKeyX", key_id', 1))
    report = _status(second, engine_dir=engine)
    assert report["overall"] == "stale", report
    assert report["template_library"]["state"] == "stale"


def test_unlisted_caller_fails_closed(tmp_path):
    """A new production caller the inventory does not name makes O3
    stale -- and only O3: the other obligations' premises still hold."""
    root = tmp_path / "root"
    shutil.copytree(BACKEND_ROOT, root, ignore=shutil.ignore_patterns("__pycache__"))
    (root / "app" / "new_caller.py").write_text(
        "from backend.app.engine.recoverability import verify_recoverability\n"
        "\n\n"
        "def check(model):\n"
        "    return verify_recoverability(model)\n")
    assert "app/new_caller.py" not in KNOWN_CALLERS
    baseline = _status(tmp_path)
    report = _status(tmp_path, backend_root=root)
    assert report["overall"] == "stale", report
    assert _obligation(report, "O3")["status"] == "stale"
    assert _premise(report, "O3-P1")["passed"] is False
    assert _obligation(report, "O1") == _obligation(baseline, "O1")
    assert _obligation(report, "O2") == _obligation(baseline, "O2")


def test_unpinned_public_name_fails_closed(tmp_path):
    """A new public function in a pinned file that is neither pinned
    nor listed makes O1 stale -- and only O1."""
    baseline = _status(tmp_path)
    backend = _assemble_backend_dir(tmp_path)
    path = backend / "app" / "engine" / "containment.py"
    before = path.read_text()
    path.write_text(before + "\n\ndef brand_new_effect(model):\n    return model\n")
    report = _status(tmp_path, backend_dir=backend)
    assert report["overall"] == "stale", report
    assert _obligation(report, "O1")["status"] == "stale"
    premise = _premise(report, "O1-P1")
    assert premise["passed"] is False
    assert "app/engine/containment.py:brand_new_effect" in premise["detail"]
    assert _obligation(report, "O2") == _obligation(baseline, "O2")
    assert _obligation(report, "O3") == _obligation(baseline, "O3")


def test_production_native_optimizer_fails_closed(tmp_path):
    baseline = _status(tmp_path)
    assert _premise(baseline, "O2-P2")["passed"]
    for mutation in (
        ("allow_soft_optimizer=False", "allow_soft_optimizer=True"),
        ("not allow_soft_optimizer or ", ""),
        ("not allow_soft_optimizer or z3 is None or monotonic() >= deadline",
         "not allow_soft_optimizer and z3 is None and monotonic() >= deadline"),
    ):
        backend = _assemble_backend_dir(tmp_path)
        path = backend / "app" / "engine" / "recoverability.py"
        before = path.read_text()
        assert mutation[0] in before
        path.write_text(before.replace(*mutation, 1))
        report = _status(tmp_path, backend_dir=backend)
        assert report["overall"] == "stale", report
        assert _obligation(report, "O2")["status"] == "stale"
        assert not _premise(report, "O2-P2")["passed"]
        assert _obligation(report, "O3") == _obligation(baseline, "O3")


def test_manifest_stale_fails_closed(tmp_path):
    """A manifest whose dependency hash is wrong makes O2 stale; the
    same manifest with the correct hash passes. The good control uses
    the Mac's pins (engine a8e60c15..., extended a951bc8f...)."""
    backend = _assemble_backend_dir(tmp_path)
    engine = _assemble_engine_dir(tmp_path)
    dep = "validation/recovery_properties.py"
    import hashlib
    good_hash = hashlib.sha256((BACKEND / dep).read_bytes()).hexdigest()
    entry = manifest_entry("control", None, scope.REVIEWED_FINGERPRINT,
                           {"backend/" + dep: good_hash},
                           extended_fingerprint=scope.PROPOSED_EXTENDED_FINGERPRINT)
    # The checker matches manifests by filename, so the synthetic
    # files must carry the real manifest names; the bad ones live in
    # their own dir so the hash (not the name) is what fails.
    (tmp_path / "property-crosscheck.manifest.json").write_text(json.dumps(entry))
    (tmp_path / "extended-crosscheck.manifest.json").write_text(json.dumps(entry))
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "property-crosscheck.manifest.json").write_text(json.dumps(manifest_entry(
        "control", None, scope.REVIEWED_FINGERPRINT, {"backend/" + dep: "0" * 64},
        extended_fingerprint=scope.PROPOSED_EXTENDED_FINGERPRINT)))
    (bad_dir / "extended-crosscheck.manifest.json").write_text(json.dumps(manifest_entry(
        "control", None, scope.REVIEWED_FINGERPRINT, {"backend/" + dep: "0" * 64},
        extended_fingerprint=scope.PROPOSED_EXTENDED_FINGERPRINT)))
    report = _status(tmp_path, engine_dir=engine, backend_dir=backend,
                     manifest_paths=[tmp_path / "property-crosscheck.manifest.json",
                                     tmp_path / "extended-crosscheck.manifest.json"])
    assert _premise(report, "O2-P3")["passed"] is True, report
    # Promoted 2026-12-09 (ExposureCutSets pin correction, MacBook
    # independent review PASS): the good control's pins match the
    # reviewed pins, so the overall is open and O1-P3 passes.
    assert report["overall"] == "open", report
    assert _premise(report, "O1-P3")["passed"]
    report = _status(tmp_path, engine_dir=engine, backend_dir=backend,
                     manifest_paths=[bad_dir / "property-crosscheck.manifest.json",
                                     bad_dir / "extended-crosscheck.manifest.json"])
    assert report["overall"] == "stale", report
    assert _obligation(report, "O2")["status"] == "stale"
    assert _premise(report, "O2-P3")["passed"] is False


def test_landed_manifests_were_stale(tmp_path):
    """The landed manifest files (before the rebase) checked stale on
    the Mac: VM pins and v4-work-relative paths that do not exist
    there. This test proves the checker catches that staleness. It
    skips when the pre-rebase files are absent (after landing, the
    rebased files are in their place)."""
    landed = Path(os.getenv("CSX_OBLIGATIONS_LANDED_MANIFESTS",
                            CHECKOUT / "landed-manifests"))
    if not landed.is_dir():
        pytest.skip("no pre-rebase manifest dir")
    backend = _assemble_backend_dir(tmp_path)
    engine = _assemble_engine_dir(tmp_path)
    for name in ("property-crosscheck.manifest.json",
                 "extended-crosscheck.manifest.json"):
        entry = json.loads((landed / name).read_text())
        result = check_manifest(entry, CHECKOUT, engine_dir=engine,
                                backend_dir=backend)
        assert result["state"] != "current", (name, result)
