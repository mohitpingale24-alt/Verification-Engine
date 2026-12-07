"""Extended refinement-scope tests (P8, first increment).

Keeps the original two tests (five-file table, engine-dir root)
unchanged and adds the extended fragment (P4 design §A.1, 120
declarations over the backend tree).

The extended candidate pin below is the value computed over the
Mac tree at implementation time (2026-12-07), corrected the same
day per MacBook Addendum 333: the first table missed the two
validation bounds MAX_STATES / MAX_TRANSITIONS in
recovery_properties.py (design T3 names them as bounds that must
be caught), so the pin was recomputed over 120 declarations. The
candidate was then APPROVED as the reviewed pin per MacBook
Addendum 337 (T1 GATE PASSED), so REVIEWED_EXTENDED_FINGERPRINT
is set and extended_refinement_review_scope reports
conditional_review while the fragment matches. If the candidate
pin changes, either a pinned declaration changed (expected -- the
test then fails and the change must be reviewed) or the table was
edited (the pin must be recomputed and re-recorded by the
reviewer).

Env: CSX_REFINE_QUAL_ENGINE (engine dir, as before) and
CSX_REFINE_QUAL_BACKEND (backend dir, the dir holding app/ and
validation/) for the extended tests.
"""
from pathlib import Path
import os
import shutil

from backend.validation.refinement_scope import (
    SEMANTICS,
    refinement_review_scope,
    EXTENDED_SEMANTICS,
    extended_refinement_fingerprint,
    extended_refinement_review_scope,
    check_call_closure,
)

BACKEND = Path(os.getenv("CSX_REFINE_QUAL_BACKEND", Path(__file__).resolve().parents[1]))
ENGINE = Path(os.getenv("CSX_REFINE_QUAL_ENGINE", BACKEND / "app" / "engine"))

# Candidate pin computed over the Mac tree at implementation time
# (2026-12-07), corrected per MacBook Addendum 333 (120 decls).
# See the module docstring: regression pin, not reviewed.
CANDIDATE_EXTENDED_PIN = "a951bc8f13957f9efb4850c121c11e7f5ca0d089db3b7a54d746d38cfcc01adf"


def test_current_refinement_fragment_matches_reviewed_pin():
    scope = refinement_review_scope(ENGINE)
    assert scope["state"] == "conditional_review", scope
    assert scope["open_obligations"]


def test_condition_change_requires_refinement_requalification(tmp_path):
    for filename in SEMANTICS:
        shutil.copyfile(ENGINE / filename, tmp_path / filename)
    path = tmp_path / "policy.py"
    before = path.read_text()
    path.write_text("# Comment-only edits preserve the semantic fingerprint\n" + before)
    assert refinement_review_scope(tmp_path)["state"] == "conditional_review"
    assert '"NumericEquals"' in before
    path.write_text(before.replace('"NumericEquals"', '"DifferentOperator"', 1))
    assert refinement_review_scope(tmp_path)["state"] == "requalification_required"
    path.unlink()
    evidence = refinement_review_scope(tmp_path)
    assert evidence["state"] == "requalification_required" and evidence["fingerprint"] is None


def test_extended_fragment_pin_is_deterministic_and_matches_candidate():
    first = extended_refinement_fingerprint(BACKEND)
    second = extended_refinement_fingerprint(BACKEND)
    assert first == second
    assert first == CANDIDATE_EXTENDED_PIN
    assert len(EXTENDED_SEMANTICS) == 11
    assert sum(len(names) for names in EXTENDED_SEMANTICS.values()) == 120
    assert len(EXTENDED_SEMANTICS["validation/recovery_properties.py"]) == 7


def test_extended_fragment_reviewed_after_t1_approval():
    # Addendum 337 (T1 GATE PASSED): the corrected candidate is the
    # reviewed pin, so a matching fragment reports conditional_review.
    scope = extended_refinement_review_scope(BACKEND)
    assert scope["reviewed_fingerprint"] == CANDIDATE_EXTENDED_PIN
    assert scope["fingerprint"] == CANDIDATE_EXTENDED_PIN
    assert scope["state"] == "conditional_review", scope
    assert scope["open_obligations"]


def test_extended_comment_only_edit_preserves_pin(tmp_path):
    for rel_path in EXTENDED_SEMANTICS:
        target = tmp_path / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(BACKEND / rel_path, target)
    path = tmp_path / "app" / "engine" / "recoverability.py"
    before = path.read_text()
    path.write_text("# Comment-only edits preserve the semantic fingerprint\n" + before)
    assert extended_refinement_fingerprint(tmp_path) == CANDIDATE_EXTENDED_PIN
    # The R1 guard is pinned: changing the timeout call trips the pin.
    assert "optimizer.set(timeout=timeout_ms)" in before
    path.write_text(before.replace(
        "optimizer.set(timeout=timeout_ms)",
        "optimizer.set(timeout=timeout_ms + 1)", 1))
    assert extended_refinement_review_scope(tmp_path)["state"] == "requalification_required"
    assert extended_refinement_fingerprint(tmp_path) != CANDIDATE_EXTENDED_PIN


def test_extended_bounds_changes_trip_pin(tmp_path):
    # Design T3: MAX_STATES / MAX_TRANSITIONS are bounds that must be
    # caught. The first table missed them (Addendum 333); each bound
    # change must trip the pin, and the two trips must differ.
    for rel_path in EXTENDED_SEMANTICS:
        target = tmp_path / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(BACKEND / rel_path, target)
    path = tmp_path / "validation" / "recovery_properties.py"
    before = path.read_text()
    assert "MAX_STATES = 4096" in before
    assert "MAX_TRANSITIONS = 32768" in before
    path.write_text(before.replace("MAX_STATES = 4096", "MAX_STATES = 4097", 1))
    pin_states = extended_refinement_fingerprint(tmp_path)
    assert pin_states != CANDIDATE_EXTENDED_PIN
    assert extended_refinement_review_scope(tmp_path)["state"] == "requalification_required"
    path.write_text(before.replace("MAX_TRANSITIONS = 32768", "MAX_TRANSITIONS = 32769", 1))
    pin_transitions = extended_refinement_fingerprint(tmp_path)
    assert pin_transitions != CANDIDATE_EXTENDED_PIN
    assert pin_transitions != pin_states


def test_extended_call_closure_has_no_unpinned_callee():
    report = check_call_closure(BACKEND)
    assert report["violations"] == [], report["violations"]
    assert report["unresolvable"] == [], report["unresolvable"]
    assert report["exclusions_used"] == []
