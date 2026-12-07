from pathlib import Path
import os
import shutil

from refinement_scope import SEMANTICS, refinement_review_scope

ENGINE = Path(os.environ["CSX_REFINE_QUAL_ENGINE"])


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
