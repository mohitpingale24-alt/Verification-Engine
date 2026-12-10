from pathlib import Path
import shutil

from backend.validation import refinement_scope as scope
from backend.validation.qualification_manifest import check_manifest, manifest_entry

BACKEND = Path(__file__).resolve().parents[1]


def test_app_pin_and_qualification_manifest_detect_changed_synthesis(tmp_path):
    for name in scope.APP_SEMANTICS.keys() | scope.EXTENDED_SEMANTICS.keys():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(BACKEND / name, path)
    original = scope.app_refinement_review_scope(tmp_path)
    # Promoted 2026-12-09 by the owner's explicit decision (Hold 33):
    # the computed pin IS the reviewed pin; PROPOSED equals REVIEWED.
    assert original["fingerprint"] == scope.APP_PROPOSED_FINGERPRINT
    assert original["reviewed_fingerprint"] == scope.APP_REVIEWED_FINGERPRINT
    assert original["fingerprint"] == original["reviewed_fingerprint"]
    assert original["state"] == "reviewed"
    historical = manifest_entry("policy-synthesis", None, "unused", {},
                                app_fingerprint=original["reviewed_fingerprint"])
    assert check_manifest(historical, tmp_path, backend_dir=tmp_path)["app_fingerprint"] == "current"
    entry = manifest_entry("policy-synthesis", None, "unused", {},
                           app_fingerprint=original["fingerprint"],
                           extended_fingerprint=scope.extended_refinement_fingerprint(tmp_path))
    before = check_manifest(entry, tmp_path, backend_dir=tmp_path)
    assert before["app_fingerprint"] == before["state"] == "current"
    path = tmp_path / "app/policy_synthesis.py"
    source = path.read_text()
    assert "SUPPORTED_GRAPH_SCHEMA_VERSION = 7" in source
    path.write_text(source.replace("SUPPORTED_GRAPH_SCHEMA_VERSION = 7",
                                   "SUPPORTED_GRAPH_SCHEMA_VERSION = 8"))
    assert scope.app_refinement_review_scope(tmp_path)["state"] == "requalification_required"
    after = check_manifest(entry, tmp_path, backend_dir=tmp_path)
    assert after["extended_fingerprint"] == "current"
    assert after["app_fingerprint"] == after["state"] == "stale"
