"""L2 (Phase 6 verdict §4) — rebuild `version` has containment validation.

release_file() used to interpolate the version straight into
payments-{version}.py, so a version like "../../etc/passwd" escaped the
releases directory (the HTTP probe only returned 405 because routing
blocks the traversal — defence in depth only). validate_release_version
now rejects separators, "..", empty and over-long versions, and
release_file() additionally asserts the resolved path stays inside the
releases directory. The rebuild route maps a bad version to 422.
"""
import pytest

from backend.app.lab import rebuild as rebuild_module
from backend.tests.gate_helpers import sign_in, workspace


@pytest.mark.parametrize("bad", [
    "", "..", "../..", "../../etc/passwd", "..\\..\\windows",
    "1.0/2.0", "1.0\\2.0", "/etc/passwd", "1..0", ".1.0", "-1.0",
    "1.0 ", "1.0; rm -rf /", "x" * 41,
])
def test_l2_validate_release_version_rejects_traversal(bad):
    with pytest.raises(ValueError):
        rebuild_module.validate_release_version(bad)
    with pytest.raises(ValueError):
        rebuild_module.release_file(bad)


@pytest.mark.parametrize("good", ["1.0", "2.0", "3.0", "10.2-rc1", "v1_beta"])
def test_l2_validate_release_version_accepts_real_versions(good):
    assert rebuild_module.validate_release_version(good) == good


def test_l2_release_file_stays_inside_releases_dir():
    path = rebuild_module.release_file("1.0")
    assert path.resolve().is_relative_to(rebuild_module.RELEASES_DIR.resolve())
    assert path.name == "payments-1.0.py"
    assert path.is_file()


def test_l2_rebuild_route_rejects_traversal_with_422(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    # Bare ".." never reaches the route: the client normalises it away and
    # routing answers 405 (the verdict's probe observation) — still never
    # a queued rebuild. Percent-encoded separators are normalised away by
    # the client the same way, so the route-level 422 is proven with
    # single-segment bad versions that DO reach the route.
    assert client.post("/api/lab/releases/../rebuild").status_code == 405
    for bad in ("....", "1..0", "1.0;rm", "x" * 41):
        result = client.post(f"/api/lab/releases/{bad}/rebuild")
        assert result.status_code == 422, (bad, result.status_code, result.text)
    # The real release still queues.
    result = client.post("/api/lab/releases/2.0/rebuild")
    assert result.status_code == 202, result.text


def test_l2_rebuild_release_rejects_traversal_before_any_row(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    with pytest.raises(ValueError):
        rebuild_module.rebuild_release(app.state.session_factory, "../../etc/passwd", "user-x")
    with app.state.session_factory() as db:
        from sqlalchemy import select
        from backend.app.database import ReleaseRebuild
        assert db.scalar(select(ReleaseRebuild)) is None
