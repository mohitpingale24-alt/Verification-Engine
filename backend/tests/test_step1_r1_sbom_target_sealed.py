"""Step 1 (a) — R1: SbomScan.target sealed-or-redacted at storage.

Before this fix main.create_sbom_scan stored body.target verbatim in
the sbom_scans row; only the API view redacted it. Following the
data-source precedent (service.create_data_source / F5): when the
target carries a detectable secret, the row stores only the redacted
display copy in `target` and the real path sealed in `target_sealed`
(Fernet, settings.secret); secret-free targets are stored raw exactly
as before. The worker unseals at run time via service.scan_target().

All planted secrets below are fabricated test strings, never real
credentials. Presence is asserted by count-only scans of the stored
row: the tests assert 0 occurrences of the planted value in every
persisted field, never echoing matched text.
"""
import json

import pytest
from sqlalchemy import select

from backend.app.data_collection.service import _run_sbom_scan, scan_target
from backend.app.database import SbomScan
from backend.tests.gate_helpers import FAKE_GHP, sign_in, workspace


def _secret_project(tmp_path):
    """A scannable project dir whose name carries a fabricated token."""
    root = tmp_path / ("project-" + FAKE_GHP)
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.28.0\n")
    return root


def test_secret_bearing_target_is_never_stored_raw(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = _secret_project(tmp_path)
    created = client.post("/api/sbom-scans", json={"target": str(root)})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    # The API view must not leak the token either.
    assert FAKE_GHP not in json.dumps(created.json())
    with app.state.session_factory() as db:
        record = db.get(SbomScan, scan_id)
        assert record is not None
        # 0 occurrences of the planted secret in every persisted field.
        stored = json.dumps({"target": record.target,
                             "target_sealed": record.target_sealed,
                             "tool": record.tool, "status": record.status})
        assert stored.count(FAKE_GHP) == 0
        assert record.target_sealed is not None, "secret-bearing target was not sealed"
        assert "[redacted]" in record.target
        # The sealed copy round-trips to the real path at run time only.
        assert scan_target(record, settings.secret) == str(root)


def test_sealed_target_scan_still_runs_offline(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = _secret_project(tmp_path)
    created = client.post("/api/sbom-scans", json={"target": str(root)})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    _run_sbom_scan(app.state.session_factory, scan_id, "test-user",
                   secret=settings.secret, offline=True, settings=settings)
    with app.state.session_factory() as db:
        record = db.get(SbomScan, scan_id)
        assert record.status in ("completed", "unknown"), record.status
        assert record.component_count == 1, "sealed target was not unsealed for the scan"
        assert record.target_sealed is not None
        assert FAKE_GHP not in (record.target or "")


def test_secret_free_target_is_stored_raw_and_unsealed(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = tmp_path / "plain-project"
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.28.0\n")
    created = client.post("/api/sbom-scans", json={"target": str(root)})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    with app.state.session_factory() as db:
        record = db.get(SbomScan, scan_id)
        assert record.target == str(root), "secret-free target must be stored raw, as before"
        assert record.target_sealed is None
        assert scan_target(record, settings.secret) == str(root)
