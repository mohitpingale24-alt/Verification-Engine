"""G2 — OSV scanner-correctness acceptance tests.

Root cause under test: live /v1/querybatch responses carry only minimal
vuln objects ({"id", "modified"} — no "affected"), so the old correlator
dropped every advisory and live scans structurally reported 0 findings.

Every stub below uses the REAL minimal querybatch shape. The old stub
shape (a full "affected" block inside the querybatch response) is never
the basis of a passing test here; one test proves a full-affected record
naming a different package is not attributed to the queried component by
position. Full vuln records appear only as /v1/vulns/{id} detail records,
which is where the real API carries them.

Live network is used by exactly one test, skipped unless CSX_LIVE_OSV=1;
the suite passes offline.
"""
import json
import os
from pathlib import Path

import pytest
from sqlalchemy import select

from backend.app.data_collection import sbom as sbom_module
from backend.app.data_collection.service import (
    _run_sbom_scan,
    refresh_advisories,
    requalify_osv_scans,
)
from backend.app.database import AdvisoryCache, Audit, SbomScan, User
from backend.tests.gate_helpers import sign_in, workspace

REQUESTS = {"name": "requests", "version": "2.28.0", "ecosystem": "PyPI",
            "purl": "pkg:pypi/requests@2.28.0", "digest": None}
FLASK = {"name": "flask", "version": "3.0.0", "ecosystem": "PyPI",
         "purl": "pkg:pypi/flask@3.0.0", "digest": None}


def full_detail(advisory_id, package_name, fixed_version, extra_packages=()):
    """A /v1/vulns/{id} record in the real shape (stubbed values)."""
    packages = [{"name": package_name, "ecosystem": "PyPI"}] + [
        {"name": name, "ecosystem": "PyPI"} for name in extra_packages]
    return {"id": advisory_id, "summary": f"Stubbed detail for {advisory_id}",
            "severity": [{"type": "CVSS_V3", "score": "7.5"}],
            "affected": [{"package": package,
                          "ranges": [{"type": "ECOSYSTEM",
                                      "events": [{"introduced": "0"}, {"fixed": fixed_version}]}]}
                         for package in packages]}


DETAILS = {
    "GHSA-9hjg-9r4m-mvj7": full_detail("GHSA-9hjg-9r4m-mvj7", "requests", "2.32.4"),
    "GHSA-9wx4-h78v-vm56": full_detail("GHSA-9wx4-h78v-vm56", "requests", "2.32.0"),
    "GHSA-68rp-wp8r-4726": full_detail("GHSA-68rp-wp8r-4726", "flask", "3.0.1"),
    "GHSA-SHARED-1": full_detail("GHSA-SHARED-1", "requests", "2.32.4", extra_packages=("flask",)),
}


def minimal_batch(*per_component_ids):
    """A real-shape querybatch response: {id, modified} only, no affected."""
    return {"results": [{"vulns": [{"id": advisory_id, "modified": "2026-01-01T00:00:00Z"}
                                   for advisory_id in ids]}
                        for ids in per_component_ids]}


def detail_fetcher_factory(details=None, calls=None):
    store = DETAILS if details is None else details

    def fetch(vuln_id):
        if calls is not None:
            calls.append(vuln_id)
        return store[vuln_id]

    return fetch


def test_minimal_querybatch_finds_known_vulnerable_requests():
    findings, _fetched_at, stale = sbom_module.osv_query(
        [REQUESTS, FLASK],
        fetcher=lambda payload: minimal_batch(
            ["GHSA-9hjg-9r4m-mvj7", "GHSA-9wx4-h78v-vm56"], ["GHSA-68rp-wp8r-4726"]),
        detail_fetcher=detail_fetcher_factory())
    assert stale is False
    by_id = {f["advisory_id"]: f for f in findings}
    assert "GHSA-9hjg-9r4m-mvj7" in by_id
    found = by_id["GHSA-9hjg-9r4m-mvj7"]
    assert found["component_name"] == "requests"
    assert found["component_version"] == "2.28.0"
    assert found["fixed_version"] == "2.32.4"
    assert found["severity"] == "high"
    assert by_id["GHSA-68rp-wp8r-4726"]["component_name"] == "flask"
    assert by_id["GHSA-68rp-wp8r-4726"]["component_version"] == "3.0.0"
    assert {f["advisory_id"] for f in findings} == {
        "GHSA-9hjg-9r4m-mvj7", "GHSA-9wx4-h78v-vm56", "GHSA-68rp-wp8r-4726"}


def test_unaffected_version_reports_no_findings():
    unaffected = {"name": "requests", "version": "2.32.4", "ecosystem": "PyPI",
                  "purl": "pkg:pypi/requests@2.32.4", "digest": None}
    findings, _fetched_at, stale = sbom_module.osv_query(
        [unaffected], fetcher=lambda payload: minimal_batch([]),
        detail_fetcher=detail_fetcher_factory())
    assert findings == []
    assert stale is False


def test_multiple_packages_sent_in_one_batch():
    calls = []

    def fetcher(payload):
        calls.append(payload)
        return minimal_batch(["GHSA-9hjg-9r4m-mvj7"], ["GHSA-68rp-wp8r-4726"])

    findings, _fetched_at, _stale = sbom_module.osv_query(
        [REQUESTS, FLASK], fetcher=fetcher, detail_fetcher=detail_fetcher_factory())
    assert len(calls) == 1
    assert calls[0]["queries"] == [
        {"package": {"name": "requests", "ecosystem": "PyPI"}, "version": "2.28.0"},
        {"package": {"name": "flask", "ecosystem": "PyPI"}, "version": "3.0.0"}]
    assert len(findings) == 2


def test_mixed_vulnerable_and_unaffected():
    findings, _fetched_at, _stale = sbom_module.osv_query(
        [REQUESTS, FLASK],
        fetcher=lambda payload: minimal_batch(["GHSA-9hjg-9r4m-mvj7"], []),
        detail_fetcher=detail_fetcher_factory())
    assert [f["advisory_id"] for f in findings] == ["GHSA-9hjg-9r4m-mvj7"]
    assert findings[0]["component_name"] == "requests"


def test_duplicate_advisory_ids_not_double_counted_but_not_dropped():
    calls = []
    findings, _fetched_at, _stale = sbom_module.osv_query(
        [REQUESTS, FLASK],
        fetcher=lambda payload: minimal_batch(
            ["GHSA-SHARED-1", "GHSA-SHARED-1"], ["GHSA-SHARED-1"]),
        detail_fetcher=detail_fetcher_factory(calls=calls))
    # Same advisory listed twice for requests: one finding. Same advisory
    # affecting flask too: a second finding, one per component.
    assert len(findings) == 2
    assert {(f["advisory_id"], f["component_name"]) for f in findings} == {
        ("GHSA-SHARED-1", "requests"), ("GHSA-SHARED-1", "flask")}
    # The shared detail record is fetched once, not once per component.
    assert calls.count("GHSA-SHARED-1") == 1


def test_missing_advisory_detail_is_unqualified_not_clean():
    # Detail record absent entirely.
    with pytest.raises(ConnectionError):
        sbom_module.osv_query(
            [REQUESTS], fetcher=lambda payload: minimal_batch(["GHSA-9hjg-9r4m-mvj7"]),
            detail_fetcher=lambda vuln_id: (_ for _ in ()).throw(KeyError(vuln_id)))
    # Detail record for a different advisory id.
    with pytest.raises(ConnectionError):
        sbom_module.osv_query(
            [REQUESTS], fetcher=lambda payload: minimal_batch(["GHSA-9hjg-9r4m-mvj7"]),
            detail_fetcher=lambda vuln_id: {"id": "GHSA-OTHER-1", "affected": []})
    # Detail record naming a different package than the queried component.
    with pytest.raises(ConnectionError):
        sbom_module.osv_query(
            [REQUESTS], fetcher=lambda payload: minimal_batch(["GHSA-9hjg-9r4m-mvj7"]),
            detail_fetcher=lambda vuln_id: full_detail(vuln_id, "flask", "3.0.1"))


def test_network_failure_is_unqualified_not_clean():
    with pytest.raises(ConnectionError):
        sbom_module.osv_query(
            [REQUESTS], fetcher=lambda payload: (_ for _ in ()).throw(
                ConnectionError("OSV advisory service unreachable: boom")),
            detail_fetcher=detail_fetcher_factory())


@pytest.mark.parametrize("payload", [
    {},
    {"results": "not-a-list"},
    {"results": [{"vulns": "not-a-list"}]},
    {"results": [{"vulns": [{"summary": "a vuln with no id"}]}]},
    {"results": [{"vulns": [{"id": 42, "modified": "2026-01-01T00:00:00Z"}]}]},
    {"results": [{"vulns": []}, {"vulns": [{"id": "GHSA-9hjg-9r4m-mvj7",
                                            "modified": "2026-01-01T00:00:00Z"}]}]},
])
def test_malformed_osv_responses_are_unqualified(payload):
    # The last case has more results than queried components with a
    # minimal vuln in the unattributable slot.
    with pytest.raises(ConnectionError):
        sbom_module.osv_query(
            [REQUESTS], fetcher=lambda payload_: payload,
            detail_fetcher=detail_fetcher_factory())


def test_full_affected_block_for_another_package_is_not_attributed_by_position():
    """The old shape assumption, disproved.

    A querybatch vuln that DOES carry a full "affected" block names its
    own package. When that package is not the queried component, the
    finding must not be recorded for the queried component merely because
    it sits in results[0]. Position is attribution evidence only for
    minimal vulns, which carry no package at all.
    """
    findings, _fetched_at, _stale = sbom_module.osv_query(
        [REQUESTS],
        fetcher=lambda payload: {"results": [{"vulns": [
            full_detail("GHSA-68rp-wp8r-4726", "flask", "3.0.1")]}]},
        detail_fetcher=detail_fetcher_factory())
    assert findings == []


def test_full_affected_shape_still_attributes_by_package():
    """Backward compatibility only: full objects self-describe their
    package, so a single-entry stub (as the frozen test uses) still
    attributes by package. No minimal-shape test relies on this path."""
    findings, _fetched_at, _stale = sbom_module.osv_query(
        [FLASK, REQUESTS],
        fetcher=lambda payload: {"results": [{"vulns": [
            full_detail("GHSA-9hjg-9r4m-mvj7", "requests", "2.32.4")]}, {"vulns": []}]},
        detail_fetcher=detail_fetcher_factory())
    assert len(findings) == 1
    assert findings[0]["component_name"] == "requests"


def test_end_to_end_scan_with_minimal_stub_records_findings(workspace, monkeypatch):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))
    root = tmp_path / "vuln-project"
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.28.0\nflask==3.0.0\n")
    created = client.post("/api/sbom-scans", json={"target": str(root)})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    _run_sbom_scan(app.state.session_factory, scan_id, "test-user",
                   fetcher=lambda payload: minimal_batch(
                       # generate_sbom sorts components by name: flask first.
                       ["GHSA-68rp-wp8r-4726"],
                       ["GHSA-9hjg-9r4m-mvj7", "GHSA-9wx4-h78v-vm56"]),
                   detail_fetcher=detail_fetcher_factory(),
                   settings=settings, secret=settings.secret)
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] == "completed", scan
    assert scan["advisory_stale"] is False
    assert scan["advisory_fetched_at"]
    assert scan["finding_count"] == 3
    assert {f["advisory_id"] for f in scan["findings"]} == {
        "GHSA-9hjg-9r4m-mvj7", "GHSA-9wx4-h78v-vm56", "GHSA-68rp-wp8r-4726"}
    assert scan["correction_notice"] is None


def test_failed_osv_scan_is_unknown_not_completed_clean(workspace, monkeypatch):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))
    root = tmp_path / "vuln-project"
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.28.0\nflask==3.0.0\n")

    def failing_fetcher(payload):
        raise ConnectionError("OSV advisory service unreachable: boom")

    created = client.post("/api/sbom-scans", json={"target": str(root)})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    _run_sbom_scan(app.state.session_factory, scan_id, "test-user",
                   fetcher=failing_fetcher, detail_fetcher=detail_fetcher_factory(),
                   settings=settings, secret=settings.secret)
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] == "unknown", scan
    assert scan["advisory_stale"] is True
    assert scan["advisory_fetched_at"] is None
    assert scan["finding_count"] == 0


def test_advisory_cache_refresh_uses_fixed_correlation(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    findings, _fetched_at, stale = refresh_advisories(
        app.state.session_factory, [REQUESTS, FLASK],
        fetcher=lambda payload: minimal_batch(["GHSA-9hjg-9r4m-mvj7"], []),
        detail_fetcher=detail_fetcher_factory())
    assert stale is False
    assert [f["advisory_id"] for f in findings] == ["GHSA-9hjg-9r4m-mvj7"]


def test_advisory_cache_refresh_without_cache_or_network_is_unqualified(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    with pytest.raises(ConnectionError):
        refresh_advisories(
            app.state.session_factory, [REQUESTS],
            fetcher=lambda payload: (_ for _ in ()).throw(
                ConnectionError("OSV advisory service unreachable: boom")),
            detail_fetcher=detail_fetcher_factory())


def test_stale_advisory_evidence_from_offline_scan_stays_unknown(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = tmp_path / "project"
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.28.0\nflask==3.0.0\n")
    created = client.post("/api/sbom-scans", json={"target": str(root), "offline": True})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    _run_sbom_scan(app.state.session_factory, scan_id, "test-user", offline=True,
                   settings=settings, secret=settings.secret)
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] == "unknown", scan
    assert scan["advisory_stale"] is True
    assert scan["advisory_fetched_at"] is None


def _insert_scan(factory, tool, status, stale, finding_count=0):
    with factory() as db:
        owner_id = db.scalar(select(User.id))
        scan = SbomScan(source_id=None, target="/tmp/fake", tool=tool, status=status,
                        component_count=2, finding_count=finding_count,
                        advisory_fetched_at=1790000000.0 if not stale else None,
                        advisory_stale=stale, created_by=owner_id)
        db.add(scan)
        db.commit()
        return scan.id


def test_requalify_marks_defective_osv_scans_unknown_and_preserves_history(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    defective = _insert_scan(app.state.session_factory, "osv", "completed", False)
    grype_ok = _insert_scan(app.state.session_factory, "grype", "completed", False)
    already_unknown = _insert_scan(app.state.session_factory, "osv", "unknown", True)
    already_stale = _insert_scan(app.state.session_factory, "osv", "completed", True)
    requalified = requalify_osv_scans(app.state.session_factory, user_id="test-user")
    assert requalified == [defective]
    with app.state.session_factory() as db:
        row = db.get(SbomScan, defective)
        assert row.status == "unknown"
        assert row.advisory_stale is True
        assert row.advisory_fetched_at is None
        assert row.finding_count == 0
        assert row.correction_notice and "G2 correction" in row.correction_notice
        assert db.get(SbomScan, grype_ok).status == "completed"
        assert db.get(SbomScan, already_unknown).status == "unknown"
        assert db.get(SbomScan, already_stale).status == "completed"
        assert db.get(SbomScan, already_stale).correction_notice is None
        events = db.scalars(select(Audit).where(
            Audit.action == "sbom_scan.requalified_g2")).all()
        assert [e.target_id for e in events] == [defective]
    scan = client.get(f"/api/sbom-scans/{defective}").json()
    assert scan["status"] == "unknown"
    assert "G2 correction" in (scan["correction_notice"] or "")


def test_migration_0010_requalifies_stored_defective_scan(tmp_path):
    """Upgrade a 0009 database holding a defective scan, then migrate to
    head: the scan must come out unknown with a correction notice, and a
    non-OSV completed scan must be untouched."""
    from alembic import command
    from alembic.config import Config
    from backend.app.database import migrate_database

    root = Path(__file__).resolve().parents[2]
    url = f"sqlite:///{tmp_path / 'migration.db'}"
    config = Config(str(root / "alembic.ini"))
    config.set_main_option("script_location", str(root / "backend/migrations"))
    config.attributes["database_url"] = url
    command.upgrade(config, "0009")
    import sqlite3
    with sqlite3.connect(tmp_path / "migration.db") as db:
        db.execute("INSERT INTO users (id, role, email, name, password_hash, created_at) "
                   "VALUES ('owner-1', 'collaborator', 'a@example.test', 'Owner', 'x', 1)")
        for scan_id, tool in (("scan-defective", "osv"), ("scan-grype", "grype")):
            db.execute(
                "INSERT INTO sbom_scans (id, source_id, target, tool, tool_version, status,"
                " component_count, finding_count, advisory_fetched_at, advisory_stale,"
                " sbom_sha256, sbom, error, finished_at, created_by, created_at)"
                " VALUES (?, NULL, '/tmp/fake', ?, NULL, 'completed', 2, 0, 1790000000.0, 0,"
                " NULL, NULL, NULL, NULL, 'owner-1', 1)", (scan_id, tool))
        db.commit()
    migrate_database(url)
    with sqlite3.connect(tmp_path / "migration.db") as db:
        row = db.execute(
            "SELECT status, advisory_stale, advisory_fetched_at, correction_notice,"
            " finding_count FROM sbom_scans WHERE id = 'scan-defective'").fetchone()
        assert row[0] == "unknown" and row[1] == 1 and row[2] is None and row[3] is not None
        assert "G2 correction" in row[3] and row[4] == 0
        grype = db.execute(
            "SELECT status, correction_notice FROM sbom_scans WHERE id = 'scan-grype'").fetchone()
        assert grype == ("completed", None)
        assert db.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "0023"
        audits = db.execute(
            "SELECT COUNT(*) FROM audit_events WHERE action = 'sbom_scan.requalified_g2'").fetchone()[0]
        assert audits == 1


@pytest.mark.skipif(os.environ.get("CSX_LIVE_OSV") != "1",
                    reason="live OSV check; run with CSX_LIVE_OSV=1")
def test_live_osv_querybatch_finds_ghsa_for_requests_2_28():
    """Live verification against api.osv.dev (not run in the offline suite).

    Recorded 2026-11-29: querybatch returns minimal {id, modified} vulns;
    requests 2.28.0 includes GHSA-9hjg-9r4m-mvj7, flask 3.0.0 includes
    GHSA-68rp-wp8r-4726. Only membership is asserted — the full advisory
    set grows over time.
    """
    findings, _fetched_at, stale = sbom_module.osv_query([REQUESTS, FLASK])
    assert stale is False
    by_component = {}
    for finding in findings:
        by_component.setdefault(finding["component_name"], set()).add(finding["advisory_id"])
    assert "GHSA-9hjg-9r4m-mvj7" in by_component.get("requests", set())
    assert "GHSA-68rp-wp8r-4726" in by_component.get("flask", set())
    assert by_component["requests"] and by_component["flask"]


def test_n2_short_osv_results_are_unqualified_not_clean():
    """N2: a querybatch response with fewer results than queried
    components must raise (scan unknown), never silently treat the
    missing components as clean."""
    django = {"name": "django", "version": "4.2.0", "ecosystem": "PyPI",
              "purl": "pkg:pypi/django@4.2.0", "digest": None}
    with pytest.raises(ConnectionError):
        sbom_module.osv_query(
            [REQUESTS, FLASK, django],
            fetcher=lambda payload: minimal_batch(["GHSA-9hjg-9r4m-mvj7"]),
            detail_fetcher=detail_fetcher_factory())


def test_n3_osv_detail_fetch_budget_is_per_scan_not_per_batch():
    """N3: 250 components x 3 distinct advisories = 750 detail fetches
    must exceed the 500 per-scan bound even though no single
    100-component batch does."""
    components = [{"name": f"pkg{i:04d}", "version": "1.0.0", "ecosystem": "PyPI",
                   "purl": f"pkg:pypi/pkg{i:04d}@1.0.0", "digest": None}
                  for i in range(250)]

    def fetcher(payload):
        return {"results": [{"vulns": [{"id": f"GHSA-N3-{q['package']['name']}-{k}",
                                        "modified": "2026-01-01T00:00:00Z"}
                                       for k in range(3)]}
                            for q in payload["queries"]]}

    def detail(vuln_id):
        return full_detail(vuln_id, vuln_id.split("-")[2], "9.9.9")

    with pytest.raises(ConnectionError, match="per-scan bound"):
        sbom_module.osv_query(components, fetcher=fetcher, detail_fetcher=detail)


def test_n3_shared_advisory_counts_once_across_batches():
    """N3 control: one advisory id affecting 150 components (two
    batches) is fetched once, so the scan stays inside the 500 bound
    and is not spuriously unqualified by per-batch over-counting."""
    names = [f"pkg{i:04d}" for i in range(150)]
    components = [{"name": name, "version": "1.0.0", "ecosystem": "PyPI",
                   "purl": f"pkg:pypi/{name}@1.0.0", "digest": None} for name in names]
    calls = []
    shared = full_detail("GHSA-SHARED-150", names[0], "9.9.9", tuple(names[1:]))

    def detail(vuln_id):
        calls.append(vuln_id)
        return shared

    findings, _fetched_at, stale = sbom_module.osv_query(
        components,
        fetcher=lambda payload: {"results": [{"vulns": [{"id": "GHSA-SHARED-150",
                                                         "modified": "2026-01-01T00:00:00Z"}]}
                                            for _ in payload["queries"]]},
        detail_fetcher=detail)
    assert stale is False
    assert len(findings) == 150
    assert calls == ["GHSA-SHARED-150"]


def test_n4_full_vuln_matching_package_at_affected_index_1_is_attributed():
    """N4: a full vuln object whose matching package is at affected[1]
    (not affected[0]) is a genuine finding for the queried component —
    the querybatch branch must match all affected entries, as the
    detail verifier already does."""
    findings, _fetched_at, _stale = sbom_module.osv_query(
        [REQUESTS],
        fetcher=lambda payload: {"results": [{"vulns": [
            full_detail("GHSA-9hjg-9r4m-mvj7", "otherpkg", "9.9.9",
                        extra_packages=("requests",))]}]},
        detail_fetcher=detail_fetcher_factory())
    assert len(findings) == 1
    assert findings[0]["component_name"] == "requests"
    assert findings[0]["advisory_id"] == "GHSA-9hjg-9r4m-mvj7"


def test_r2_non_dict_package_in_full_vuln_raises_connection_error():
    """R2: a full vuln whose affected entry carries a non-dict package
    is a malformed OSV response — osv_findings must raise
    ConnectionError (fail closed, scan unknown), never crash with
    AttributeError and leave the scan row queued. Same guard in the
    detail verifier used by the minimal-vuln path."""
    payload = {"results": [{"vulns": [{"id": "GHSA-R2-1",
                                        "affected": [{"package": "requests"}]}]}]}
    with pytest.raises(ConnectionError, match="malformed"):
        sbom_module.osv_findings(payload, [REQUESTS])
    # Non-dict package at a later affected entry, after a valid
    # non-matching one, must fail closed the same way.
    payload = {"results": [{"vulns": [{"id": "GHSA-R2-2", "affected": [
        {"package": {"name": "otherpkg", "ecosystem": "PyPI"}},
        {"package": ["requests"]}]}]}]}
    with pytest.raises(ConnectionError, match="malformed"):
        sbom_module.osv_findings(payload, [REQUESTS])
    # Detail verifier: same malformed shape, same fail-closed error.
    with pytest.raises(ConnectionError, match="malformed"):
        sbom_module._detail_matches_component(
            {"affected": [{"package": "requests"}]}, REQUESTS)
    # Controls: a missing package is still skipped, not an error, and a
    # well-formed package still attributes.
    assert sbom_module._detail_matches_component({"affected": [{}]}, REQUESTS) is False
    assert sbom_module._detail_matches_component(
        full_detail("GHSA-9hjg-9r4m-mvj7", "requests", "2.32.4"), REQUESTS) is True


def test_r2_malformed_package_scan_ends_unknown_not_queued(workspace, monkeypatch):
    """R2 end to end: a querybatch full vuln with a non-dict package
    must leave the scan unknown (fail-closed fallback), never queued
    with the job failed."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))
    root = tmp_path / "malformed-project"
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.28.0\n")
    created = client.post("/api/sbom-scans", json={"target": str(root)})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    _run_sbom_scan(app.state.session_factory, scan_id, "test-user",
                   fetcher=lambda payload: {"results": [{"vulns": [
                       {"id": "GHSA-R2-1",
                        "affected": [{"package": "requests"}]}]}]},
                   detail_fetcher=detail_fetcher_factory(),
                   settings=settings, secret=settings.secret)
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] == "unknown", scan
    assert scan["finished_at"] is not None


def test_s1_repeat_osv_scan_re_finding_cached_advisory_completes(workspace, monkeypatch):
    """S1: a second OSV scan re-finding an already-cached advisory must
    complete with findings, not fail with IntegrityError on the advisory
    cache unique constraint (db.merge on a fresh-uuid PK never matched
    the existing row). The cache must hold exactly one row per advisory
    after both scans — the second write updates it in place."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))
    root = tmp_path / "repeat-project"
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.28.0\n")
    fetcher = lambda payload: minimal_batch(["GHSA-9hjg-9r4m-mvj7"])
    scan_ids = []
    for _ in range(2):
        created = client.post("/api/sbom-scans", json={"target": str(root)})
        assert created.status_code == 201, created.text
        scan_id = created.json()["id"]
        scan_ids.append(scan_id)
        _run_sbom_scan(app.state.session_factory, scan_id, "test-user",
                       fetcher=fetcher, detail_fetcher=detail_fetcher_factory(),
                       settings=settings, secret=settings.secret)
    for scan_id in scan_ids:
        scan = client.get(f"/api/sbom-scans/{scan_id}").json()
        assert scan["status"] == "completed", scan
        assert scan["finding_count"] == 1, scan
        assert scan["finished_at"] is not None
    with app.state.session_factory() as db:
        rows = db.scalars(select(AdvisoryCache)).all()
    assert len(rows) == 1
    assert rows[0].advisory_id == "GHSA-9hjg-9r4m-mvj7"


def test_s1_repeat_refresh_advisories_does_not_raise(workspace):
    """S1 (refresh path): repeat refresh_advisories with the same
    advisory must not raise IntegrityError — the second refresh updates
    the cached row in place, leaving exactly one cache row."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    fetcher = lambda payload: minimal_batch(["GHSA-9hjg-9r4m-mvj7"])
    for _ in range(2):
        findings, _fetched_at, stale = refresh_advisories(
            app.state.session_factory, [REQUESTS],
            fetcher=fetcher, detail_fetcher=detail_fetcher_factory())
        assert stale is False
        assert [f["advisory_id"] for f in findings] == ["GHSA-9hjg-9r4m-mvj7"]
    with app.state.session_factory() as db:
        rows = db.scalars(select(AdvisoryCache)).all()
    assert len(rows) == 1
    assert rows[0].advisory_id == "GHSA-9hjg-9r4m-mvj7"


def test_s2_non_string_summary_scan_ends_unknown_not_failed(workspace, monkeypatch):
    """S2: a minimal-vuln detail record with a non-string summary is a
    malformed OSV response — the scan must end unknown (like every other
    malformed shape), never failed and never queued."""
    bad_details = {"GHSA-9hjg-9r4m-mvj7": {
        **full_detail("GHSA-9hjg-9r4m-mvj7", "requests", "2.32.4"),
        "summary": 12345}}
    with pytest.raises(ConnectionError, match="malformed"):
        sbom_module.osv_query(
            [REQUESTS], fetcher=lambda payload: minimal_batch(["GHSA-9hjg-9r4m-mvj7"]),
            detail_fetcher=detail_fetcher_factory(bad_details))
    client, app, settings, tmp_path = workspace
    sign_in(client)
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))
    root = tmp_path / "bad-summary-project"
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.28.0\n")
    created = client.post("/api/sbom-scans", json={"target": str(root)})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    _run_sbom_scan(app.state.session_factory, scan_id, "test-user",
                   fetcher=lambda payload: minimal_batch(["GHSA-9hjg-9r4m-mvj7"]),
                   detail_fetcher=detail_fetcher_factory(bad_details),
                   settings=settings, secret=settings.secret)
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] == "unknown", scan
    assert scan["finished_at"] is not None


def test_s2_non_string_details_scan_ends_unknown_not_failed(workspace, monkeypatch):
    """S2 (full-vuln branch): a full vuln record with a non-string
    details field (and no summary) — or a non-string summary — is a
    malformed OSV response and must end the scan unknown, never failed
    and never queued."""
    payload = {"results": [{"vulns": [{"id": "GHSA-S2-2",
                                        "affected": [{"package": {"name": "requests",
                                                                 "ecosystem": "PyPI"}}],
                                        "details": {"unexpected": "object"}}]}]}
    with pytest.raises(ConnectionError, match="malformed"):
        sbom_module.osv_findings(payload, [REQUESTS])
    payload_summary = {"results": [{"vulns": [{"id": "GHSA-S2-3",
                                               "affected": [{"package": {"name": "requests",
                                                                        "ecosystem": "PyPI"}}],
                                               "summary": 12345}]}]}
    with pytest.raises(ConnectionError, match="malformed"):
        sbom_module.osv_findings(payload_summary, [REQUESTS])
    client, app, settings, tmp_path = workspace
    sign_in(client)
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))
    root = tmp_path / "bad-details-project"
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.28.0\n")
    created = client.post("/api/sbom-scans", json={"target": str(root)})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    _run_sbom_scan(app.state.session_factory, scan_id, "test-user",
                   fetcher=lambda payload: {"results": [{"vulns": [{"id": "GHSA-S2-2",
                       "affected": [{"package": {"name": "requests", "ecosystem": "PyPI"}}],
                       "details": ["not", "a", "string"]}]}]},
                   detail_fetcher=detail_fetcher_factory(),
                   settings=settings, secret=settings.secret)
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] == "unknown", scan
    assert scan["finished_at"] is not None


# ---------------------------------------------------------------- L9
# Phase 6 verdict §4: every OSV finding carried severity="unknown"
# although the detail fetch worked. Root cause: real /v1/vulns records
# score CVSS as a VECTOR STRING ("CVSS:3.1/AV:N/AC:H/..."), and
# _severity_of did float(vector) -> ValueError -> "unknown". The fix
# scores CVSS 3.x vectors and falls back to the advisory's
# database_specific.severity word; with neither signal the finding
# honestly stays "unknown" (severities are never invented).


def _real_shape_detail(advisory_id, package_name, fixed_version, vector,
                       db_severity=None):
    """A /v1/vulns/{id} record in the REAL shape: vector-string score."""
    detail = full_detail(advisory_id, package_name, fixed_version)
    detail["severity"] = [{"type": "CVSS_V3", "score": vector}]
    if db_severity is not None:
        detail["database_specific"] = {"severity": db_severity}
    return detail


def test_l9_real_cvss_vector_shape_gets_non_unknown_severity():
    # The LIVE GHSA-9hjg-9r4m-mvj7 vector, fetched from api.osv.dev
    # during the fix: CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N -> 5.3.
    details = {
        "GHSA-9hjg-9r4m-mvj7": _real_shape_detail(
            "GHSA-9hjg-9r4m-mvj7", "requests", "2.32.4",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
            db_severity="MODERATE"),
        "GHSA-9wx4-h78v-vm56": _real_shape_detail(
            "GHSA-9wx4-h78v-vm56", "requests", "2.32.0",
            "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:N",
            db_severity="MODERATE"),
    }
    findings, _fetched_at, _stale = sbom_module.osv_query(
        [REQUESTS], fetcher=lambda payload: minimal_batch(
            ["GHSA-9hjg-9r4m-mvj7", "GHSA-9wx4-h78v-vm56"]),
        detail_fetcher=lambda vuln_id: details[vuln_id])
    by_id = {f["advisory_id"]: f for f in findings}
    assert by_id["GHSA-9hjg-9r4m-mvj7"]["severity"] == "medium"
    assert by_id["GHSA-9wx4-h78v-vm56"]["severity"] == "medium"


@pytest.mark.parametrize("vector,expected_score,expected_band", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N", 5.3, "medium"),
    ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:N", 5.6, "medium"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "unknown"),
])
def test_l9_cvss3_base_score_matches_known_vectors(vector, expected_score, expected_band):
    from backend.app.data_collection.sbom import _cvss3_base_score, _band
    assert _cvss3_base_score(vector) == expected_score
    assert _band(expected_score) == expected_band
    assert _cvss3_base_score("not-a-vector") is None
    assert _cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H") is None


def test_l9_severity_fallback_rules():
    from backend.app.data_collection.sbom import _severity_of
    # Numeric score strings (the old stub shape) still work.
    assert _severity_of({"severity": [{"type": "CVSS_V3", "score": "7.5"}]}) == "high"
    # database_specific word when no usable CVSS entry exists.
    assert _severity_of({"severity": [],
                         "database_specific": {"severity": "HIGH"}}) == "high"
    assert _severity_of({"severity": [],
                         "database_specific": {"severity": "MODERATE"}}) == "medium"
    # CVSS_V4 vectors are NOT scored (different formula, unverified
    # arithmetic here): without a database_specific word they stay
    # unknown; with one, the word decides.
    v4 = {"severity": [{"type": "CVSS_V4",
                        "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]}
    assert _severity_of(v4) == "unknown"
    assert _severity_of({**v4, "database_specific": {"severity": "CRITICAL"}}) == "critical"
    # No signal at all: unknown, never invented.
    assert _severity_of({}) == "unknown"
    assert _severity_of({"severity": [{"type": "CVSS_V3", "score": "garbage"}]}) == "unknown"
