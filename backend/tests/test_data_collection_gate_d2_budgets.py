"""Gate tests — D2 resource budgets (uncapped SBOM / cloud-import reads).

All secrets below are fabricated test strings, never real credentials.
"""
import json

import pytest
from sqlalchemy import select

from backend.app.data_collection import sbom as sbom_module
from backend.app.data_collection.service import _cached_for, _run_sbom_scan
from backend.app.database import AdvisoryCache
from backend.tests.gate_helpers import (
    drain,
    fixture_project,
    make_source,
    sign_in,
    sync_and_drain,
    workspace,
)

TEN_MB = 10 * 1024 * 1024


def test_d2_sbom_file_over_10mb_rejected_via_api(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    sbom_path = tmp_path / "big-sbom.json"
    document = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "components": [{"type": "library", "name": "requests", "version": "2.31.0",
                                "purl": "pkg:pypi/requests@2.31.0"}],
                "padding": "x" * (TEN_MB + 1)}
    sbom_path.write_text(json.dumps(document))
    assert sbom_path.stat().st_size > TEN_MB
    source = make_source(client, "sbom_import", "Big SBOM", path=str(sbom_path))
    tested = client.post(f"/api/data-sources/{source['id']}/test").json()
    assert tested["status"] == "failed", tested
    assert "byte limit" in tested["detail"]
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "failed", run
    resources = client.get(f"/api/data-sources/{source['id']}/resources").json()["items"]
    assert resources == []
    assert client.get("/api/health").status_code == 200


def test_d2_cloud_import_over_10mb_rejected_via_api(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    inventory_path = tmp_path / "big-inventory.json"
    payload = {"account_id": "123456789012", "regions": ["us-east-1"],
               "collected_at": "2026-11-29T00:00:00Z", "source": "import",
               "resources": [], "principals": [], "relationships": [], "gaps": [],
               "padding": "x" * (TEN_MB + 1)}
    # "padding" is an unknown field for the strict schema; use a huge gap note instead.
    payload.pop("padding")
    payload["gaps"] = [{"service": "import", "operation": "note",
                        "message": "x" * (TEN_MB + 1)}]
    inventory_path.write_text(json.dumps(payload))
    assert inventory_path.stat().st_size > TEN_MB
    source = make_source(client, "cloud_import", "Big inventory", path=str(inventory_path))
    tested = client.post(f"/api/data-sources/{source['id']}/test").json()
    assert tested["status"] == "failed", tested
    assert "byte limit" in tested["detail"]
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "failed", run
    assert client.get("/api/health").status_code == 200


def test_d2_manifest_line_over_1mb_rejected(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    (root / "requirements.txt").write_text("requests==" + "2.31.0" + "x" * (5 * 1024 * 1024) + "\n")
    with pytest.raises(ValueError, match="byte limit"):
        sbom_module.generate_sbom(str(root), settings=settings, factory=app.state.session_factory)
    created = client.post("/api/sbom-scans", json={"target": str(root), "offline": True})
    assert created.status_code == 201, created.text
    drain(app)
    scan = client.get(f"/api/sbom-scans/{created.json()['id']}").json()
    assert scan["status"] == "failed", scan
    # The API view does not expose the scan error (observability note); the
    # failure reason lives on the DB row.
    from backend.app.database import SbomScan
    with app.state.session_factory() as db:
        row = db.get(SbomScan, created.json()["id"])
        assert row is not None and row.error is not None
        assert "byte limit" in row.error


def test_d2_dist_info_dirs_capped_at_500(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = tmp_path / "site-packages"
    root.mkdir()
    for index in range(600):
        dist_info = root / f"pkg{index:04d}-1.0.dist-info"
        dist_info.mkdir()
        (dist_info / "METADATA").write_text(f"Name: pkg{index:04d}\nVersion: 1.0\n")
    _sbom, components = sbom_module.generate_sbom(str(root), settings=settings,
                                                  factory=app.state.session_factory)
    assert len(components) == 500, f"expected the 500-dir cap, got {len(components)}"
    names = {c["name"] for c in components}
    # rglob order is arbitrary, so the cap does not guarantee WHICH 500 are
    # kept — only that exactly 500 are kept and at least 100 are dropped.
    assert len({"pkg%04d" % i for i in range(600)} - names) >= 100


def test_d2_cloud_import_20000_resources_truncated_to_5000(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    # 6000 resources is enough to prove the 5000 truncation; the relationship
    # fan-out in the importer is quadratic, so the relationship list is kept
    # small on purpose.
    resources = [{"id": f"arn:aws:ec2:us-east-1:123456789012:instance/i-{n:05d}",
                  "type": "ec2_instance", "account_id": "123456789012",
                  "region": "us-east-1", "name": f"i-{n:05d}",
                  "properties": {}, "tags": {}, "evidence": {}} for n in range(6000)]
    relationships = [{"source": resources[n]["id"], "target": resources[n + 1]["id"],
                      "kind": "runs_on"} for n in range(0, 100, 2)]
    payload = {"account_id": "123456789012", "regions": ["us-east-1"],
               "collected_at": "2026-11-29T00:00:00Z", "source": "import",
               "resources": resources, "principals": [],
               "relationships": relationships, "gaps": []}
    inventory_path = tmp_path / "inventory.json"
    inventory_path.write_text(json.dumps(payload))
    source = make_source(client, "cloud_import", "Huge inventory", path=str(inventory_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    assert run["discovered"] == 5000, run
    imported = client.get(f"/api/inventories/{run['inventory_id']}").json()
    assert imported["resource_count"] == 5000
    resources_out = client.get(f"/api/data-sources/{source['id']}/resources?limit=500").json()["items"]
    assert len(resources_out) == 500


def test_d2_osv_query_is_sent_as_one_unbatched_payload(workspace, monkeypatch):
    """OSV queries are sent as a single request containing every component.
    A large SBOM therefore produces one unbounded outbound payload; the
    fetcher must receive bounded batches instead."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))
    root = tmp_path / "many"
    root.mkdir()
    (root / "requirements.txt").write_text(
        "".join(f"pkg{i:04d}==1.0.{i}\n" for i in range(600)))
    created = client.post("/api/sbom-scans", json={"target": str(root), "offline": True})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    calls = []

    def recording_fetcher(payload):
        calls.append(payload)
        return {"results": [{} for _ in payload["queries"]]}

    from backend.app.database import User
    with app.state.session_factory() as db:
        owner_id = db.scalar(select(User.id))
    _run_sbom_scan(app.state.session_factory, scan_id, owner_id, fetcher=recording_fetcher,
                   offline=False, settings=settings, secret=settings.secret)
    assert calls, "expected the stubbed OSV fetcher to be called"
    assert len(calls) >= 6, f"expected >=6 batched OSV calls for 600 components, got {len(calls)}"
    assert all(len(call["queries"]) <= 100 for call in calls), \
        f"OSV batch exceeded 100 queries: {[len(c['queries']) for c in calls]}"


def test_d2_parse_sbom_document_has_a_component_cap():
    """A 10 MB SBOM file can hold tens of thousands of tiny components; the
    parser must bound how many it returns."""
    document = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "components": [{"type": "library", "name": f"pkg{i:05d}", "version": "1.0.0",
                                "purl": f"pkg:pypi/pkg{i:05d}@1.0.0"} for i in range(600)]}
    components, error = sbom_module.parse_sbom_document(document)
    assert error is None
    assert len(components) <= 500, f"expected a component cap, got {len(components)}"


def test_d2_log_file_over_8mb_is_a_recorded_gap_not_a_failure(workspace):
    """Per-file read errors are gaps, not run failures, by design: an
    over-limit log file yields a SUCCEEDED run with 0 resources and a gap
    recording the byte limit. Pinned as observed behaviour."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    log_path = tmp_path / "huge.log"
    with log_path.open("w") as handle:
        handle.write("2026-11-29T10:00:00Z INFO start\n")
        handle.write("x" * (8 * 1024 * 1024 + 1))
    from backend.app.data_collection import adapters
    result = adapters.discover("app_logs", {"path": str(log_path)},
                               settings=settings, factory=app.state.session_factory)
    assert result["status"] == "ok", result
    assert any("byte limit" in (gap.get("message") or "") for gap in result["gaps"])
    source = make_source(client, "app_logs", "Huge log", path=str(log_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    assert run["discovered"] == 0
    assert client.get("/api/health").status_code == 200


def test_d2_long_log_line_redaction_is_bounded():
    """REGRESSION — ReDoS in redact_text: the DSN pattern
    `(?i)([a-z][a-z0-9+.\\-]*://[^:/?#\\s]*:)([^@/?#\\s]+)@` backtracks
    quadratically on a long single-token line (a 100 KB line takes ~72 s).
    Redaction must complete in bounded time; the alarm bounds this test so
    a failure costs seconds, not minutes."""
    import signal

    from backend.app.data_collection.redact import redact_text

    line = "2026-11-29T10:00:00Z ERROR " + "x" * 100_000

    def _timeout(signum, frame):
        raise TimeoutError("redact_text did not finish within 10s on a 100 KB line")

    previous = signal.signal(signal.SIGALRM, _timeout)
    try:
        signal.setitimer(signal.ITIMER_REAL, 10)
        redacted = redact_text(line)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
    assert len(redacted) == len(line)


def test_d2_external_scan_output_capped_at_10mb(monkeypatch):
    import subprocess
    import sys

    real_popen = subprocess.Popen
    children = []

    def scanner(command, **kwargs):
        child = real_popen([sys.executable, "-c",
                            "import os; stdout = b'x' * 65536; "
                            "[os.write(1, stdout) for _ in range(161)]"], **kwargs)
        children.append(child)
        return child

    monkeypatch.setattr(subprocess, "Popen", scanner)
    with pytest.raises(RuntimeError, match="over the .* byte output limit"):
        sbom_module.run_external_scan("grype", "/tmp/sbom.json", "/tmp", timeout_seconds=5)
    assert len(children) == 1 and children[0].poll() is not None


def test_d2_external_scan_drains_both_pipes_before_waiting(monkeypatch):
    import subprocess
    import sys

    real_popen = subprocess.Popen

    def scanner(command, **kwargs):
        program = 'import os; os.write(2, b"." * 262144); os.write(1, b" " * 262144 + b\'{"matches":[]}\')'
        return real_popen([sys.executable, "-c", program], **kwargs)

    monkeypatch.setattr(subprocess, "Popen", scanner)
    assert sbom_module.run_external_scan("grype", "/tmp/sbom.json", "/tmp", timeout_seconds=5) == ([], None)


def test_d2_external_scan_rejects_invalid_utf8_before_parsing(monkeypatch):
    import subprocess
    import sys

    real_popen = subprocess.Popen
    def scanner(command, **kwargs):
        program = 'import os; os.write(1, b\'{"matches":[],"untrusted":"\\xff"}\')'
        return real_popen([sys.executable, "-c", program], **kwargs)

    monkeypatch.setattr(subprocess, "Popen", scanner)
    with pytest.raises(RuntimeError, match="invalid UTF-8"):
        sbom_module.run_external_scan("grype", "/tmp/sbom.json", "/tmp", timeout_seconds=5)


@pytest.mark.parametrize(("db", "expected"), [
    ({"status": {"built": "2026-12-06T06:20:04Z", "valid": True}}, 1796538004.0),
    ({"built": "2026-12-06T06:20:04+00:00"}, 1796538004.0),
    ({"built": "2026-12-06T06:20:04Z", "status": {"valid": False}}, None),
    ({"status": {"built": "2026-12-06T06:20:04"}}, None),
    ({"status": {"built": "2026-12-06T06:20:04Z", "valid": "false"}}, None),
    ({"status": {"built": "2026-12-06T06:20:04Z", "valid": 0}}, None),
    ({"status": {"built": 1234}}, None),
])
def test_grype_database_build_reads_scan_metadata_with_timezone(db, expected):
    _, built = sbom_module._grype_findings({"descriptor": {"db": db, "timestamp": "2026-12-07T00:00:00Z"}})
    assert built == expected


def test_d2_advisory_cache_read_is_capped_at_5000(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    with app.state.session_factory() as db:
        for index in range(6000):
            db.add(AdvisoryCache(advisory_id=f"GHSA-TEST-{index:05d}", ecosystem="PyPI",
                                 package="requests", version="2.31.0",
                                 payload={"component_name": "requests",
                                          "component_version": "2.31.0",
                                          "advisory_id": f"GHSA-TEST-{index:05d}"},
                                 fetched_at=1700000000.0 + index))
        db.commit()
    rows = _cached_for(app.state.session_factory,
                       [{"name": "requests", "version": "2.31.0"}])
    assert len(rows) <= 5000, f"expected the 5000-row cache cap, got {len(rows)}"


def test_d2_dist_info_dirs_do_not_push_manifest_total_over_5000(workspace):
    """N7: the manifest parsers stop at MAX_MANIFEST_COMPONENTS (5000);
    the dist-info parser had no such check, so a directory with a full
    5000-component manifest set plus dist-info dirs could yield 5500
    components. The total must stay at the 5000 bound."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = tmp_path / "site-packages"
    root.mkdir()
    (root / "requirements.txt").write_text(
        "".join(f"pkg{i:04d}==1.0.0\n" for i in range(5000)))
    for index in range(500):
        dist_info = root / f"distpkg{index:04d}-1.0.dist-info"
        dist_info.mkdir()
        (dist_info / "METADATA").write_text(f"Name: distpkg{index:04d}\nVersion: 1.0\n")
    _sbom, components = sbom_module.generate_sbom(str(root), settings=settings,
                                                  factory=app.state.session_factory)
    assert len(components) <= 5000, f"expected the 5000 manifest bound, got {len(components)}"


def test_external_advisory_freshness_rejects_missing_old_and_future_timestamps():
    now = 1796538004.0
    assert sbom_module.external_advisory_is_fresh(now - 1, now=now)
    for timestamp in (None, now + 1, now - sbom_module.ADVISORY_MAX_AGE_SECONDS - 1):
        assert not sbom_module.external_advisory_is_fresh(timestamp, now=now)


def test_finding_component_requires_exact_unambiguous_identity():
    pypi = {"name": "shared", "version": "1", "purl": "pkg:pypi/shared@1"}
    npm = {"name": "shared", "version": "1", "purl": "pkg:npm/shared@1"}
    finding = {"component_name": "shared", "component_version": "1"}
    assert sbom_module.component_for_finding(sbom_module.index_finding_components([pypi, npm]), finding) is None
    assert sbom_module.component_for_finding(
        sbom_module.index_finding_components([pypi, npm]), {**finding, "component_purl": pypi["purl"]}) == pypi
    assert sbom_module.component_for_finding(
        sbom_module.index_finding_components([pypi]), {**finding, "component_version": "2"}) is None
