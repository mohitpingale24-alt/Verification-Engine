"""D2 fix tests — central ingestion limits and bounded redaction.

Written by the D2 fix agent. All secrets below are fabricated test
strings, never real credentials.
"""
import json
import time
import tracemalloc
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import func, select

from backend.app.data_collection import sbom as sbom_module
from backend.app.data_collection.limits import (
    MAX_CLOUD_RELATIONSHIPS,
    MAX_DOCUMENT_DEPTH,
    MAX_SBOM_COMPONENTS,
)
from backend.app.data_collection.redact import redact_text
from backend.app.database import CollectedResource, Inventory
from backend.tests.gate_helpers import (
    drain,
    fixture_project,
    make_source,
    sign_in,
    sync_and_drain,
    workspace,
)

# --- SBOM document limits -------------------------------------------------


def _cyclonedx(n, name="pkg"):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": [{"type": "library", "name": f"{name}{i:05d}", "version": "1.0.0",
                            "purl": f"pkg:pypi/{name}{i:05d}@1.0.0"} for i in range(n)]}


def test_d2fix_sbom_600_components_capped_with_note():
    components, error, notes = sbom_module.parse_sbom_document_detailed(_cyclonedx(600))
    assert error is None
    assert len(components) == 500
    assert any("500" in note and "100" in note for note in notes), notes
    # The plain contract keeps (components, None) for the gate test.
    components2, error2 = sbom_module.parse_sbom_document(_cyclonedx(600))
    assert error2 is None and len(components2) == 500


def test_d2fix_spdx_600_packages_capped():
    document = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT",
                "packages": [{"name": f"pkg{i:05d}", "versionInfo": f"pkg{i:05d}-1.0.0"}
                             for i in range(600)]}
    components, error = sbom_module.parse_sbom_document(document)
    assert error is None
    assert len(components) == 500


def test_d2fix_sbom_duplicate_heavy_input_capped():
    document = _cyclonedx(1)
    document["components"] = [dict(document["components"][0]) for _ in range(600)]
    components, error = sbom_module.parse_sbom_document(document)
    assert error is None
    assert len(components) == 500


def test_d2fix_sbom_deeply_nested_document_rejected():
    nested = {"bomFormat": "CycloneDX", "components": []}
    cursor = nested
    for _ in range(MAX_DOCUMENT_DEPTH + 5):
        child = {"child": {}}
        cursor["nested"] = child
        cursor = child
    components, error = sbom_module.parse_sbom_document(nested)
    assert components == []
    assert error is not None and "depth" in error


def test_d2fix_sbom_malformed_documents_rejected():
    assert sbom_module.parse_sbom_document([1, 2, 3])[1] is not None
    assert sbom_module.parse_sbom_document("not a dict")[1] is not None
    assert sbom_module.parse_sbom_document({"bomFormat": "SomethingElse"})[1] is not None
    assert sbom_module.parse_sbom_document(
        {"bomFormat": "CycloneDX", "components": "not-a-list"})[0] == []


def test_d2fix_sbom_dependencies_over_cap_noted():
    document = _cyclonedx(3)
    document["dependencies"] = [{"ref": f"pkg:pypi/pkg{i:05d}@1.0.0", "dependsOn": []}
                                for i in range(6000)]
    _, error, notes = sbom_module.parse_sbom_document_detailed(document)
    assert error is None
    assert any("dependencies" in note for note in notes), notes


def test_d2fix_sbom_field_length_truncated():
    document = _cyclonedx(1)
    document["components"][0]["name"] = "n" * 5000
    document["components"][0]["purl"] = "p" * 5000
    components, error = sbom_module.parse_sbom_document(document)
    assert error is None
    assert len(components[0]["name"]) <= 1024
    assert len(components[0]["purl"]) <= 1024


def test_d2fix_sbom_import_truncation_is_a_gap(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    sbom_path = tmp_path / "sbom.json"
    sbom_path.write_text(json.dumps(_cyclonedx(600)))
    source = make_source(client, "sbom_import", "Capped SBOM", path=str(sbom_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    assert run["discovered"] == 500, run
    inventory = client.get(f"/api/inventories/{run['inventory_id']}").json()
    assert any("truncated" in (gap.get("message") or "") for gap in inventory["payload"]["gaps"]), \
        inventory["payload"]["gaps"]


# --- Cloud import limits + all-or-nothing ---------------------------------


def _cloud_payload(n_resources=3, n_relationships=0):
    resources = [{"id": f"r-{n}", "type": "ec2_instance", "account_id": "123456789012",
                  "region": "us-east-1", "name": f"i-{n}",
                  "properties": {}, "tags": {}, "evidence": {}} for n in range(n_resources)]
    relationships = [{"source": resources[n % n_resources]["id"],
                      "target": resources[(n + 1) % n_resources]["id"], "kind": "runs_on"}
                     for n in range(n_relationships)]
    return {"account_id": "123456789012", "regions": ["us-east-1"],
            "collected_at": "2026-11-29T00:00:00Z", "source": "import",
            "resources": resources, "principals": [],
            "relationships": relationships, "gaps": []}


def _assert_nothing_committed(app, source_id):
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(CollectedResource).where(
            CollectedResource.source_id == source_id)) == 0
        assert db.scalar(select(func.count()).select_from(Inventory)) == 0


def test_d2fix_rejected_cloud_import_commits_nothing_deep_nesting(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    payload = _cloud_payload()
    nested: dict = {}
    cursor = nested
    for _ in range(MAX_DOCUMENT_DEPTH + 5):
        child: dict = {}
        cursor["child"] = child
        cursor = child
    payload["resources"][0]["properties"] = nested
    path = tmp_path / "deep.json"
    path.write_text(json.dumps(payload))
    source = make_source(client, "cloud_import", "Deep", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "failed", run
    assert "depth" in (run["error"] or ""), run
    _assert_nothing_committed(app, source["id"])


def test_d2fix_rejected_cloud_import_commits_nothing_duplicate_ids(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    payload = _cloud_payload(2)
    payload["resources"][1]["id"] = payload["resources"][0]["id"]
    path = tmp_path / "dup.json"
    path.write_text(json.dumps(payload))
    source = make_source(client, "cloud_import", "Dup", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "failed", run
    _assert_nothing_committed(app, source["id"])


def test_d2fix_rejected_sbom_import_commits_nothing_oversized(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    document = _cyclonedx(1)
    document["padding"] = "x" * (10 * 1024 * 1024 + 1)
    path = tmp_path / "big.json"
    path.write_text(json.dumps(document))
    source = make_source(client, "sbom_import", "Big", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "failed", run
    assert "byte limit" in (run["error"] or ""), run
    _assert_nothing_committed(app, source["id"])


def test_d2fix_promotion_validation_failure_commits_no_resources(workspace, monkeypatch):
    """Pre-validation in run_collection: a discovery result whose
    inventory payload fails validation must fail the run with zero
    persisted resources (previously the resources committed first and
    promotion failed afterwards, leaving orphan rows)."""
    from backend.app.data_collection import adapters as adapters_module
    from backend.app.data_collection import service as service_module
    from backend.app.database import User

    client, app, settings, tmp_path = workspace
    sign_in(client)
    source = make_source(client, "local_directory", "Fake", path=str(tmp_path))
    with app.state.session_factory() as db:
        owner_id = db.scalar(select(User.id))

    def fake_discover(kind, config, **kwargs):
        bad_payload = _cloud_payload(1)
        bad_payload["resources"][0]["type"] = "not_a_real_resource_type"
        return {"status": "ok", "detail": "fake", "resources": [
            {"kind": "ec2_instance", "external_id": "r-0", "name": "i-0", "details": {}}],
            "gaps": [], "telemetry": [], "latency_ms": 0,
            "inventory_payload": bad_payload}

    monkeypatch.setattr(adapters_module, "discover", fake_discover)
    run_id = service_module.run_collection(app.state.session_factory, source["id"],
                                           owner_id, "test-secret-" * 4, settings=settings)
    with app.state.session_factory() as db:
        from backend.app.database import CollectionRun
        run = db.get(CollectionRun, run_id)
        assert run.status == "failed", run.status
        assert run.inventory_id is None
        assert db.scalar(select(func.count()).select_from(CollectedResource).where(
            CollectedResource.source_id == source["id"])) == 0


def test_d2fix_cloud_relationships_capped_and_wiring_is_fast(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    payload = _cloud_payload(200, MAX_CLOUD_RELATIONSHIPS + 5000)
    path = tmp_path / "rels.json"
    path.write_text(json.dumps(payload))
    source = make_source(client, "cloud_import", "Rels", path=str(path))
    started = time.perf_counter()
    run = sync_and_drain(client, app, source["id"])
    elapsed = time.perf_counter() - started
    assert run["status"] == "succeeded", run
    assert elapsed < 30, f"relationship wiring took {elapsed:.1f}s"
    inventory = client.get(f"/api/inventories/{run['inventory_id']}").json()
    assert len(inventory["payload"]["relationships"]) == MAX_CLOUD_RELATIONSHIPS
    assert any("relationships" in (gap.get("message") or "") and "truncated" in (gap.get("message") or "")
               for gap in inventory["payload"]["gaps"])


# --- Redaction performance + correctness -----------------------------------

_ADVERSARIAL = {
    "plain-token": lambda n: "x" * n,
    "hex-run": lambda n: "a" * n,
    "eyJ-repeat": lambda n: ("eyJ" + "A" * 20) * (n // 23 + 1),
    "log-words": lambda n: ("INFO ok " * (n // 8 + 1))[:n],
}


@pytest.mark.parametrize("size", [1024, 10_240, 102_400, 1_048_576])
def test_d2fix_redact_adversarial_inputs_bounded(size):
    """Each adversarial input must redact in well under 1 s (the gate
    test allows 10 s for 100 KB; 1 s is the stricter D2 bound)."""
    for label, build in _ADVERSARIAL.items():
        text = build(size)
        started = time.perf_counter()
        redacted = redact_text(text)
        elapsed = time.perf_counter() - started
        assert elapsed < 1.0, f"{label} {size}B took {elapsed:.2f}s"
        assert len(redacted) == len(text), label


def test_d2fix_redact_1mb_memory_bounded():
    text = "x" * 1_048_576
    tracemalloc.start()
    try:
        redacted = redact_text(text)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert redacted == text
    assert peak < 20 * 1024 * 1024, f"peak traced memory {peak / 1024 / 1024:.1f} MiB"


def test_d2fix_redact_concurrent_requests():
    inputs = ["x" * 100_000] * 4 + [
        "postgres://user:" + "s3cret-value" + "@host/db",
        "token ghp_" + "f4k3t0k3n" * 4 + " end",
        "INFO ok " * 12_500,
        "2026-11-29T10:00:00Z ERROR " + "x" * 100_000,
    ]
    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=8) as pool:
        outputs = list(pool.map(redact_text, inputs))
    assert time.perf_counter() - started < 5.0
    assert outputs[0] == inputs[0]
    assert "s3cret-value" not in outputs[4] and "[redacted]" in outputs[4]
    assert "ghp_" not in outputs[5]
    assert outputs[7] == inputs[7]


def test_d2fix_dsn_redaction_correctness_and_speed():
    assert redact_text("postgres://user:" + "x" * 100_000 + "@host/db") == \
        "postgres://user:[redacted]@host/db"
    assert redact_text("http://user@host/db") == "http://user@host/db"
    assert redact_text("https://example.com/path?q=1") == "https://example.com/path?q=1"
    assert redact_text("see postgres://u:p@h and redis://u2:p2@h2 done") == \
        "see postgres://u:[redacted]@h and redis://u2:[redacted]@h2 done"
    assert redact_text("mysql://root:pass:word@host/db") == "mysql://root:[redacted]@host/db"


# --- F4: multiline PEM blocks redacted as a unit ---------------------------

FAKE_PEM_BODY_1 = "MIIEowIBAAKCAQEAr7f4k3B0dyT3sK3p4r5t6y7u8i9o0p1a2s3d4f5g6h7"
FAKE_PEM_BODY_2 = "MIIEowIBAAKCAQEAr7f4k3B0dyT3sK3p4r5t6y7u8i9o0p1a2s3d4f5g6h8"


def test_d2fix_pem_unterminated_block_in_one_string():
    from backend.app.data_collection.redact import redact_text as rt
    block = ("before\n-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
             f"{FAKE_PEM_BODY_1}\n{FAKE_PEM_BODY_2}\nno end here")
    out = rt(block)
    assert out == "before\n[redacted]"
    assert FAKE_PEM_BODY_1 not in out and FAKE_PEM_BODY_2 not in out
    assert "PRIVATE KEY" not in out


def test_d2fix_pem_complete_block_still_one_unit():
    from backend.app.data_collection.redact import redact_text as rt
    block = ("key material:\n-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
             f"{FAKE_PEM_BODY_1}\n-----END ENCRYPTED PRIVATE KEY-----\nend of key")
    assert rt(block) == "key material:\n[redacted]\nend of key"


def test_d2fix_pem_line_redactor_split_across_lines():
    from backend.app.data_collection.redact import redact_lines
    lines = ["2026-11-29T10:00:00Z ERROR key dump follows",
             "2026-11-29T10:00:01Z ERROR -----BEGIN ENCRYPTED PRIVATE KEY-----",
             f"2026-11-29T10:00:02Z ERROR {FAKE_PEM_BODY_1}",
             f"2026-11-29T10:00:03Z ERROR {FAKE_PEM_BODY_2}",
             "2026-11-29T10:00:04Z ERROR -----END ENCRYPTED PRIVATE KEY-----",
             "2026-11-29T10:00:05Z ERROR clean line after"]
    out = redact_lines(lines)
    assert len(out) == len(lines)
    assert FAKE_PEM_BODY_1 not in "\n".join(out)
    assert FAKE_PEM_BODY_2 not in "\n".join(out)
    assert "PRIVATE KEY" not in "\n".join(out)
    assert out[0] == lines[0] and out[5] == lines[5]
    assert out[1].endswith("[redacted]") and out[2] == "[redacted]"


def test_d2fix_pem_line_redactor_state_is_per_instance():
    from backend.app.data_collection.redact import PemLineRedactor
    first = PemLineRedactor()
    assert first.redact("-----BEGIN RSA PRIVATE KEY-----").endswith("[redacted]")
    assert first.in_pem_block is True
    assert first.redact("body line") == "[redacted]"
    second = PemLineRedactor()
    assert second.in_pem_block is False
    assert second.redact("body line") == "body line"


def test_d2fix_run_output_capped():
    from backend.app.data_collection.adapters import _run
    out, error, _ = _run(["python3", "-c", "import sys; sys.stdout.write('x' * 2000000)"])
    assert out is None
    assert "byte output limit" in error
    out, error, _ = _run(["echo", "hello"])
    assert out == "hello\n" and error == ""


def test_d2fix_iterdir_capped(workspace):
    from backend.app.data_collection.boundaries import guarded_iterdir

    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = tmp_path / "many"
    root.mkdir()
    for index in range(6000):
        (root / f"f{index:05d}.txt").write_text("x")
    listed = guarded_iterdir(root, settings, app.state.session_factory)
    assert len(listed) == 5000


def test_d2fix_sqlite_table_list_capped(workspace):
    import sqlite3

    from backend.app.data_collection import adapters

    client, app, settings, tmp_path = workspace
    sign_in(client)
    db_path = tmp_path / "wide.db"
    db = sqlite3.connect(str(db_path))
    db.executescript("".join(f"CREATE TABLE t{i:04d}(id INTEGER);\n" for i in range(1005)))
    db.commit()
    db.close()
    result = adapters.discover("sqlite_db", {"path": str(db_path)},
                               settings=settings, factory=app.state.session_factory)
    assert result["status"] == "ok", result
    tables = [r for r in result["resources"] if r["kind"] == "sqlite_table"]
    assert len(tables) == 1000, len(tables)
    assert any("truncated" in (gap.get("message") or "") for gap in result["gaps"])
