"""P6 wiring tests: migration 0024, refresh job, read route, pinning.

Runs against the verify/ tree (real database.py + auth.py from the
Mac, the landed threat_intel package, and the new wiring modules).
Live tests (marked `live`) hit the real feeds; the rest are unit
tests with stubbed fetchers. Run: pytest tests/ -v
(-m "not live" for the unit subset only).
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, inspect, select, text

ROOT = Path(__file__).resolve().parents[2]

from backend.app import auth
from backend.tests.test_application import sign_in, workspace
from backend.app.database import (  # noqa: E402
    AdvisoryCache, Audit, Base, Job, User, Workspace, make_database)
from backend.app.threat_intel import refresh as refresh_module  # noqa: E402
from backend.app.threat_intel import reachability, routes  # noqa: E402
from backend.app.threat_intel.cache import TTL_SECONDS  # noqa: E402
from backend.app.threat_intel.core import FetchError, SchemaError, freshness  # noqa: E402
from backend.app.threat_intel.models import ThreatIntelCache  # noqa: E402

CVE = "CVE-2021-44228"
OTHER_CVE = "CVE-2021-99999"

KEV_ENTRY = {
    "cveID": CVE, "vendorProject": "Apache", "product": "Log4j2",
    "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
    "dateAdded": "2021-12-10", "dueDate": "2021-12-24",
    "shortDescription": "Log4j2 JNDI lookup.",
    "requiredAction": "Apply updates.",
    "knownRansomwareCampaignUse": "Known",
    "cwes": ["CWE-20", "CWE-400", "CWE-502"],
}

NVD_RECORD = {
    "source": "NVD", "id": CVE, "published": "2021-12-10T10:15:09.143",
    "last_modified": "2026-08-11T19:33:44.513", "vuln_status": "Analyzed",
    "description": "Log4j2 JNDI features do not protect against attacker controlled LDAP.",
    "cvss": {"family": "cvssMetricV31", "version": "3.1",
             "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
             "base_score": 10.0, "base_severity": "CRITICAL",
             "source": "nvd@nist.gov", "type": "Primary"},
    "cwes": ["CWE-20", "CWE-400", "CWE-502", "CWE-917"],
    "cpe_vulnerable_criteria": [], "references": [],
    "fetched_at": "2026-12-07T07:59:33.757792+00:00",
}

CVE_ORG_RECORD = {
    "source": "CVE.org", "id": CVE, "state": "PUBLISHED",
    "assigner": "apache", "date_published": "2021-12-10",
    "date_updated": "2025-10-21", "title": "Apache Log4j2 RCE",
    "description": "Log4j2 JNDI lookup RCE.",
    "affected_ranges_computable": False, "affected": [],
    "fetched_at": "2026-12-07T07:59:00.000000+00:00",
}

ATTACK_INDEX = {
    "spec_version": "2.0", "bundle_id": "bundle--test",
    "objects": 3, "by_type": {"attack-pattern": 1, "course-of-action": 1,
                             "relationship": 1},
    "revoked_excluded": 0, "deprecated_excluded": 0,
    "techniques": {"T1055.011": {
        "name": "Extra Window Memory Injection",
        "tactics": ["defense-evasion"], "platforms": ["Windows"],
        "stix_id": "attack-pattern--1"}},
    "mitigations": {"attack-pattern--1": ["Process Injection Prevention"]},
}

MINIMAL_BUNDLE = {
    "type": "bundle", "id": "bundle--test", "spec_version": "2.0",
    "objects": [
        {"type": "attack-pattern", "spec_version": "2.0",
         "id": "attack-pattern--1", "created": "2021-01-01T00:00:00.000Z",
         "modified": "2021-01-01T00:00:00.000Z", "name": "Extra Window Memory Injection",
         "external_references": [{"source_name": "mitre-attack",
                                  "external_id": "T1055.011"}],
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack",
                                "phase_name": "defense-evasion"}],
         "x_mitre_platforms": ["Windows"]},
        {"type": "course-of-action", "spec_version": "2.0",
         "id": "course-of-action--1", "created": "2021-01-01T00:00:00.000Z",
         "modified": "2021-01-01T00:00:00.000Z",
         "name": "Process Injection Prevention"},
        {"type": "relationship", "spec_version": "2.0",
         "id": "relationship--1", "created": "2021-01-01T00:00:00.000Z",
         "modified": "2021-01-01T00:00:00.000Z",
         "relationship_type": "mitigates",
         "source_ref": "course-of-action--1",
         "target_ref": "attack-pattern--1"},
    ],
}


# ---------------------------------------------------------------- fixtures

@pytest.fixture()
def factory(tmp_path):
    engine, session_factory = make_database(f"sqlite:///{tmp_path / 'test.db'}")
    Base.metadata.create_all(engine)
    with session_factory() as db:
        user = User(email="owner@example.test", name="Owner", password_hash="x")
        db.add(user)
        db.flush()
        db.add(Workspace(id="primary", admin_id=user.id))
        db.commit()
        user_id = user.id
    return session_factory, user_id


@pytest.fixture()
def client(factory, monkeypatch):
    session_factory, user_id = factory
    app = FastAPI()
    app.include_router(routes.router)
    app.state.session_factory = session_factory

    class FakeUser:
        id = user_id
        role = "collaborator"

    app.dependency_overrides[auth.require_user] = lambda: FakeUser()
    monkeypatch.setattr(routes.auth, "require_owner", lambda request: FakeUser())
    return TestClient(app, raise_server_exceptions=True), session_factory, user_id


def seed_cache(session_factory, *, kev=True, epss=True, nvd=True,
               cve_org=True, attack=True, stale_days=None):
    """Seed one row per source for CVE-2021-44228 (fresh unless stale_days)."""
    fetched_at = time.time() - (stale_days or 0) * 86400
    with session_factory() as db:
        if kev:
            db.add(ThreatIntelCache(
                source="kev", key="catalog",
                payload={"catalog_version": "2026.12.04",
                         "date_released": "2026-12-04T18:49:17.5459Z",
                         "count": 1814, "entries": {CVE: KEV_ENTRY}},
                fetched_at=fetched_at, source_version="2026.12.04",
                sha256="a" * 64))
        if epss:
            db.add(ThreatIntelCache(
                source="epss", key="bulk",
                payload={"model_version": "v2026.06.15",
                         "score_date": "2026-12-06T12:03:03Z",
                         "rows": 419895, "gz_bytes": 2941349,
                         "sha256": "b" * 64},
                fetched_at=fetched_at, source_version="v2026.06.15",
                sha256="b" * 64))
            db.add(ThreatIntelCache(
                source="epss", key=CVE,
                payload={"epss": 0.99999, "percentile": 1.0},
                fetched_at=fetched_at, source_version="v2026.06.15",
                sha256="b" * 64))
        if nvd:
            db.add(ThreatIntelCache(
                source="nvd", key=CVE, payload=dict(NVD_RECORD),
                fetched_at=fetched_at, source_version=NVD_RECORD["last_modified"],
                sha256="c" * 64))
        if cve_org:
            db.add(ThreatIntelCache(
                source="cve_org", key=CVE, payload=dict(CVE_ORG_RECORD),
                fetched_at=fetched_at,
                source_version=CVE_ORG_RECORD["date_updated"],
                sha256="d" * 64))
        if attack:
            db.add(ThreatIntelCache(
                source="attack", key=refresh_module.ATTACK_PINNED_COMMIT,
                payload=dict(ATTACK_INDEX),
                fetched_at=fetched_at,
                source_version=refresh_module.ATTACK_PINNED_COMMIT,
                sha256=refresh_module.ATTACK_PINNED_SHA256))
        db.commit()


def load_migration_0024():
    path = ROOT / "backend/migrations/versions/0024_threat_intel_cache.py"
    spec = importlib.util.spec_from_file_location("migration_0024", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["migration_0024"] = module
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------- migration

def test_migration_0024_up_down(tmp_path, monkeypatch):
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext

    module = load_migration_0024()
    assert module.revision == "0024"
    assert module.down_revision == "0023"
    engine = create_engine(f"sqlite:///{tmp_path / 'mig.db'}")
    with engine.connect() as connection:
        context = MigrationContext.configure(connection)
        # The module calls the global `op` proxy, which is only bound
        # while a migration runs through context.run_migrations().
        # Offline, bind a real Operations object to the module instead
        # — the same DDL calls against the same connection.
        monkeypatch.setattr(module, "op", Operations(context))
        with context.begin_transaction():
            module.upgrade()
        inspector = inspect(connection)
        assert "threat_intel_cache" in inspector.get_table_names()
        columns = {c["name"]: c for c in
                   inspector.get_columns("threat_intel_cache")}
        assert set(columns) == {"source", "key", "payload", "fetched_at",
                                "source_version", "sha256"}
        pk = inspector.get_pk_constraint("threat_intel_cache")
        assert pk["constrained_columns"] == ["source", "key"]
        indexes = {i["name"] for i in inspector.get_indexes("threat_intel_cache")}
        assert "ix_threat_intel_cache_fetched_at" in indexes
        # A row survives the upgrade; the downgrade drops the table
        # (derived rows only — re-fetchable, the 0012 rule).
        connection.execute(text(
            "INSERT INTO threat_intel_cache (source, key, payload, fetched_at)"
            " VALUES ('kev', 'catalog', '{}', 0)"))
        with context.begin_transaction():
            module.downgrade()
        assert "threat_intel_cache" not in inspect(connection).get_table_names()


def test_migration_0023_untouched():
    # Check the installed predecessor against the verified baseline.
    base = ROOT / "backend/migrations/versions/0023_evidence_source_relationships.py"
    assert hashlib.sha256(base.read_bytes()).hexdigest() == \
        "cbd4d3528242b4a515db8870db07ccb614075b95ba930ba58fe03aaef4a38791"
    assert 'revision = "0023"' in base.read_text()
    assert 'down_revision = "0022"' in base.read_text()


# ---------------------------------------------------------------- refresh

def test_refresh_failed_source_keeps_last_good(factory, monkeypatch):
    session_factory, user_id = factory
    seed_cache(session_factory, stale_days=30)  # last-good, already stale
    with session_factory() as db:
        before = db.get(ThreatIntelCache, ("kev", "catalog")).payload
    monkeypatch.setattr(refresh_module.kev, "fetch_catalog",
                        lambda: (_ for _ in ()).throw(FetchError("host down")))
    result = refresh_module.refresh_all(session_factory, sources=["kev"],
                                        actor=user_id)
    assert result["sources"]["kev"]["status"] == "failed"
    assert result["sources"]["kev"]["error_category"] == "FetchError"
    assert "host down" not in str(result)
    with session_factory() as db:
        row = db.get(ThreatIntelCache, ("kev", "catalog"))
        assert row.payload == before  # last-good survives, byte-identical
        assert freshness(datetime.fromtimestamp(
            row.fetched_at, timezone.utc).isoformat(),
            TTL_SECONDS["kev"]) == "stale"
        audit_row = db.scalars(select(Audit).where(
            Audit.action == "threat_intel.refresh.failed")).first()
        assert audit_row is not None
        assert audit_row.target_id == "kev"


def test_refresh_invalid_payload_stores_nothing(factory, monkeypatch):
    session_factory, user_id = factory
    seed_cache(session_factory)
    with session_factory() as db:
        before = db.get(ThreatIntelCache, ("epss", "bulk")).payload
    monkeypatch.setattr(refresh_module.epss, "fetch_bulk",
                        lambda: (_ for _ in ()).throw(
                            SchemaError("column header wrong")))
    result = refresh_module.refresh_all(session_factory, sources=["epss"],
                                        actor=user_id)
    assert result["sources"]["epss"]["status"] == "failed"
    with session_factory() as db:
        assert db.get(ThreatIntelCache, ("epss", "bulk")).payload == before
        assert db.scalar(select(func.count()).select_from(
            ThreatIntelCache).where(ThreatIntelCache.source == "epss")) == 2


def test_refresh_one_source_failure_does_not_abort_others(factory, monkeypatch):
    session_factory, user_id = factory
    monkeypatch.setattr(refresh_module.kev, "fetch_catalog",
                        lambda: (_ for _ in ()).throw(FetchError("host down")))
    monkeypatch.setattr(refresh_module.epss, "fetch_bulk", lambda: {
        "model_version": "v2026.06.15", "score_date": "2026-12-06T12:03:03Z",
        "rows": 419895, "gz_bytes": 2941349, "sha256": "e" * 64,
        "fetched_at": "2026-12-07T08:04:26.598555+00:00", "scores": {}})
    result = refresh_module.refresh_all(session_factory,
                                        sources=["kev", "epss"], actor=user_id)
    assert result["sources"]["kev"]["status"] == "failed"
    assert result["sources"]["epss"]["status"] == "refreshed"
    assert result["sources"]["epss"]["stored"] == 1


def test_refresh_nvd_per_cve_failure_is_listed_not_fatal(factory, monkeypatch):
    session_factory, user_id = factory
    with session_factory() as db:
        db.add(AdvisoryCache(advisory_id=CVE, ecosystem="PyPI",
                             package="log4j", version="2.14.0", payload={}))
        db.add(AdvisoryCache(advisory_id=OTHER_CVE, ecosystem="PyPI",
                             package="other", version="1.0", payload={}))
        db.commit()

    def fake_nvd(cve_id, api_key=None):
        if cve_id == CVE:
            return dict(NVD_RECORD)
        raise FetchError("https://services.nvd.nist.gov unreachable: timed out")

    monkeypatch.setattr(refresh_module.cve_records, "nvd_record", fake_nvd)
    monkeypatch.setattr(refresh_module, "Pacer",
                        lambda interval: _NoOpPacer(interval))
    result = refresh_module.refresh_all(session_factory, sources=["nvd"],
                                        actor=user_id)
    assert result["sources"]["nvd"]["status"] == "refreshed"
    assert result["sources"]["nvd"]["stored"] == 1
    assert result["sources"]["nvd"]["failed_cves"][0]["cve"] == OTHER_CVE
    with session_factory() as db:
        assert db.get(ThreatIntelCache, ("nvd", CVE)) is not None
        assert db.get(ThreatIntelCache, ("nvd", OTHER_CVE)) is None


class _NoOpPacer:
    def __init__(self, interval):
        self.interval = interval
        self.waits = 0

    def wait(self):
        self.waits += 1


def test_refresh_nvd_pacer_interval_unauthenticated(factory, monkeypatch):
    session_factory, user_id = factory
    with session_factory() as db:
        db.add(AdvisoryCache(advisory_id=CVE, ecosystem="PyPI",
                             package="log4j", version="2.14.0", payload={}))
        db.commit()
    seen: dict = {}

    class RecordingPacer(_NoOpPacer):
        def __init__(self, interval):
            super().__init__(interval)
            seen["interval"] = interval

    monkeypatch.setattr(refresh_module, "Pacer", RecordingPacer)
    monkeypatch.setattr(refresh_module.cve_records, "nvd_record",
                        lambda cve_id, api_key=None: dict(NVD_RECORD))
    result = refresh_module.refresh_all(session_factory, sources=["nvd"],
                                        actor=user_id)
    assert result["sources"]["nvd"]["status"] == "refreshed"
    assert seen["interval"] == 6.0  # unauthenticated: 5 requests / 30 s
    # With a key the interval drops to the keyed rate (50 / 30 s).
    seen.clear()
    result = refresh_module.refresh_all(
        session_factory, sources=["nvd"], actor=user_id,
        nvd_api_key_value="free-key-not-real")
    assert seen["interval"] == 0.6


def test_pacer_spacing_math():
    clock = [0.0]
    sleeps: list[float] = []
    pacer = refresh_module.Pacer(6.0, clock=lambda: clock[0],
                                 sleep=lambda s: (sleeps.append(s),
                                                  clock.__setitem__(0, clock[0] + s)))
    pacer.wait()  # first call: no wait
    assert sleeps == []
    pacer.wait()  # second call: 6 s after the first
    assert sleeps == [6.0]
    pacer.wait()
    assert sleeps == [6.0, 6.0]


def test_refresh_attack_stores_compact_index_from_stubbed_bundle(
        factory, monkeypatch):
    session_factory, user_id = factory
    seen: dict = {}

    def fake_fetch(url, **kwargs):
        seen["url"] = url
        # parse_bundle enforces the 20,000-object sanity floor, so pad
        # the 3-object fixture with filler entries (same floor the
        # real 26,698-object bundle passes).
        padded = dict(MINIMAL_BUNDLE)
        padded["objects"] = list(MINIMAL_BUNDLE["objects"]) + [
            {"type": "marking-definition",
             "id": f"marking-definition--{i:05d}"} for i in range(19998)]
        return json.dumps(padded).encode("utf-8")

    monkeypatch.setattr(refresh_module, "fetch_bytes", fake_fetch)
    monkeypatch.setattr(refresh_module, "ATTACK_PINNED_SHA256",
                        hashlib.sha256(fake_fetch("")).hexdigest())
    result = refresh_module.refresh_all(session_factory, sources=["attack"],
                                        actor=user_id)
    assert result["sources"]["attack"]["status"] == "refreshed"
    assert refresh_module.ATTACK_PINNED_COMMIT in seen["url"]
    with session_factory() as db:
        row = db.get(ThreatIntelCache,
                     ("attack", refresh_module.ATTACK_PINNED_COMMIT))
        assert row is not None
        assert row.payload["techniques"]["T1055.011"]["name"] == \
            "Extra Window Memory Injection"
        assert row.payload["mitigations"]["attack-pattern--1"] == \
            ["Process Injection Prevention"]
        assert row.payload["objects"] == 20001


def test_verify_attack_pin_mismatch(factory, monkeypatch):
    session_factory, user_id = factory
    with session_factory() as db:
        db.add(ThreatIntelCache(
            source="attack", key=refresh_module.ATTACK_PINNED_COMMIT,
            payload=dict(ATTACK_INDEX), fetched_at=time.time(),
            source_version=refresh_module.ATTACK_PINNED_COMMIT,
            sha256="0" * 64))  # wrong sha on purpose
        db.commit()
    monkeypatch.setattr(refresh_module, "fetch_bytes",
                        lambda url, **kwargs: b"not the real bundle")
    verdict = refresh_module.verify_attack_pin(session_factory)
    assert verdict["match"] is False
    assert verdict["stored_sha256"] == "0" * 64
    assert verdict["fetched_sha256"] != "0" * 64


def test_collect_cve_ids_skips_non_cve(factory):
    session_factory, user_id = factory
    with session_factory() as db:
        db.add(AdvisoryCache(advisory_id="GHSA-8q59-q68h-6hv4", ecosystem="PyPI",
                             package="x", version="1.0", payload={}))
        db.add(AdvisoryCache(advisory_id=CVE, ecosystem="PyPI",
                             package="log4j", version="2.14.0", payload={}))
        db.commit()
        assert refresh_module.collect_cve_ids(db) == [CVE]


# ---------------------------------------------------------------- routes

def test_route_by_cve_known(client):
    http, session_factory, _ = client
    seed_cache(session_factory)
    response = http.get(f"/api/v4/threat-intel/{CVE}")
    assert response.status_code == 200
    body = response.json()
    assert body["cve_id"] == CVE
    assert body["kev"]["status"] == "known" and body["kev"]["kev_listed"] is True
    assert body["kev"]["known_ransomware_campaign_use"] == "Known"
    assert body["epss"]["status"] == "known" and body["epss"]["epss"] == 0.99999
    assert body["epss"]["model_version"] == "v2026.06.15"
    assert body["nvd"]["status"] == "known" and body["nvd"]["cvss"]["base_score"] == 10.0
    assert body["cve_org"]["status"] == "known" and body["cve_org"]["state"] == "PUBLISHED"
    assert body["attack"]["status"] == "unknown"  # no technique named
    assert body["kev"]["freshness"] == "fresh"
    assert "combined_score" not in json.dumps(body)
    assert "risk_score" not in json.dumps(body)


def test_route_by_cve_with_technique(client):
    http, session_factory, _ = client
    seed_cache(session_factory)
    response = http.get(f"/api/v4/threat-intel/{CVE}?technique=T1055.011")
    assert response.status_code == 200
    attack = response.json()["attack"]
    assert attack["status"] == "known"
    technique = attack["techniques"][0]
    assert technique["id"] == "T1055.011"
    assert technique["name"] == "Extra Window Memory Injection"
    assert technique["mitigations"] == ["Process Injection Prevention"]


def test_route_unknown_cve_is_unknown_not_404(client):
    http, session_factory, _ = client
    seed_cache(session_factory)
    response = http.get(f"/api/v4/threat-intel/{OTHER_CVE}")
    assert response.status_code == 200
    body = response.json()
    assert body["cve_id"] == OTHER_CVE
    assert body["kev"]["status"] == "unknown"
    assert body["kev"]["kev_listed"] is False
    assert body["epss"]["status"] == "unknown"
    assert body["nvd"]["status"] == "unknown"
    assert body["cve_org"]["status"] == "unknown"
    assert body["attack"]["status"] == "unknown"


def test_route_malformed_cve_is_422(client):
    http, session_factory, _ = client
    assert http.get("/api/v4/threat-intel/CVE-99").status_code == 422
    assert http.get("/api/v4/threat-intel/not-a-cve").status_code == 422
    assert http.get(f"/api/v4/threat-intel/{CVE}?technique=NOT-A-TECHNIQUE").status_code == 422


def test_route_stale_rows_are_served_marked_stale(client):
    http, session_factory, _ = client
    seed_cache(session_factory, stale_days=30)
    body = http.get(f"/api/v4/threat-intel/{CVE}").json()
    assert body["kev"]["status"] == "known"  # last-good still served
    assert body["kev"]["freshness"] == "stale"  # but never presented clean
    assert body["epss"]["freshness"] == "stale"


def test_route_by_advisory_resolves_alias(client):
    http, session_factory, _ = client
    seed_cache(session_factory)
    with session_factory() as db:
        db.add(AdvisoryCache(advisory_id="GHSA-8q59-q68h-6hv4", ecosystem="PyPI",
                             package="x", version="1.0",
                             payload={"aliases": [CVE]}))
        db.commit()
    response = http.get("/api/v4/threat-intel/advisories/GHSA-8q59-q68h-6hv4")
    assert response.status_code == 200
    body = response.json()
    assert body["advisory_id"] == "GHSA-8q59-q68h-6hv4"
    assert body["resolved_cve_id"] == CVE
    assert body["kev"]["kev_listed"] is True


def test_route_by_advisory_not_found_and_no_cve(client):
    http, session_factory, _ = client
    seed_cache(session_factory)
    assert http.get("/api/v4/threat-intel/advisories/GHSA-nope-nope-nope").status_code == 404
    with session_factory() as db:
        db.add(AdvisoryCache(advisory_id="GHSA-no-cve-alias", ecosystem="PyPI",
                             package="x", version="1.0", payload={"aliases": []}))
        db.commit()
    response = http.get("/api/v4/threat-intel/advisories/GHSA-no-cve-alias")
    assert response.status_code == 200
    body = response.json()
    assert body["cve_id"] is None
    assert body["resolved_cve_id"] is None
    assert body["kev"]["status"] == "unknown"


def test_route_status(client):
    http, session_factory, _ = client
    seed_cache(session_factory)
    body = http.get("/api/v4/threat-intel/status").json()
    assert body["sources"]["kev"]["rows"] == 1
    assert body["sources"]["kev"]["source_version"] == "2026.12.04"
    assert body["sources"]["kev"]["freshness"] == "fresh"
    assert body["sources"]["epss"]["rows"] == 2
    assert body["sources"]["attack"]["source_version"] == \
        refresh_module.ATTACK_PINNED_COMMIT
    assert body["attack_pin"] == refresh_module.ATTACK_PINNED_COMMIT
    assert "5 requests / 30 s" in body["nvd_rate"]


def test_status_requires_configured_attack_pin(client, monkeypatch):
    http, session_factory, _ = client
    seed_cache(session_factory)
    monkeypatch.setenv("CSX_TI_ATTACK_PIN", "1" * 40)
    body = http.get("/api/v4/threat-intel/status").json()
    assert body["sources"]["attack"]["rows"] == 1
    assert body["sources"]["attack"]["freshness"] == "unknown"
    assert body["sources"]["attack"]["source_version"] is None


def test_route_status_empty_cache(client):
    http, session_factory, _ = client
    body = http.get("/api/v4/threat-intel/status").json()
    for source in refresh_module.SOURCES:
        assert body["sources"][source]["rows"] == 0
        assert body["sources"][source]["freshness"] == "unknown"


def test_route_refresh_queues_job(client):
    http, session_factory, user_id = client
    response = http.post("/api/v4/threat-intel/refresh",
                         json={"sources": ["kev"], "cve_ids": [CVE]})
    assert response.status_code == 202
    body = response.json()
    assert body["kind"] == "threat_intel_refresh"
    assert body["status"] == "queued"
    assert len(body["kind"]) <= 20  # jobs.kind is String(20)
    assert http.post("/api/v4/threat-intel/refresh",
                     json={"sources": ["epss"]}).status_code == 409
    with session_factory() as db:
        job = db.get(Job, body["id"])
        assert job is not None
        assert job.params == {"sources": ["kev"], "cve_ids": [CVE]}
        assert job.created_by == user_id
        audit_row = db.scalars(select(Audit).where(
            Audit.action == "job.threat_intel_refresh.queued")).first()
        assert audit_row is not None


def test_route_refresh_rejects_unknown_source_and_bad_cve(client):
    http, session_factory, _ = client
    assert http.post("/api/v4/threat-intel/refresh",
                     json={"sources": ["nope"]}).status_code == 422
    assert http.post("/api/v4/threat-intel/refresh",
                     json={"cve_ids": ["CVE-99"]}).status_code == 422


def test_nvd_key_is_not_forwarded_on_redirect(monkeypatch):
    import io
    import urllib.request

    from backend.app.threat_intel import core

    def fake_open(request, *, timeout):
        assert request.get_header("Apikey") == "control-key"
        redirected = core._FeedRedirects().redirect_request(
            request, None, 302, "", {}, "https://services.nvd.nist.gov/rest/json/cves/2.0")
        assert redirected.get_header("Apikey") is None
        return io.BytesIO(b"ok")

    monkeypatch.setattr(core, "open_feed", fake_open)
    assert core.fetch_bytes("https://services.nvd.nist.gov", headers={"apiKey": "control-key"}) == b"ok"


def test_refresh_enforces_request_bounds(client):
    http, _, _ = client
    response = http.post("/api/v4/threat-intel/refresh",
                         json={"cve_ids": [CVE] * (refresh_module.MAX_CVES + 1)})
    assert response.status_code == 422
    response = http.get(f"/api/v4/threat-intel/{CVE}",
                        params=[("technique", "T1055")] * 33)
    assert response.status_code == 422


def test_refresh_limits_discovered_cves_and_deduplicates_sources(factory, monkeypatch):
    session_factory, actor = factory
    with session_factory() as db:
        for number in range(1000, 1030):
            db.add(AdvisoryCache(advisory_id=f"CVE-2026-{number}",
                                 ecosystem="PyPI", package="test", version="1", payload={}))
        db.commit()
    calls = []
    monkeypatch.setattr(refresh_module.cve_records, "cve_org_record", calls.append)
    result = refresh_module.refresh_all(
        session_factory, sources=["cve_org", "cve_org"], cve_ids=[CVE], actor=actor)
    assert calls[0] == CVE
    assert len(calls) == result["cve_count"] == refresh_module.MAX_CVES
    assert result["cve_limit_reached"] is True


def test_worker_cancellation_discards_in_flight_record(workspace, monkeypatch):
    from backend.app.worker import Worker

    http, app, settings = workspace
    session_factory = app.state.session_factory
    assert http.get("/api/v4/threat-intel/status").status_code == 401
    sign_in(http)
    response = http.post("/api/v4/threat-intel/refresh",
                         json={"sources": ["cve_org"], "cve_ids": [CVE]})
    assert response.status_code == 202
    job_id = response.json()["id"]

    def fetch(cve):
        with session_factory() as db:
            job = db.get(Job, job_id)
            job.cancel_requested = True
            db.commit()
        return CVE_ORG_RECORD

    monkeypatch.setattr(refresh_module.cve_records, "cve_org_record", fetch)
    assert Worker(session_factory, settings).run_once()
    with session_factory() as db:
        assert db.get(Job, job_id).status == "cancelled"
        assert db.get(ThreatIntelCache, ("cve_org", CVE)) is None


def test_epss_retains_score_provenance_after_newer_catalog(client, monkeypatch):
    http, session_factory, actor = client
    bulk = {"model_version": "original", "score_date": "2026-12-05",
            "rows": 1, "gz_bytes": 100, "sha256": "a" * 64,
            "fetched_at": "2026-12-05", "scores": {CVE: {"epss": 0.7, "percentile": 0.9}}}
    monkeypatch.setattr(refresh_module.epss, "fetch_bulk", lambda: bulk)
    refresh_module.refresh_all(session_factory, sources=["epss"], cve_ids=[CVE], actor=actor)
    bulk.update(model_version="replacement", score_date="2026-12-06",
                sha256="b" * 64, scores={})
    refresh_module.refresh_all(session_factory, sources=["epss"], cve_ids=[CVE], actor=actor)
    response = http.get(f"/api/v4/threat-intel/{CVE}").json()["epss"]
    assert (response["epss"], response["model_version"], response["score_date"]) == (
        0.7, "original", "2026-12-05")


def test_attack_rejects_changed_default_bundle(factory, monkeypatch):
    session_factory, actor = factory
    seed_cache(session_factory)
    monkeypatch.setattr(refresh_module, "fetch_bytes", lambda *a, **kw: b"changed")
    result = refresh_module.refresh_all(session_factory, sources=["attack"], actor=actor)
    assert result["sources"]["attack"]["status"] == "failed"
    with session_factory() as db:
        row = db.get(ThreatIntelCache, ("attack", refresh_module.ATTACK_PINNED_COMMIT))
        assert row.sha256 == refresh_module.ATTACK_PINNED_SHA256
        assert row.payload == ATTACK_INDEX


# ---------------------------------------------------------------- live

@pytest.mark.live
def test_live_reachability_all_sources():
    results = reachability.check_all(timeout=30)
    assert set(results) == set(refresh_module.SOURCES)
    for source, outcome in results.items():
        assert set(outcome) == {"source", "reachable", "status", "seconds",
                                "method", "error", "attempts"}, source
        assert outcome["reachable"] is True, f"{source}: {outcome}"


@pytest.mark.live
def test_live_refresh_kev_epss_nvd(factory):
    session_factory, user_id = factory
    with session_factory() as db:
        db.add(AdvisoryCache(advisory_id=CVE, ecosystem="PyPI",
                             package="log4j", version="2.14.0", payload={}))
        db.commit()
    result = refresh_module.refresh_all(
        session_factory, sources=["kev", "epss", "nvd"], actor=user_id)
    assert result["sources"]["kev"]["status"] == "refreshed"
    assert result["sources"]["kev"]["stored"] == 1
    assert result["sources"]["epss"]["status"] == "refreshed"
    assert result["sources"]["epss"]["stored"] >= 2  # bulk row + per-CVE row
    assert result["sources"]["nvd"]["status"] == "refreshed"
    assert result["sources"]["nvd"]["stored"] == 1
    with session_factory() as db:
        kev_row = db.get(ThreatIntelCache, ("kev", "catalog"))
        assert CVE in kev_row.payload["entries"]
        epss_row = db.get(ThreatIntelCache, ("epss", CVE))
        assert 0.0 <= epss_row.payload["epss"] <= 1.0
        assert epss_row.payload["score_date"]
        nvd_row = db.get(ThreatIntelCache, ("nvd", CVE))
        assert nvd_row.payload["cvss"]["base_score"] == 10.0


@pytest.mark.live
def test_live_refresh_attack_and_verify_pin(factory):
    session_factory, user_id = factory
    result = refresh_module.refresh_all(session_factory, sources=["attack"],
                                        actor=user_id)
    assert result["sources"]["attack"]["status"] == "refreshed"
    assert result["sources"]["attack"]["source_version"] == \
        refresh_module.ATTACK_PINNED_COMMIT
    assert result["sources"]["attack"]["sha256"] == \
        refresh_module.ATTACK_PINNED_SHA256
    with session_factory() as db:
        row = db.get(ThreatIntelCache,
                     ("attack", refresh_module.ATTACK_PINNED_COMMIT))
        assert "T1055.011" in row.payload["techniques"]
        assert row.payload["objects"] == refresh_module.ATTACK_PINNED_OBJECTS
    verdict = refresh_module.verify_attack_pin(session_factory)
    assert verdict["match"] is True
    assert verdict["fetched_sha256"] == refresh_module.ATTACK_PINNED_SHA256


def test_feed_redirects_allow_only_published_epss_relocation():
    from urllib.request import Request
    from backend.app.threat_intel import core, epss

    policy = core._FeedRedirects()
    request = Request(epss.EPSS_BULK_URL)
    relocated = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
    assert policy.redirect_request(request, None, 301, "", {}, relocated).full_url == relocated
    with pytest.raises(core.FetchError, match="cross-origin redirect"):
        policy.redirect_request(request, None, 301, "", {}, "https://www.cisa.gov/data")
    with pytest.raises(core.FetchError, match="not authorized"):
        policy.redirect_request(request, None, 301, "", {}, "https://example.invalid/data")


def test_epss_enforces_size_before_csv_parsing(monkeypatch):
    import gzip
    from backend.app.threat_intel import core, epss

    monkeypatch.setattr(epss, "MAX_DECOMPRESSED_BYTES", 32)
    monkeypatch.setattr(epss, "fetch_bytes", lambda *_args, **_kwargs: gzip.compress(b"x" * 33))
    with pytest.raises(core.SchemaError, match="decompressed size cap"):
        epss.fetch_bulk()
