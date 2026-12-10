"""P8 groups B + C: invalidation / preservation (design §4, §5) and
jobs / audit / history (design §6.4, §7).

Group B is pure-plan; group C runs run_p8_requalification against
a disposable SQLite database built from the app's own models
(create_all), with a real user + job row.
"""
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.requalification import (
    current_results, frozen_inputs_sha256, requalify, run_p8_requalification)
from backend.validation import manifests


def _manifest(record, kind, deps, verdict=None):
    manifest = manifests.build_manifest(
        record, kind,
        dependencies={dep_id: {"sha256": sha}
                      for dep_id, sha in deps.items()})
    if verdict is not None:
        manifest["verdict"] = verdict
    return manifest


def _change(dep_id, family, change="changed"):
    return {"dependency_id": dep_id, "family": family, "change": change,
            "before_sha256": "a" * 64, "after_sha256": "b" * 64}


def _hashes(manifest_list, overrides=None):
    hashes = {}
    for manifest in manifest_list:
        for dep_id, facts in manifest["dependencies"].items():
            hashes[dep_id] = facts["sha256"]
    hashes.update(overrides or {})
    return hashes


F1 = _manifest("finding-1", "exposure_finding",
               {"edge:e-aff1": "a" * 64, "edge:e-con1": "a" * 64,
                "edge:e-scan1": "a" * 64, "advisory:GHSA-1": "a" * 64},
               verdict="exposed")
F2 = _manifest("finding-2", "exposure_finding",
               {"edge:e-aff2": "a" * 64, "edge:e-con2": "a" * 64,
                "edge:e-scan2": "a" * 64, "advisory:GHSA-2": "a" * 64},
               verdict="exposed")


# ---------------------------------------------------------------- group B

def test_m2_invalidates_only_the_finding_whose_chain_changed():
    plan = requalify([_change("edge:e-con1", "S2")], [F1, F2],
                     _hashes([F1, F2], {"edge:e-con1": "b" * 64}))
    assert plan["decision"] == "incremental"
    assert plan["affected"] == ["finding-1"]
    assert plan["preserved"] == ["finding-2"]
    assert plan["reruns"] == [{"record": "finding-1",
                               "record_kind": "exposure_finding",
                               "action": "recorrelate",
                               "triggers": ["M2"]}]


def test_m3_fixed_version_invalidates_only_that_advisory():
    plan = requalify([_change("advisory:GHSA-1", "S3")], [F1, F2],
                     _hashes([F1, F2], {"advisory:GHSA-1": "b" * 64}))
    assert plan["affected"] == ["finding-1"]
    assert plan["preserved"] == ["finding-2"]
    assert plan["reruns"][0]["triggers"] == ["M3"]


def test_m4_ti_drift_re_runs_but_never_withdraws_existence():
    # Ruling 4: TI drift invalidates enrichment only, not finding
    # existence. The finding is re-run (its annotation refreshes)
    # and the re-run still finds it exposed.
    from backend.app.exposure import correlate_exposure
    from backend.app.requalification import execute_rerun
    ti_manifest = _manifest("finding-1", "exposure_finding",
                            {"edge:e-aff1": "a" * 64,
                             "ti:epss:GHSA-1": "a" * 64}, verdict="exposed")
    plan = requalify([_change("ti:epss:GHSA-1", "S4")], [ti_manifest],
                     _hashes([ti_manifest], {"ti:epss:GHSA-1": "b" * 64}))
    assert plan["affected"] == ["finding-1"]
    assert plan["reruns"][0]["action"] == "recorrelate"
    assert plan["reruns"][0]["triggers"] == ["M4"]
    graph = {"schema_version": 7, "scope": "saved_inventory_evidence",
             "nodes": [
                 {"id": "GHSA-1", "type": "ADVISORY",
                  "attributes": {"severity": "high", "fixed_version": "2.0"}},
                 {"id": "comp-1", "type": "COMPONENT",
                  "attributes": {"name": "x", "version": "1.0",
                                 "ecosystem": "PyPI", "purl": "pkg:pypi/x@1.0"}},
                 {"id": "scan-1", "type": "SBOM_SCAN"},
                 {"id": "rel-1", "type": "RESOURCE", "kind": "release_artifact",
                  "label": "app"}],
             "edges": [
                 {"id": "e-aff1", "type": "AFFECTS", "status": "active",
                  "source": {"type": "ADVISORY", "id": "GHSA-1"},
                  "target": {"type": "COMPONENT", "id": "comp-1"},
                  "provenance": {"classification": "derived_fact",
                                 "evidence_id": "scan-1"}},
                 {"id": "e-con1", "type": "CONTAINS", "status": "active",
                  "source": {"type": "SBOM_SCAN", "id": "scan-1"},
                  "target": {"type": "COMPONENT", "id": "comp-1"},
                  "provenance": {"classification": "observed",
                                 "evidence_id": "scan-1"}},
                 {"id": "e-scan1", "type": "HAS_SCAN", "status": "active",
                  "source": {"type": "RESOURCE", "id": "rel-1"},
                  "target": {"type": "SBOM_SCAN", "id": "scan-1"},
                  "provenance": {"classification": "observed",
                                 "evidence_id": "scan-1"}}]}
    outcome = execute_rerun("recorrelate", inputs={
        "graph_response": graph,
        "finding_identity": ("GHSA-1", "comp-1", "scan-1", "rel-1")})
    assert outcome["verdict"] == "exposed"


def test_m9_deletion_invalidates_every_result_citing_the_evidence():
    m1 = _manifest("finding-1", "exposure_finding",
                   {"edge:e1": "a" * 64, "record:run-1": "a" * 64})
    m2 = _manifest("analysis-1", "analysis_verdict",
                   {"contract:c1": "a" * 64, "record:run-1": "a" * 64})
    m3 = _manifest("finding-2", "exposure_finding",
                   {"edge:e2": "a" * 64})
    plan = requalify([_change("record:run-1", "S5", change="removed")],
                     [m1, m2, m3],
                     _hashes([m1, m2, m3], {"record:run-1": "deleted"}))
    assert plan["affected"] == ["analysis-1", "finding-1"]
    assert plan["preserved"] == ["finding-2"]
    assert plan["triggers"] == ["M9"]


def test_m5_fingerprint_trip_forces_formal_requalification():
    # T1: a pinned declaration changed, so the extended fingerprint
    # changed. The formal property's manifest names the fingerprint
    # as a dependency (design §3) -- that is how the trip reaches
    # it. The re-run is the full crosscheck suite (M5).
    prop = _manifest("prop-1", "formal_property",
                     {"file:validation/recovery_properties.py": "a" * 64,
                      "file:validation/external_recovery_model.py": "a" * 64,
                      "engine:refinement_fingerprint": "a" * 64})
    plan = requalify(
        [_change("engine:refinement_fingerprint", "S6")], [prop],
        _hashes([prop], {"engine:refinement_fingerprint": "b" * 64}))
    assert plan["affected"] == ["prop-1"]
    assert plan["reruns"][0]["action"] == "recrosscheck"
    assert "M5" in plan["reruns"][0]["triggers"]


def test_engine_commit_advance_is_a_full_rerun_not_incremental():
    plan = requalify([_change("engine:engine_commit", "S6")], [F1],
                     _hashes([F1]))
    assert plan["decision"] == "full_rerun"
    assert plan["reason"] == "engine_commit_advanced"


def test_index_bound_breach_aborts_to_full_rerun():
    plan = requalify([_change("edge:e-aff1", "S3")], [F1, F2],
                     _hashes([F1, F2]), bound=1)
    assert plan["decision"] == "full_rerun"
    assert plan["reason"] == "index_bound_exceeded"


def test_unpreservable_result_is_re_run_not_preserved():
    # A result whose dependency cannot be checked at all (unknown)
    # is re-run, never preserved on the strength of not knowing.
    # F2 is affected by the change itself; F3 is untouched and
    # checkable, so it is the only preserved result.
    f3 = _manifest("finding-3", "exposure_finding",
                   {"edge:e-aff3": "a" * 64}, verdict="exposed")
    plan = requalify([_change("edge:e-aff2", "S3")], [F1, F2, f3],
                     _hashes([F2, f3]))  # F1's hashes unreadable
    assert plan["affected"] == ["finding-1", "finding-2"]
    assert plan["preserved"] == ["finding-3"]


def test_stale_result_never_appears_in_a_current_count():
    results = [{"id": "finding-1"}, {"id": "finding-2"}, {"id": "finding-3"}]
    rows = [
        {"result_id": "finding-1", "state_after": "stale", "created_at": 1},
        {"result_id": "finding-1", "state_after": "requalified", "created_at": 2},
        {"result_id": "finding-2", "state_after": "stale", "created_at": 3},
        {"result_id": "finding-3", "state_after": "withdrawn", "created_at": 4},
    ]
    assert [r["id"] for r in current_results(results, rows)] == ["finding-1"]


def test_dependent_result_is_affected_by_closure():
    # A monitor verdict whose manifest lists the certificate record
    # is affected when the certificate is affected, even though no
    # changed dependency id is in its own manifest.
    cert = _manifest("cert-1", "policy_certificate",
                     {"contract:c1": "a" * 64})
    monitor = _manifest("monitor-1", "monitor_verdict",
                        {"record:cert-1": "a" * 64})
    plan = requalify([_change("contract:c1", "S5")], [cert, monitor],
                     _hashes([cert, monitor], {"contract:c1": "b" * 64}))
    assert plan["affected"] == ["cert-1", "monitor-1"]


# ---------------------------------------------------------------- group C

@pytest.fixture()
def p8db(tmp_path):
    from backend.app import gaps_notify  # noqa: F401 -- registers models
    from backend.app.database import Base, Job, User
    engine = create_engine(f"sqlite:///{tmp_path}/p8.db")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        user = User(email="owner@example.test", name="Owner",
                    password_hash="x")
        db.add(user)
        db.commit()
        job = Job(kind="p8_requalification", params={}, created_by=user.id)
        db.add(job)
        db.commit()
        yield factory, user.id, job.id


def _params(change_set, manifest_list, **extra):
    params = {"change_set": change_set, "manifests": manifest_list,
              "inputs_sha256": frozen_inputs_sha256(change_set, manifest_list),
              "trigger": "M3"}
    params.update(extra)
    return params


def test_p8_job_records_one_run_row_per_result(p8db):
    # Hold 21 / migration 0025: one run row per result — no pre-loop
    # pending row. A stale row carries the fresh manifest (§7.1) when
    # its dependencies are readable, so the manifest is present here.
    factory, user_id, job_id = p8db
    m1 = _manifest("monitor-1", "monitor_verdict",
                   {"record:cert-1": "a" * 64}, verdict="stale")
    m2 = _manifest("monitor-2", "monitor_verdict",
                   {"record:cert-2": "a" * 64}, verdict="stale")
    change_set = [_change("record:cert-1", "S5"),
                  _change("record:cert-2", "S5")]
    outcome = run_p8_requalification(
        factory, user_id, _params(change_set, [m1, m2]), job_id=job_id,
        fetch_hashes=lambda factory, manifests_: {
            dep_id: facts["sha256"]
            for m in manifests_ for dep_id, facts in m["dependencies"].items()})
    assert outcome["decision"] == "incremental"
    assert len(outcome["rows"]) == 2
    assert {row["result_id"] for row in outcome["rows"]} == {"monitor-1", "monitor-2"}
    assert all(row["re_run_output"]["manifest"] is not None
               for row in outcome["rows"])
    from backend.app.database import Audit, P8RequalificationRun
    with factory() as db:
        rows = db.query(Audit).all()
        actions = [row.action for row in rows]
        assert "p8.requalification.started" in actions
        # Two distinct stale events per result share the action
        # name: the mark-stale audit (details carry "triggers")
        # and the completion audit for a deferred monitor verdict
        # (details carry "verdict_changed", state_after == "stale").
        mark_stale = [r for r in rows if r.action == "p8.result.stale"
                      and "triggers" in (r.details or {})]
        deferred = [r for r in rows if r.action == "p8.result.stale"
                    and "verdict_changed" in (r.details or {})]
        assert len(mark_stale) == 2
        assert len(deferred) == 2
        assert "p8.requalification.completed" in actions
        assert db.query(P8RequalificationRun).count() == 2


def test_p8_job_frozen_input_tamper_fails_unknown(p8db):
    factory, user_id, job_id = p8db
    m1 = _manifest("monitor-1", "monitor_verdict",
                   {"record:cert-1": "a" * 64})
    params = _params([_change("record:cert-1", "S5")], [m1])
    params["inputs_sha256"] = "0" * 64  # tampered after queueing
    with pytest.raises(RuntimeError, match="frozen inputs changed"):
        run_p8_requalification(factory, user_id, params, job_id=job_id)
    from backend.app.database import Audit
    with factory() as db:
        assert any(row.action == "p8.requalification.blocked"
                   for row in db.query(Audit).all())


def test_p8_job_never_queues_another_p8_job(p8db):
    factory, user_id, job_id = p8db
    m1 = _manifest("analysis-1", "analysis_verdict",
                   {"contract:c1": "a" * 64})
    outcome = run_p8_requalification(
        factory, user_id,
        _params([_change("contract:c1", "S5")], [m1]), job_id=job_id,
        fetch_hashes=lambda factory, manifests_: {
            dep_id: facts["sha256"]
            for m in manifests_ for dep_id, facts in m["dependencies"].items()})
    assert outcome["decision"] == "incremental"
    from backend.app.database import Job
    with factory() as db:
        assert db.query(Job).filter(Job.kind == "p8_requalification").count() == 1
        assert db.query(Job).filter(Job.kind == "reassessment").count() == 0


def test_p8_job_withdraws_when_inputs_are_gone(p8db):
    factory, user_id, job_id = p8db
    m1 = _manifest("finding-1", "exposure_finding",
                   {"edge:e1": "a" * 64, "inventory:inv-1": "a" * 64},
                   verdict="exposed")
    outcome = run_p8_requalification(
        factory, user_id,
        _params([_change("edge:e1", "S3")], [m1]), job_id=job_id,
        fetch_hashes=lambda factory, manifests_: {
            "edge:e1": "deleted", "inventory:inv-1": "a" * 64})
    assert outcome["decision"] == "incremental"
    assert outcome["rows"][0]["state_after"] == "withdrawn"
    assert outcome["rows"][0]["re_run_output"]["manifest"] is None
    from backend.app.database import Audit
    with factory() as db:
        assert any(row.action == "p8.result.withdrawn"
                   for row in db.query(Audit).all())



def test_invalid_certificate_replay_does_not_become_valid():
    from backend.app.requalification import execute_rerun

    result = execute_rerun("replay_certificate", inputs={
        "certificate": {}, "snapshot": {}, "contract": {}, "bounds": {},
    })
    assert result["output"]["valid"] is False
    assert result["verdict"] != "certificate_valid"


def test_failed_preservation_invalidates_dependents():
    from backend.app.requalification import requalify
    from backend.validation.manifests import build_manifest

    dependency = build_manifest("upstream", "analysis_verdict", dependencies={
        "contract:one": {"sha256": "a" * 64},
    })
    child = build_manifest("child", "analysis_verdict", dependencies={
        "record:upstream": {"sha256": "b" * 64},
    })
    changes = [{"dependency_id": "contract:other", "family": "S2", "change": "modified"}]
    result = requalify(changes, [dependency, child], {"record:upstream": "b" * 64})
    assert result["affected"] == ["child", "upstream"]
    assert result["preserved"] == []
