"""P5 proposals table (migration 0028, Addendum 366).

Covers, in order: the worked example reproduces (design §3.4);
the proposal writer's status mapping (design §2.3); the list and
single-proposal endpoints with owner scoping (D4, design §2.6);
the poll route carrying ``proposal_id``; no apply endpoint; the
followed-hop title rename (Addendum 366 §iii); the upgrade
admission rule, including the no-fixed_version clarification;
and migration 0028 itself (create + ORM match + downgrade).

The worked-example inputs are the design's own verified inputs
(``verify-worked-example.py``): the real correlator on the
schema-7 P7 graph, the same plan set, the same four controls.
Stage 1 only throughout — the fixture is a graph projection, not
an inventory snapshot, so no real engine re-verification is
possible here; that is the implementation's job on the Mac.
"""

import json
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from fastapi.testclient import TestClient
from sqlalchemy import delete, inspect, select, text

from backend.app.database import (
    Base,
    Inventory,
    Job,
    Proposal,
    User,
    make_database,
    migrate_database,
)
from backend.app.exposure import correlate_exposure
from backend.app.policy_synthesis import mapping_table_fingerprint, synthesize
from backend.app.worker import (
    _policy_synthesis_completion_message,
    _policy_synthesis_mapping_controls,
    _rejected_by_required_operations,
    persist_proposal,
    upgrade_target_admissible,
)
from backend.tests.gate_helpers import add_collaborator, login_as, sign_in, workspace  # noqa: F401
from backend.tests.test_evidence_review_migration import _database, _upgrade

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "p5-graph-response.schema7.json"

RELEASE = "local://release_artifact/release-artifact-1"
COMPONENT = "pkg:pypi/pyyaml@5.3.1"
INSTANCE = "local://ec2_instance/i-web"


def _worked_example_inputs():
    """The design's worked-example inputs (§3.4): the real
    correlator on the schema-7 P7 graph, one plan set, four
    controls (the two mapping-table controls the worker builds
    today, the proposed upgrade control, a landed-style atom
    control)."""
    graph = json.loads(FIXTURE.read_text(encoding="utf-8"))
    findings = correlate_exposure(graph)
    plan_sets = [{
        "resource_id": INSTANCE,
        "contract_id": "contract-1",
        "baseline_verdict": "holds_within_bounds",
        "bounds": {"attack_depth": 3, "recovery_depth": 3,
                   "max_states": 4096, "timeout_seconds": 10},
        "plans": [{"backup_id": "backup-1", "atoms": [
            {"id": "point", "kind": "recovery_point", "resource_id": RELEASE},
            {"id": "key", "kind": "key", "resource_id": "key-1"},
            {"id": "auth", "kind": "recovery_authority", "resource_id": INSTANCE},
            {"id": "assoc", "kind": "association", "resource_id": INSTANCE},
            {"id": "dest", "kind": "destination", "resource_id": "dest-1"},
            {"id": "val", "kind": "validation_contract", "resource_id": "contract-1"},
        ]}],
        "validation_actions": ["kms:Decrypt"],
    }]
    controls = [
        {"id": f"remove-component:{COMPONENT}@{RELEASE}", "kind": "remove_component",
         "provenance": "mapping_table", "title": f"Remove {COMPONENT} from {RELEASE}",
         "edge_ids": ["e4"], "denies_actions": [], "falsifies_atoms": [], "cost": None},
        {"id": f"remove-component:{INSTANCE}@{RELEASE}", "kind": "undeploy",
         "provenance": "mapping_table", "title": f"Remove {INSTANCE} content from {RELEASE}",
         "edge_ids": ["e1"], "denies_actions": [], "falsifies_atoms": [], "cost": None},
        {"id": "upgrade-component:pkg:pypi/pyyaml@5.3.1->6.0", "kind": "upgrade_component",
         "release_id": RELEASE, "target_version": "6.0",
         "provenance": "mapping_table", "title": "Upgrade pyyaml 5.3.1 to 6.0",
         "edge_ids": ["e2", "e3"], "denies_actions": [], "falsifies_atoms": [], "cost": None},
        {"id": "protect-key:key-1", "kind": "permissions_boundary_deny",
         "provenance": "landed", "title": "Protect key-1",
         "edge_ids": [],
         "denies_actions": [{"action": "kms:DisableKey", "principal_arn": None, "resource_arn": None}],
         "falsifies_atoms": [], "cost": 1},
    ]
    return graph, findings, plan_sets, controls


def _run_worked_example():
    graph, findings, plan_sets, controls = _worked_example_inputs()
    result = synthesize(
        graph, findings, plan_sets, controls,
        trusted_principals={"arn:aws:iam::123456789012:user/deployer"},
        deadline_seconds=10, solver_timeout_ms=5000, reverify=None)
    return findings, result


def _seed_owner_job(app, user_id):
    """A minimal owner + inventory + policy-synthesis Job, so the
    writer's FKs resolve. The writer reads only the Job's id and
    created_by and the params' inventory/contract ids."""
    factory = app.state.session_factory
    with factory() as db:
        if db.get(User, user_id) is None:
            db.add(User(id=user_id, email="owner@example.test", name="Owner",
                        password_hash="not-a-real-hash"))
            # Flush the user first: the FKs here are plain id columns
            # (no relationships), so a single flush of a new User +
            # a new Inventory referencing it emits the child insert
            # first and trips the FK.
            db.flush()
        inventory_id = "inventory-p5-proposals"
        if db.get(Inventory, inventory_id) is None:
            db.add(Inventory(id=inventory_id, name="P5 proposals", account_id="000000000001",
                             regions=["us-east-1"], source="test", payload={},
                             created_by=user_id))
            db.flush()
        job = Job(kind="policy_synthesis", status="running",
                  params={"inventory_id": inventory_id, "contract_ids": ["contract-1"]},
                  created_by=user_id)
        db.add(job)
        db.commit()
        return job.id, inventory_id


def _owner_id(app):
    with app.state.session_factory() as db:
        return db.scalar(select(User.id).where(User.email == "admin@example.test"))


def _holds_reverify(candidate, plan_sets):
    """A stub Stage 2 that holds for every contract. It tests the
    writer's mapping, not the engine — the engine leg is the
    integration test's. The verdict shape is exactly what the
    worker's real reverify returns per contract."""
    return {"contracts": {
        plan_set["contract_id"]: {
            "verdict": "holds_within_bounds", "witness": None,
            "unknown_reasons": [], "required_operations": "holds",
            "falsified_plans": []}
        for plan_set in plan_sets}}


# --- The worked example (design §3.4) ---------------------------------------


def test_worked_example_reproduces():
    findings, result = _run_worked_example()
    assert [f["id"][:12] for f in findings["findings"]] == ["96890b9f0ab0", "e235a05b574a"]
    assert result["status"] == "stage1_only"
    assert result["method"] == "proven_optimum"
    assert len(result["alternatives"]) == 5
    upgrade = next(alt for alt in result["alternatives"]
                   if alt["cut_ids"] == ["upgrade-component:pkg:pypi/pyyaml@5.3.1->6.0"])
    assert sorted(upgrade["findings_closed"]) == sorted(f["id"] for f in findings["findings"])
    assert len(upgrade["advisories_closed"]) == 2
    assert upgrade["touches"] == []
    assert upgrade["cost_total"] is None
    assert upgrade["cost_lower_bound"] is True
    assert upgrade["verification"] == "not re-verified"
    assert result["closest"]["cut_ids"] == upgrade["cut_ids"]
    assert result["closest"]["cuts"][0]["rescan_required"] is True
    assert result["closest"]["findings_closed"] == upgrade["findings_closed"]
    assert result["closest"]["cost_total"] is None
    # The landed atom control closes nothing alone.
    assert not any(alt["cut_ids"] == ["protect-key:key-1"]
                   for alt in result["alternatives"])


# --- The writer (design §2.2, §2.3) ------------------------------------------


def test_persist_proposal_stage1_only_is_draft(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    findings, result = _run_worked_example()
    job_id, inventory_id = _seed_owner_job(app, _owner_id(app))
    with app.state.session_factory() as db:
        job = db.get(Job, job_id)
        proposal_id = persist_proposal(db, job, job.params, result)
        db.commit()
        assert proposal_id is not None
        row = db.get(Proposal, proposal_id)
        assert row.job_id == job_id
        assert row.inventory_id == inventory_id
        assert row.contract_ids == ["contract-1"]
        assert row.graph_fingerprint == result["graph_fingerprint"]
        assert row.mapping_fingerprint == mapping_table_fingerprint()
        assert row.engine_commit is None
        assert row.status == "draft"
        assert row.verification == "not re-verified"
        assert row.verdicts == {}
        assert row.cut_ids == result["closest"]["cut_ids"]
        assert sorted(row.findings_closed) == sorted(f["id"] for f in findings["findings"])
        assert len(row.advisories_closed) == 2
        assert row.cost_total is None
        assert row.cost_is_lower_bound is True
        assert row.stale_reason is None
        assert row.rejection_reason is None
        assert row.supersedes_id is None
        assert row.superseded_by_id is None
        assert row.created_by == job.created_by


def test_persist_proposal_verified_records_verdicts(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    graph, findings, plan_sets, controls = _worked_example_inputs()
    result = synthesize(
        graph, findings, plan_sets, controls,
        trusted_principals={"arn:aws:iam::123456789012:user/deployer"},
        deadline_seconds=10, solver_timeout_ms=5000, reverify=_holds_reverify)
    assert result["status"] == "verified"
    assert result["closest"] is None
    job_id, _ = _seed_owner_job(app, _owner_id(app))
    with app.state.session_factory() as db:
        job = db.get(Job, job_id)
        proposal_id = persist_proposal(db, job, job.params, result)
        db.commit()
        row = db.get(Proposal, proposal_id)
        assert row.status == "verified"
        assert row.verification == "verified"
        assert row.verdicts["contract-1"]["verdict"] == "holds_within_bounds"
        assert row.verdicts["contract-1"]["required_operations"] == "holds"
        assert row.cut_ids == result["alternatives"][0]["cut_ids"]


def test_persist_proposal_stage2_rejected_closest_gets_no_row(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    job_id, _ = _seed_owner_job(app, _owner_id(app))
    rejected = {
        "status": "no_verified_proposal", "reason": "stage2_rejected_all",
        "graph_fingerprint": "a" * 64, "workspace": {},
        "closest": {"cut_ids": ["remove-component:x@y"], "findings_closed": ["f1"],
                    "advisories_closed": ["GHSA-1"], "cost_total": None,
                    "cost_lower_bound": True, "verification": "not re-verified"},
        "rejected": [{"candidate": {"cut_ids": ["remove-component:x@y"]},
                      "reason": "stage2_rejected", "witness": {"killing_set": ["kms:DisableKey"]},
                      "falsified_plans": ["backup-1"],
                      "contract_verdicts": {"contract-1": "violation_found"}}],
        "unknown_candidates": [], "not_attempted": [],
    }
    with app.state.session_factory() as db:
        job = db.get(Job, job_id)
        assert persist_proposal(db, job, job.params, rejected) is None
        db.commit()
        assert db.scalar(select(Proposal).where(Proposal.job_id == job_id)) is None


def test_persist_proposal_stage2_unknown_closest_is_unknown(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    job_id, _ = _seed_owner_job(app, _owner_id(app))
    unknown = {
        "status": "no_verified_proposal", "reason": "stage2_unknown_all",
        "graph_fingerprint": "b" * 64, "workspace": {},
        "closest": {"cut_ids": ["remove-component:x@y"], "findings_closed": ["f1"],
                    "advisories_closed": ["GHSA-1"], "cost_total": None,
                    "cost_lower_bound": True, "verification": "not re-verified"},
        "rejected": [],
        "unknown_candidates": [{"candidate": {"cut_ids": ["remove-component:x@y"]},
                                "unknown_reasons": ["solver timed out"]}],
        "not_attempted": [],
    }
    with app.state.session_factory() as db:
        job = db.get(Job, job_id)
        proposal_id = persist_proposal(db, job, job.params, unknown)
        db.commit()
        row = db.get(Proposal, proposal_id)
        assert row.status == "unknown"
        assert row.verification == "unknown"


def test_persist_proposal_unknown_result_gets_no_row(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    job_id, _ = _seed_owner_job(app, _owner_id(app))
    with app.state.session_factory() as db:
        job = db.get(Job, job_id)
        assert persist_proposal(db, job, job.params, {
            "status": "unknown", "reason": "solver timed out", "stage": "stage1",
            "graph_fingerprint": None, "workspace": {}, "closest": None,
            "alternatives": []}) is None
        db.commit()
        assert db.scalar(select(Proposal).where(Proposal.job_id == job_id)) is None


# --- The endpoints (design §2.6, D4) -----------------------------------------


def _seed_proposal_via_writer(app):
    findings, result = _run_worked_example()
    job_id, _ = _seed_owner_job(app, _owner_id(app))
    with app.state.session_factory() as db:
        job = db.get(Job, job_id)
        proposal_id = persist_proposal(db, job, job.params, result)
        db.commit()
        return job_id, proposal_id


def test_list_endpoint_filters_and_owner_scope(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    job_id, proposal_id = _seed_proposal_via_writer(app)
    listed = client.get("/api/v4/policy-synthesis/proposals")
    assert listed.status_code == 200, listed.text
    body = listed.json()
    assert [item["id"] for item in body["items"]] == [proposal_id]
    assert body["items"][0]["status"] == "draft"
    assert body["items"][0]["job_id"] == job_id
    assert body["items"][0]["cost_total"] is None
    assert body["items"][0]["cost_is_lower_bound"] is True
    assert body["has_more"] is False
    assert client.get("/api/v4/policy-synthesis/proposals",
                      params={"inventory_id": "inventory-p5-proposals"}).json()["items"]
    assert client.get("/api/v4/policy-synthesis/proposals",
                      params={"inventory_id": "no-such-inventory"}).json()["items"] == []
    assert client.get("/api/v4/policy-synthesis/proposals",
                      params={"status": "draft"}).json()["items"]
    assert client.get("/api/v4/policy-synthesis/proposals",
                      params={"status": "verified"}).json()["items"] == []
    assert client.get("/api/v4/policy-synthesis/proposals",
                      params={"contract_id": "contract-1"}).json()["items"]
    assert client.get("/api/v4/policy-synthesis/proposals",
                      params={"contract_id": "contract-2"}).json()["items"] == []
    # Another user sees none of it (owner-scoped, D4).
    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    assert client.get(f"/api/v4/policy-synthesis/proposals/{job_id}").status_code == 404
    assert client.get("/api/v4/policy-synthesis/proposals").json()["items"] == []
    assert client.get(
        f"/api/v4/policy-synthesis/proposals/by-id/{proposal_id}").status_code == 404


def test_single_proposal_endpoint_and_job_id_never_resolves(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    job_id, proposal_id = _seed_proposal_via_writer(app)
    got = client.get(f"/api/v4/policy-synthesis/proposals/by-id/{proposal_id}")
    assert got.status_code == 200, got.text
    assert got.json()["id"] == proposal_id
    assert got.json()["graph_fingerprint"]
    # A Job id must never resolve as a proposal id (design §2.6).
    assert client.get(
        f"/api/v4/policy-synthesis/proposals/by-id/{job_id}").status_code == 404
    assert client.get(
        "/api/v4/policy-synthesis/proposals/by-id/no-such-proposal").status_code == 404


def test_poll_route_carries_proposal_id(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    job_id, proposal_id = _seed_proposal_via_writer(app)
    polled = client.get(f"/api/v4/policy-synthesis/proposals/{job_id}")
    assert polled.status_code == 200, polled.text
    assert polled.json()["proposal_id"] == proposal_id
    other_job_id, _ = _seed_owner_job(app, _owner_id(app))
    polled = client.get(f"/api/v4/policy-synthesis/proposals/{other_job_id}")
    assert polled.status_code == 200, polled.text
    assert polled.json()["proposal_id"] is None


def test_no_apply_endpoint(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    job_id, proposal_id = _seed_proposal_via_writer(app)
    # No route in the app applies a proposal (Addendum 366: a
    # verified proposal is a verified draft, not an installed policy).
    assert not [route.path for route in app.routes
                if "policy-synthesis" in getattr(route, "path", "")
                and "apply" in route.path]
    # Neither plausible apply path is served: POST /proposals/apply
    # matches the GET poll route's path with the wrong method (405),
    # and the two-segment path falls through to static serving (405).
    # Either way there is no apply handler — the route table above is
    # the definitive check.
    assert client.post(
        f"/api/v4/policy-synthesis/proposals/{proposal_id}/apply",
        json={}).status_code in (404, 405)
    assert client.post(
        "/api/v4/policy-synthesis/proposals/apply", json={}).status_code in (404, 405)


def test_list_endpoint_requires_auth(workspace):
    client, app, settings, tmp_path = workspace
    with TestClient(app) as anonymous:
        assert anonymous.get("/api/v4/policy-synthesis/proposals").status_code == 401


# --- The rename and the upgrade admission rule --------------------------------


def test_mapping_controls_rename_followed_hop_to_undeploy():
    graph = json.loads(FIXTURE.read_text(encoding="utf-8"))
    findings = correlate_exposure(graph)
    controls = _policy_synthesis_mapping_controls(findings, graph)
    by_id = {control["id"]: control for control in controls}
    followed_hop = by_id[f"remove-component:{INSTANCE}@{RELEASE}"]
    assert followed_hop["edge_ids"] == ["e1"]
    assert followed_hop["title"] == f"Undeploy {RELEASE} from {INSTANCE}"
    scan = by_id[f"remove-component:{COMPONENT}@{RELEASE}"]
    assert scan["edge_ids"] == ["e4"]
    assert scan["title"] == f"Remove {COMPONENT} from {RELEASE}"


def test_upgrade_target_admissible():
    # The worked example's own values: 6.0 is at or above both
    # fixed versions (5.4 and 6.0).
    assert upgrade_target_admissible("5.4", "6.0") is None
    assert upgrade_target_admissible("6.0", "6.0") is None
    assert upgrade_target_admissible("6.0", "5.3") == "target_below_fixed_version"
    assert upgrade_target_admissible("2.28.0", "2.28.1") is None
    assert upgrade_target_admissible("2.28.1", "2.28.0") == "target_below_fixed_version"
    # Addendum 366 clarification: an advisory with no fixed_version
    # cannot be named by an upgrade control.
    assert upgrade_target_admissible(None, "6.0") == "no_fixed_version"
    assert upgrade_target_admissible("6.0", "6.0rc1") == "target_below_fixed_version"
    assert upgrade_target_admissible("6.0", "6.0.0") is None
    assert upgrade_target_admissible("6.0", "v6.0-invalid") == "invalid_package_version"
    assert upgrade_target_admissible("6.0", "6.1", ecosystem="deb") == "unsupported_version_ordering"


# --- Migration 0028 -----------------------------------------------------------


def test_migration_0028_creates_proposals_matching_orm(tmp_path):
    _, engine, _, _ = _database(tmp_path)
    try:
        with engine.connect() as connection:
            assert connection.execute(
                text("SELECT version_num FROM alembic_version")).scalar_one() == "0028"
        schema = inspect(engine)
        assert "proposals" in schema.get_table_names()
        assert "p9_lab_runs" in schema.get_table_names()
        columns = {column["name"]: column
                   for column in schema.get_columns("proposals")}
        assert set(columns) == {
            "id", "job_id", "inventory_id", "contract_ids", "graph_fingerprint",
            "engine_commit", "mapping_fingerprint", "status", "cut_ids",
            "findings_closed", "advisories_closed", "cost_total",
            "cost_is_lower_bound", "verification", "verdicts", "stale_reason",
            "rejection_reason", "supersedes_id", "superseded_by_id",
            "created_by", "created_at"}
        assert columns["id"]["primary_key"] == 1
        assert columns["engine_commit"]["nullable"] is True
        assert columns["cost_total"]["nullable"] is True
        assert columns["stale_reason"]["nullable"] is True
        assert columns["status"]["nullable"] is False
        checks = {constraint["name"]: constraint["sqltext"]
                  for constraint in schema.get_check_constraints("proposals")}
        assert "ck_proposal_status" in checks
        assert "'draft'" in checks["ck_proposal_status"]
        assert "'rejected'" in checks["ck_proposal_status"]
        assert "ck_proposal_verification" in checks
        assert "'not re-verified'" in checks["ck_proposal_verification"]
        indexes = {index["name"]: index["column_names"]
                   for index in schema.get_indexes("proposals")}
        assert indexes["ix_proposals_job_id"] == ["job_id"]
        assert indexes["ix_proposals_inventory_id"] == ["inventory_id"]
        assert indexes["ix_proposals_graph_fingerprint"] == ["graph_fingerprint"]
        assert indexes["ix_proposals_status"] == ["status"]
        assert indexes["ix_proposals_supersedes_id"] == ["supersedes_id"]
        assert indexes["ix_proposals_created_at"] == ["created_at"]
        assert indexes["ix_proposals_inventory_status"] == ["inventory_id", "status"]
        assert indexes["ix_proposals_status_created"] == ["status", "created_at"]
        assert indexes["ix_proposals_created_id"] == ["created_at", "id"]
        foreign_keys = {(key["constrained_columns"][0], key["referred_table"])
                        for key in schema.get_foreign_keys("proposals")}
        assert ("job_id", "jobs") in foreign_keys
        assert ("inventory_id", "inventories") in foreign_keys
        assert ("supersedes_id", "proposals") in foreign_keys
        assert ("superseded_by_id", "proposals") in foreign_keys
        assert ("created_by", "users") in foreign_keys
        # The migrated schema matches the ORM exactly — the table
        # the migration creates is the table the model describes.
        with engine.connect() as connection:
            migration = MigrationContext.configure(connection, opts={"compare_type": True})
            assert compare_metadata(migration, Base.metadata) == []
    finally:
        engine.dispose()


def test_migration_0028_downgrade_refuses_with_rows_and_drops_empty(tmp_path):
    url, engine, factory, _ = _database(tmp_path, "0027")
    try:
        migrate_database(url)
        with engine.connect() as connection:
            assert connection.execute(
                text("SELECT version_num FROM alembic_version")).scalar_one() == "0028"
        root = Path(__file__).resolve().parents[2]
        config = Config(str(root / "alembic.ini"))
        config.set_main_option("script_location", str(root / "backend/migrations"))
        config.attributes["database_url"] = url
        with factory() as db:
            # One flush per row: the FKs here are plain id columns
            # (no relationships), so a single flush of a new User +
            # a new Inventory referencing it emits the child insert
            # first and trips the FK — each row is committed in its
            # own step, the way the API does it.
            db.add(User(id="owner-1", email="owner@example.test", name="Owner",
                        password_hash="not-a-real-hash"))
            db.flush()
            db.add(Inventory(id="inventory-1", name="Downgrade", account_id="000000000001",
                             regions=["us-east-1"], source="test", payload={},
                             created_by="owner-1"))
            job = Job(kind="policy_synthesis", status="succeeded",
                      params={"inventory_id": "inventory-1", "contract_ids": ["contract-1"]},
                      created_by="owner-1")
            db.add(job)
            db.flush()
            db.add(Proposal(job_id=job.id, inventory_id="inventory-1",
                            contract_ids=["contract-1"], graph_fingerprint="c" * 64,
                            mapping_fingerprint="d" * 64, status="draft",
                            cut_ids=["remove-component:x@y"], findings_closed=["f1"],
                            advisories_closed=["GHSA-1"], cost_total=None,
                            cost_is_lower_bound=True, verification="not re-verified",
                            verdicts={}, created_by="owner-1"))
            db.commit()
        with pytest.raises(RuntimeError, match="discard recorded synthesis proposals"):
            command.downgrade(config, "0027")
        with factory() as db:
            db.execute(delete(Proposal))
            db.commit()
        command.downgrade(config, "0027")
        with engine.connect() as connection:
            assert connection.execute(
                text("SELECT version_num FROM alembic_version")).scalar_one() == "0027"
        schema = inspect(engine)
        assert "proposals" not in schema.get_table_names()
        assert "p9_lab_runs" in schema.get_table_names()
    finally:
        engine.dispose()


def test_verified_recovery_with_unknown_required_operations_stays_unknown():
    graph, findings, plans, controls = _worked_example_inputs()

    def inconclusive(candidate, plan_sets):
        result = _holds_reverify(candidate, plan_sets)
        result["contracts"]["contract-1"]["required_operations"] = "unknown"
        return result

    result = synthesize(graph, findings, plans, controls, reverify=inconclusive,
                        trusted_principals={"arn:aws:iam::123456789012:user/deployer"})
    assert result["status"] == "no_verified_proposal"
    assert result["alternatives"] == []
    assert result["unknown_candidates"]


def test_preference_does_not_override_existing_objectives():
    graph, findings, plans, controls = _worked_example_inputs()
    controls[0]["cost"] = 1
    result = synthesize(graph, findings, plans, controls,
                        trusted_principals={"arn:aws:iam::123456789012:user/deployer"})
    assert result["closest"]["cut_ids"] == [controls[0]["id"]]


def test_worked_example_genuine_tie_ranks_upgrade_first():
    """D2 genuine tie, end to end (design §3.4): the three single-cut
    alternatives tie on every hard criterion (2 findings, 2 advisories,
    1 cut, cost unknown) and the kind preference alone orders them
    upgrade > remove-component > undeploy; the closest is the upgrade."""
    _findings, result = _run_worked_example()
    assert result["method"] == "proven_optimum"
    singles = [a for a in result["alternatives"] if len(a["cut_ids"]) == 1]
    assert [a["cuts"][0]["kind"] for a in singles] == [
        "upgrade_component", "remove_component", "undeploy"]
    for alt in singles:
        assert len(alt["findings_closed"]) == 2
        assert len(alt["advisories_closed"]) == 2
        assert alt["cost_total"] is None
    assert result["closest"]["cut_ids"] == singles[0]["cut_ids"]
    assert singles[0]["cuts"][0]["kind"] == "upgrade_component"


# --- Unknown-result presentation (Package 1 correction) ---------------------
# The Job message names the formal outcome; the execution status stays
# "succeeded" (the run completed). Unknown is named with its reason and
# stage, never folded into a bare "completed". A required-operations
# rejection is named as such; a recovery rejection is not. The by-id
# detail carries the unknown reasons for its own cuts.


def _message_result(status, reason=None, stage=None, rejected=None,
                    unknown_candidates=None, not_attempted=None):
    return {
        "status": status, "reason": reason, "stage": stage,
        "rejected": rejected or [], "unknown_candidates": unknown_candidates or [],
        "not_attempted": not_attempted or [],
    }


def test_completion_message_names_each_outcome():
    assert _policy_synthesis_completion_message(
        _message_result("verified")) == "Policy synthesis completed: verified proposal"
    assert _policy_synthesis_completion_message(
        _message_result("verified", rejected=[{}, {}, {}, {}],
                        unknown_candidates=[{}], not_attempted=[{}])
    ) == ("Policy synthesis completed: verified proposal"
          " — 4 rejected, 1 unknown, 1 not attempted")
    assert _policy_synthesis_completion_message(
        _message_result("stage1_only")
    ) == "Policy synthesis completed: stage 1 only, not re-verified"
    assert _policy_synthesis_completion_message(
        _message_result("no_verified_proposal", "stage2_rejected_all")
    ) == ("Policy synthesis completed: no verified proposal"
          " — all candidates rejected in Stage 2")
    assert _policy_synthesis_completion_message(
        _message_result("no_verified_proposal", "stage2_unknown_all")
    ) == "Policy synthesis completed: no verified proposal — Stage 2 unknown"
    assert _policy_synthesis_completion_message(
        _message_result("no_verified_proposal", "unsat")
    ) == "Policy synthesis completed: no verified proposal — unsatisfiable"
    assert _policy_synthesis_completion_message(
        _message_result("no_verified_proposal", "no_finding_closing_cut")
    ) == ("Policy synthesis completed: no verified proposal"
          " — no finding-closing cut")
    assert _policy_synthesis_completion_message(
        _message_result("unknown", "Worker time limit; no completed verification",
                        "synthesis")
    ) == ("Policy synthesis completed: unknown"
          " — Worker time limit; no completed verification (stage: synthesis)")
    assert _policy_synthesis_completion_message(
        _message_result("unknown", "solver timed out")
    ) == "Policy synthesis completed: unknown — solver timed out"
    assert _policy_synthesis_completion_message(
        _message_result("unknown")
    ) == "Policy synthesis completed: unknown"


def test_completion_message_names_required_operations_rejection():
    required = _message_result(
        "no_verified_proposal", "stage2_rejected_all",
        rejected=[{"candidate": {"cut_ids": ["remove-component:x@y"]},
                   "reason": "stage2_rejected", "witness": None,
                   "contract_verdicts": {"contract-1": "holds_within_bounds"}}])
    assert _rejected_by_required_operations(required) is True
    assert _policy_synthesis_completion_message(required) == (
        "Policy synthesis completed: no verified proposal"
        " — all candidates rejected in Stage 2"
        " (required legitimate operations violated)")
    recovery = _message_result(
        "no_verified_proposal", "stage2_rejected_all",
        rejected=[{"candidate": {"cut_ids": ["remove-component:x@y"]},
                   "reason": "stage2_rejected",
                   "witness": {"realized_killing_set": ["key:key-x"]},
                   "contract_verdicts": {"contract-1": "violation_found"}}])
    assert _rejected_by_required_operations(recovery) is False
    assert "required legitimate operations" not in (
        _policy_synthesis_completion_message(recovery))
    assert _rejected_by_required_operations(_message_result("verified")) is False
    assert _rejected_by_required_operations(_message_result(
        "no_verified_proposal", "stage2_rejected_all", rejected=[
            {"contract_verdicts": {"contract-1": "holds_within_bounds"}},
            {"contract_verdicts": {"contract-1": "violation_found"}}])) is False


def _seed_unknown_row_with_result(app):
    """An unknown row whose Job params carry the run result, exactly
    as the worker stores it at completion — so by-id can read the
    unknown reasons for the row's own cuts."""
    job_id, _ = _seed_owner_job(app, _owner_id(app))
    unknown = {
        "status": "no_verified_proposal", "reason": "stage2_unknown_all",
        "graph_fingerprint": "b" * 64, "workspace": {},
        "closest": {"cut_ids": ["remove-component:x@y"], "findings_closed": ["f1"],
                    "advisories_closed": ["GHSA-1"], "cost_total": None,
                    "cost_lower_bound": True, "verification": "not re-verified"},
        "rejected": [],
        "unknown_candidates": [{"candidate": {"cut_ids": ["remove-component:x@y"]},
                                "unknown_reasons": ["solver timed out"]}],
        "not_attempted": [],
    }
    with app.state.session_factory() as db:
        job = db.get(Job, job_id)
        proposal_id = persist_proposal(db, job, job.params, unknown)
        job.params = {**job.params, "result": unknown}
        db.commit()
        return job_id, proposal_id


def test_by_id_unknown_proposal_carries_unknown_reasons(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    _job_id, proposal_id = _seed_unknown_row_with_result(app)
    got = client.get(f"/api/v4/policy-synthesis/proposals/by-id/{proposal_id}")
    assert got.status_code == 200, got.text
    body = got.json()
    assert body["status"] == "unknown"
    assert body["verification"] == "unknown"
    assert body["unknown_reasons"] == ["solver timed out"]
    assert body["verdicts"] == {}


def test_by_id_verified_and_draft_proposals_have_no_unknown_reasons(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    job_id, proposal_id = _seed_proposal_via_writer(app)
    got = client.get(f"/api/v4/policy-synthesis/proposals/by-id/{proposal_id}")
    assert got.status_code == 200, got.text
    assert got.json()["status"] == "draft"
    assert got.json()["unknown_reasons"] == []
    graph, findings, plan_sets, controls = _worked_example_inputs()
    result = synthesize(
        graph, findings, plan_sets, controls,
        trusted_principals={"arn:aws:iam::123456789012:user/deployer"},
        deadline_seconds=10, solver_timeout_ms=5000, reverify=_holds_reverify)
    assert result["status"] == "verified"
    job_id, _ = _seed_owner_job(app, _owner_id(app))
    with app.state.session_factory() as db:
        job = db.get(Job, job_id)
        verified_id = persist_proposal(db, job, job.params, result)
        job.params = {**job.params, "result": result}
        db.commit()
    got = client.get(f"/api/v4/policy-synthesis/proposals/by-id/{verified_id}")
    assert got.status_code == 200, got.text
    assert got.json()["status"] == "verified"
    assert got.json()["unknown_reasons"] == []


# --- D2 Hold 35: proposal detail exposes originating tie evidence -----------
# The backend result carries tie_information (see the ranking tests);
# the by-id endpoint surfaces it from the originating job, additively,
# and fabricates nothing for historical proposals.


def test_by_id_exposes_originating_tie_information(workspace):
    """D2 Hold 35: proposal detail exposes the originating job's
    genuine tie information when available — the verified result's
    tie, unchanged, beside the proposal it belongs to."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    graph, findings, plan_sets, controls = _worked_example_inputs()
    result = synthesize(
        graph, findings, plan_sets, controls,
        trusted_principals={"arn:aws:iam::123456789012:user/deployer"},
        deadline_seconds=10, solver_timeout_ms=5000, reverify=_holds_reverify)
    assert result["status"] == "verified"
    assert result["tie_information"] is not None
    job_id, _ = _seed_owner_job(app, _owner_id(app))
    with app.state.session_factory() as db:
        job = db.get(Job, job_id)
        proposal_id = persist_proposal(db, job, job.params, result)
        job.params = {**job.params, "result": result}
        db.commit()
    got = client.get(f"/api/v4/policy-synthesis/proposals/by-id/{proposal_id}")
    assert got.status_code == 200, got.text
    body = got.json()
    assert body["status"] == "verified"
    assert body["tie_information"] == result["tie_information"]
    assert body["tie_information"]["cost"] is None  # unknown cost stays null


def test_by_id_historical_proposal_without_tie_evidence_has_no_tie_key(workspace):
    """D2 Hold 35: a historical proposal whose originating job result
    predates tie information gets no tie key — nothing is fabricated
    or reconstructed from current graph state."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    graph, findings, plan_sets, controls = _worked_example_inputs()
    result = synthesize(
        graph, findings, plan_sets, controls,
        trusted_principals={"arn:aws:iam::123456789012:user/deployer"},
        deadline_seconds=10, solver_timeout_ms=5000, reverify=_holds_reverify)
    assert result["status"] == "verified"
    # Simulate a pre-D2 historical job result: identical except the
    # tie key was never written.
    historical = {k: v for k, v in result.items() if k != "tie_information"}
    assert "tie_information" not in historical
    job_id, _ = _seed_owner_job(app, _owner_id(app))
    with app.state.session_factory() as db:
        job = db.get(Job, job_id)
        proposal_id = persist_proposal(db, job, job.params, historical)
        job.params = {**job.params, "result": historical}
        db.commit()
    got = client.get(f"/api/v4/policy-synthesis/proposals/by-id/{proposal_id}")
    assert got.status_code == 200, got.text
    assert "tie_information" not in got.json()
    assert got.json()["status"] == "verified"
