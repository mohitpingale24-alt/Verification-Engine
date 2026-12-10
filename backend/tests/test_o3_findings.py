"""O3 findings 1, 2, 4 — loud-failure tests (Gate 17 discharge work, 2026-12-07;
adapted 2026-12-08 to the fresh Mac worker API at d905c69).

The handoff table (handoff-table.md) recorded four findings, none a
silent wrong-verdict path. Finding 3 closed with the T2 pin (the
containment token's construction is now pin-covered). These tests
close findings 1, 2, and 4 by proving the failure mode of each is a
loud failure (an exception / a failed job / an unknown verdict with
no findings) rather than a wrong verdict. Each test has a positive
control proving the path works when the input is valid, so a passing
test means the input was the cause, not the harness.

ADAPTATION (2026-12-08, fresh Mac worker.py at d905c69 — the test
follows the Mac; nothing in the engine or worker was renamed back):
the old worker ran each solver job in a spawned process behind
``_analysis_entry(connection, kind, snapshot, params)``, whose
try/except converted any engine exception into ``(False, <excname>)``
sent over the connection, and ``Worker._analyze`` raised
``RuntimeError("Analysis process failed")`` on it, so a malformed job
failed the job. The fresh worker replaced that entry point with the
pure compute function ``_analysis_compute(kind, snapshot, params, *,
deadline)`` (no try/except, no connection) run inside the isolated
child by ``run_with_deadline``. The behaviour of a malformed job
changed with it, and the adapted Finding 1 tests assert the fresh
behaviour, not the old one:

- At the compute level, nothing changed: ``_analysis_compute`` still
  raises the same exception the engine raises (KeyError for a missing
  contract, AttributeError for a wrong-type contract, ValueError for
  an unparseable bound) — no verdict is ever computed from malformed
  input.
- At the worker level, the old ``(False, excname)`` job-failure
  contract is GONE. An engine exception kills the isolated child
  with no result file, so ``run_with_deadline`` raises
  ``VerificationLimit("verification child did not complete")`` and
  ``Worker._analyze`` returns an ``unknown`` verdict dict (status
  "unknown", empty findings and recovery plans). The job COMPLETES
  with unknown — it does not fail. The finding's core still holds —
  a malformed job never yields a holds/violation verdict — but the
  loud failure is now "unknown", not "job failed".
- The loud job-failure path that survives: a missing "bounds" key
  raises KeyError out of ``Worker._analyze`` itself (the deadline
  cannot even be computed), which ``run_once`` turns into a failed
  job. A bad bounds *value* ("x") is different: it is a valid
  deadline-computation input only in the sense that
  ``run_with_deadline`` rejects it as an invalid budget, so it too
  returns unknown.

Finding 2: no shape assertion on the apply_controls -> recursive
verify_recoverability snapshot. apply_controls returns a deepcopy
of the input snapshot with only control-related fields changed, so
the proposed snapshot is well-formed by construction; the recursive
verify would raise on a malformed one. Proven here by asserting
the proposed snapshot keeps the inventory shape and that
synthesize_hardening returns a verdict (the recursive verify ran),
plus the shape assertion the finding says is missing, done at the
test level rather than in the pinned engine (an in-engine assert
would move the pin for an exception that is already loud).

Finding 4: requalification does not validate stored scenarios
before build_transition_system. Correction to the table: the
scenarios are not stored and reloaded — fetch_rerun_inputs
regenerates them from generated_scenarios() (SHA-256-pinned in
the crosscheck records, O2-P3), and each scenario is validated by
RecoveryScenario.__post_init__ at construction, before
build_transition_system is ever called. The recrosscheck branch
has no try/except, and its caller does not catch execute_rerun's
exceptions either, so a malformed scenario fails the run (an
exception), never a verdict. Proven here by asserting a malformed
scenario raises ValueError at construction and a non-scenario
input raises inside execute_rerun, plus a valid scenario
returning a verdict.

Findings 2 and 4 are unchanged from the 2026-12-07 file: they never
used _analysis_entry.

Intended Mac path: backend/tests/test_o3_findings.py.

Run from the checkout root with the backend on PYTHONPATH, e.g.:
    PYTHONPATH=. python -m pytest backend/tests/test_o3_findings.py -v
The Worker._analyze tests spawn an isolated child per call (as the
worker does in production); each malformed/valid call takes ~1-3 s.
"""

import time

import pytest

from backend.app.engine import analyze_inventory, synthesize_hardening
from backend.app.engine.hardening import apply_controls, candidate_controls
from backend.app.requalification import execute_rerun
from backend.app.worker import Worker, _analysis_compute
from backend.validation.external_recovery_model import (
    RecoveryScenario, generated_scenarios)

# --- Minimal fixture (adapted from backend/tests/test_engine.py) ---

ACCOUNT = "123456789012"
REGION = "us-east-1"
ATTACKER = f"arn:aws:iam::{ACCOUNT}:role/Production"
RECOVERY = f"arn:aws:iam::{ACCOUNT}:role/Recovery"
RESTORE = f"arn:aws:iam::{ACCOUNT}:role/BackupRestore"
KEY = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/11111111-2222-3333-4444-555555555555"
VAULT = f"arn:aws:backup:{REGION}:{ACCOUNT}:backup-vault:Recovery"
RP = f"recovery-point::arn:aws:ec2:{REGION}::{ACCOUNT}:snapshot/snap-001"
RP_ARN = f"arn:aws:ec2:{REGION}:{ACCOUNT}:snapshot/snap-001"
WORKLOAD = f"arn:aws:ec2:{REGION}:{ACCOUNT}:volume/vol-001"
BOUNDS = {"attack_depth": 2, "recovery_depth": 8, "max_states": 20000,
          "timeout_seconds": 10}


def policy(actions, resource="*", effect="Allow", **extra):
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": effect, "Action": actions, "Resource": resource, **extra}]}


def principal(arn, actions):
    return {"arn": arn, "account_id": ACCOUNT,
            "identity_policies": [policy(actions)],
            "trust_policy": {"Version": "2012-10-17", "Statement": []},
            "session_policies": [],
            "coverage": {"identity_policies_complete": True,
                         "boundary_complete": True, "trust_complete": True,
                         "session_policies": "absent", "scp": "absent",
                         "rcp": "absent"}}


def configuration():
    restore = principal(RESTORE, ["ec2:CreateVolume", "kms:Decrypt"])
    restore["trust_policy"] = {"Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole",
         "Principal": {"Service": "backup.amazonaws.com"}}]}
    snapshot = {
        "account_id": ACCOUNT, "regions": [REGION],
        "collected_at": "2026-10-11T00:00:00Z", "source": "import",
        "resources": [
            {"id": WORKLOAD, "type": "ebs_volume", "account_id": ACCOUNT,
             "region": REGION, "properties": {"state": "available"}},
            {"id": KEY, "type": "kms_key", "account_id": ACCOUNT,
             "region": REGION, "properties": {
                 "state": "Enabled",
                 "key_id": "11111111-2222-3333-4444-555555555555",
                 "key_spec": "SYMMETRIC_DEFAULT", "multi_region": False,
                 "Origin": "AWS_KMS", "key_policy_complete": True,
                 "grants_complete": True, "grants": [],
                 "key_policy": policy(
                     "kms:*",
                     Principal={"AWS": f"arn:aws:iam::{ACCOUNT}:root"})}},
            {"id": VAULT, "type": "backup_vault", "account_id": ACCOUNT,
             "region": REGION, "properties": {
                 "locked": True, "lock_date": "2026-10-01T00:00:00Z",
                 "lock_mode": "compliance", "access_policy_complete": True}},
            {"id": RP, "type": "recovery_point", "account_id": ACCOUNT,
             "region": REGION, "properties": {
                 "arn": RP_ARN, "resource_type": "EBS",
                 "status": "COMPLETED",
                 "created_at": "2026-10-10T23:30:00Z", "encrypted": True,
                 "restore_metadata": {"availabilityZone": "us-east-1a",
                                      "volumeType": "gp3"}}}],
        "principals": [
            principal(ATTACKER, ["ec2:DescribeVolumes"]),
            principal(RECOVERY, ["backup:StartRestoreJob", "iam:PassRole",
                                 "kms:EnableKey", "kms:CancelKeyDeletion"]),
            restore],
        "relationships": [
            {"source": RP, "target": KEY, "kind": "encrypted_by"},
            {"source": RP, "target": VAULT, "kind": "stored_in"},
            {"source": WORKLOAD, "target": RP, "kind": "backed_up_by"}],
        "gaps": []}
    contract = {
        "name": "Volume recovery", "workload_id": WORKLOAD,
        "compromised_principal_arn": ATTACKER,
        "recovery_principal_arn": RECOVERY, "backup_ids": [RP],
        "required_key_ids": [], "rpo_minutes": 60,
        "incident_at": "2026-10-11T00:00:00Z",
        "destination": {"account_id": ACCOUNT, "region": REGION,
                        "network_available": True,
                        "provisioning_available": True, "compatible": True,
                        "restore_role_arn": RESTORE},
        "validation": {"description": "Mount volume and verify checksum",
                       "evidence_status": "declared",
                       "required_actions": [
                           {"principal_arn": RESTORE,
                            "action": "ec2:CreateVolume",
                            "resource_arn": "*"}]},
        "required_operations": [
            {"principal_arn": RECOVERY, "action": "kms:EnableKey",
             "resource_arn": KEY}]}
    return snapshot, contract


def make_worker(monkeypatch):
    """A Worker whose _progress is a no-op and whose session_factory
    raises if touched (the _analyze path under test never touches
    the factory; the checkpoint hook is progress reporting only).
    Same pattern as the hard-bound M6 tests."""
    monkeypatch.setattr(
        Worker, "_progress",
        lambda self, job_id, progress, message: None)
    factory = lambda: (_ for _ in ()).throw(  # noqa: E731
        RuntimeError("session_factory must not be called in this test"))
    return Worker(factory, None)


def _compute_deadline():
    # _analysis_compute takes an absolute monotonic deadline; the
    # isolated child enforces it via run_with_deadline in production.
    return time.monotonic() + 30


# --- Finding 1: worker fails loud on a malformed job row ---
# Two levels: the compute function still raises (no verdict is ever
# computed from malformed input); the worker turns that into an
# unknown verdict dict, never a holds/violation verdict.

def test_o3_finding1_compute_raises_on_malformed_job():
    snapshot, contract = configuration()
    # Missing contract: KeyError inside the engine — the same
    # exception the old _analysis_entry reported as (False, "KeyError").
    with pytest.raises(KeyError):
        _analysis_compute("analysis", snapshot, {"bounds": BOUNDS},
                          deadline=_compute_deadline())
    # Contract of the wrong type: AttributeError inside the engine.
    with pytest.raises(AttributeError):
        _analysis_compute("analysis", snapshot,
                          {"contract": "not-a-dict", "bounds": BOUNDS},
                          deadline=_compute_deadline())
    # Malformed bounds: the engine clamps bounds with float(...), so
    # a bounds dict with a bad value raises ValueError inside the
    # engine.
    with pytest.raises(ValueError):
        _analysis_compute("analysis", snapshot,
                          {"contract": contract,
                           "bounds": {"timeout_seconds": "x"}},
                          deadline=_compute_deadline())


def test_o3_finding1_compute_returns_verdict_on_valid_job():
    # Positive control: the same path with a valid job returns a
    # result dict, so the raises above are caused by the input, not
    # by the harness.
    snapshot, contract = configuration()
    result = _analysis_compute("analysis", snapshot,
                               {"contract": contract, "bounds": BOUNDS},
                               deadline=_compute_deadline())
    assert isinstance(result, dict)
    assert result["status"] == "holds_within_bounds", result["status"]


def test_o3_finding1_worker_returns_unknown_never_a_verdict(monkeypatch):
    # Worker level, fresh behaviour (d905c69): a malformed job does
    # NOT fail the job and does NOT yield a holds/violation verdict.
    # The engine exception kills the isolated child with no result
    # file, run_with_deadline raises VerificationLimit, and _analyze
    # returns an unknown verdict dict. Assert the unknown verdict
    # and that it carries no findings or recovery plans — i.e. no
    # claim was made from the malformed input.
    snapshot, contract = configuration()
    worker = make_worker(monkeypatch)
    for params in ({"bounds": BOUNDS},
                   {"contract": "not-a-dict", "bounds": BOUNDS},
                   {"contract": contract,
                    "bounds": {"timeout_seconds": "x"}}):
        result = worker._analyze("job-1", "analysis", snapshot, params)
        assert isinstance(result, dict), result
        assert result["status"] == "unknown", result
        assert result["findings"] == [], result
        assert result["recovery_plans"] == [], result


def test_o3_finding1_worker_raises_when_bounds_key_missing(monkeypatch):
    # The loud job-failure path that survives: without a "bounds"
    # key the deadline cannot even be computed, so KeyError escapes
    # _analyze itself (only VerificationLimit is converted to
    # unknown) and run_once marks the job failed.
    snapshot, contract = configuration()
    worker = make_worker(monkeypatch)
    with pytest.raises(KeyError):
        worker._analyze("job-1", "analysis", snapshot,
                        {"contract": contract})


def test_o3_finding1_worker_returns_verdict_on_valid_job(monkeypatch):
    # Positive control: the same worker path with a valid job
    # returns a real verdict, so the unknowns above are caused by
    # the input, not by the harness.
    snapshot, contract = configuration()
    worker = make_worker(monkeypatch)
    result = worker._analyze("job-1", "analysis", snapshot,
                             {"contract": contract, "bounds": BOUNDS})
    assert isinstance(result, dict)
    assert result["status"] == "holds_within_bounds", result["status"]


# --- Finding 2: apply_controls -> recursive verify snapshot shape ---
# Unchanged from the 2026-12-07 file.

def test_o3_finding2_proposed_snapshot_keeps_inventory_shape():
    snapshot, contract = configuration()
    controls = candidate_controls(snapshot, contract)
    assert controls, "fixture must offer at least one control"
    proposed = apply_controls(snapshot, controls[:1])
    # The shape assertion the finding says is missing, done at the
    # test level: the proposed snapshot is an inventory payload of
    # the same shape as the input -- same top-level keys, a resources
    # list, a principals list, a relationships list.
    assert set(proposed.keys()) == set(snapshot.keys())
    assert isinstance(proposed["resources"], list)
    assert isinstance(proposed["principals"], list)
    assert isinstance(proposed["relationships"], list)
    assert len(proposed["resources"]) == len(snapshot["resources"])


def test_o3_finding2_hardening_recursive_verify_returns_a_verdict():
    # Positive proof that the recursive verify runs on the proposed
    # snapshot: synthesize_hardening returns a verdict (it does not
    # raise), so the proposed snapshot was well-formed enough for
    # the engine to run on it.
    snapshot, contract = configuration()
    result = synthesize_hardening(snapshot, contract, BOUNDS)
    assert isinstance(result, dict)
    assert result["hardening"]["status"] in (
        "verified_candidate", "no_feasible_candidate", "unknown"), result["hardening"]
    # Each hardening iteration's verification is a verdict, not an
    # exception swallowed into a wrong answer.
    for step in result["hardening"].get("history", []):
        assert step["verification"] in (
            "holds_within_bounds", "violation_found", "unknown",
            "required_operations_violated",
            "required_operations_unknown"), step


# --- Finding 4: malformed scenario fails the run, never a verdict ---
# Unchanged from the 2026-12-07 file.

def test_o3_finding4_malformed_scenario_raises_before_any_verdict():
    # RecoveryScenario validates its shape at construction, before
    # build_transition_system is ever called: a malformed scenario
    # raises ValueError, so no verdict is ever computed from it.
    with pytest.raises(ValueError, match="deadline"):
        RecoveryScenario(
            id="bad-deadline", start_delay=(0, 0), completion_delay=(0, 0),
            validation_delay=(0, 0), restore_outcomes=("COMPLETED",),
            validation_outcomes=("passed",), deadline=0)
    with pytest.raises(ValueError, match="Outcome choices"):
        RecoveryScenario(
            id="bad-outcomes", start_delay=(0, 0), completion_delay=(0, 0),
            validation_delay=(0, 0), restore_outcomes=("IMPOSSIBLE",),
            validation_outcomes=("passed",), deadline=4)


def test_o3_finding4_non_scenario_input_cannot_produce_a_verdict():
    # A stored input that is not a scenario at all raises inside the
    # recrosscheck branch (no try/except there, and the caller does
    # not catch execute_rerun's exceptions either) -- the run fails,
    # it never returns a verdict for it.
    with pytest.raises((AttributeError, TypeError, ValueError)):
        execute_rerun("recrosscheck",
                      inputs={"scenarios": [{"not": "a scenario"}],
                              "timeout": 30})


def test_o3_finding4_valid_scenario_returns_a_verdict():
    # Positive control: a valid generated scenario returns a verdict
    # dict, so the failures above are caused by the input, not by
    # the harness.
    scenario = next(iter(generated_scenarios()))
    result = execute_rerun(
        "recrosscheck", inputs={"scenarios": [scenario], "timeout": 30})
    assert isinstance(result, dict) and "verdict" in result
    assert result["verdict"] in ("matched", "mismatched", "unknown"), result
