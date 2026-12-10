"""End-to-end checks for the 2.0 recoverability verifier.

Fixtures are the three demo inventories (shared-key trap, safe key
separation, shared recovery role) completed with the evidence metadata
the engine requires before it will issue any verdict: complete policy
coverage, described key types and policies, restore metadata, freshness
timestamps, and explicit trust. With incomplete evidence the engine must
answer unknown; these fixtures supply complete evidence so the three
architectures can be judged on their structure.
"""
import json
import sys
from copy import deepcopy
from pathlib import Path

_here = Path(__file__).resolve()
for _candidate in (_here.parents[1], _here.parents[1] / "backend", _here.parents[2] / "backend"):
    if (_candidate / "app" / "engine" / "recoverability.py").exists():
        sys.path.insert(0, str(_candidate))
        break

from app.engine.recoverability import harden_recoverability, verify_recoverability

import os
DEMO_DIR = Path(os.environ.get("ERI_DEMO_DIR") or Path(__file__).resolve().parents[2])
ACCOUNT = "123456789012"
DEVOPS = f"arn:aws:iam::{ACCOUNT}:role/DevOpsRole"
RECOVERY = f"arn:aws:iam::{ACCOUNT}:role/RecoveryRole"
BOUNDS = {"attack_depth": 4, "recovery_depth": 8, "max_states": 20000, "timeout_seconds": 120}


def complete_evidence(payload: dict, shared_role: bool = False) -> dict:
    payload = deepcopy(payload)
    root = f"arn:aws:iam::{ACCOUNT}:root"
    for principal in payload["principals"]:
        principal["coverage"] = {"identity_policies_complete": True, "boundary_complete": True,
                                 "session_policies": "absent", "scp": "absent", "rcp": "absent",
                                 "trust_complete": True}
    recovery = next(p for p in payload["principals"] if p["name"] == "RecoveryRole")
    devops = next(p for p in payload["principals"] if p["name"] == "DevOpsRole")
    trust = [{"Effect": "Allow", "Action": "sts:AssumeRole",
              "Principal": {"Service": "backup.amazonaws.com"}}]
    if shared_role:
        trust.append({"Effect": "Allow", "Action": "sts:AssumeRole",
                      "Principal": {"AWS": devops["arn"]}})
    recovery["trust_policy"] = {"Version": "2012-10-17", "Statement": trust}
    devops["trust_policy"] = {"Version": "2012-10-17", "Statement": []}
    recovery["identity_policies"][0]["Statement"].append(
        {"Sid": "RestoreSubmission", "Effect": "Allow",
         "Action": ["backup:StartRestoreJob"], "Resource": ["*"]})
    recovery["identity_policies"][0]["Statement"].append(
        {"Sid": "PassRestoreRole", "Effect": "Allow",
         "Action": ["iam:PassRole"], "Resource": [recovery["arn"]]})
    for resource in payload["resources"]:
        props = resource.setdefault("properties", {})
        if resource["type"] == "kms_key":
            props.update({"state": "Enabled", "multi_region": False, "origin": "AWS_KMS",
                          "key_spec": "SYMMETRIC_DEFAULT", "key_policy_complete": True,
                          "grants": [], "grants_complete": True,
                          "key_policy": {"Version": "2012-10-17", "Statement": [
                              {"Sid": "EnableIamPolicies", "Effect": "Allow",
                               "Principal": {"AWS": root}, "Action": "kms:*", "Resource": "*"}]}})
        elif resource["type"] == "recovery_point":
            props.update({"resource_type": "EBS", "encrypted": True,
                          "created_at": "2026-11-19T10:00:00Z",
                          "restore_metadata": {"availabilityZone": "ap-south-1a"}})
            payload["relationships"].append(
                {"source": "i-payments", "target": resource["id"], "kind": "backed_up_by"})
        elif resource["type"] == "backup_vault":
            props.update({"access_policy_complete": True})
    return payload


def make_contract(required_key_ids: list[str], decrypt_key_arns: list[str]) -> dict:
    return {
        "name": "Payments recovery contract (2.0 verification fixture)",
        "snapshot_id": "demo-snapshot",
        "workload_id": "i-payments",
        "compromised_principal_arn": DEVOPS,
        "recovery_principal_arn": RECOVERY,
        "backup_ids": ["rp-a", "rp-b", "rp-c"],
        "required_key_ids": required_key_ids,
        "rpo_minutes": 1440,
        "incident_at": "2026-11-20T09:00:00Z",
        "destination": {"account_id": ACCOUNT, "region": "ap-south-1",
                        "network_available": True, "provisioning_available": True,
                        "compatible": True, "restore_role_arn": RECOVERY,
                        "restore_metadata": {"availabilityZone": "ap-south-1a"}},
        "validation": {"description": "Restore one recovery point and confirm the payments application responds",
                       "evidence_status": "declared",
                       "required_actions": [{"principal_arn": RECOVERY, "action": "kms:Decrypt",
                                             "resource_arn": arn} for arn in decrypt_key_arns]},
        "required_operations": [{"principal_arn": RECOVERY, "action": "backup:StartRestoreJob",
                                 "resource_arn": f"arn:aws:backup:ap-south-1:{ACCOUNT}:recovery-point:rp-c"}],
    }


def load(filename: str, shared_role: bool = False):
    data = json.loads((DEMO_DIR / filename).read_text())
    return {"payload": complete_evidence(data["payload"], shared_role)}


def key_arn(suffix: str) -> str:
    return f"arn:aws:kms:ap-south-1:{ACCOUNT}:key/{suffix}"


KEY_X = key_arn("11111111-1111-1111-1111-111111111111")
KEY_C = key_arn("22222222-2222-2222-2222-222222222222")
KEY_Y = key_arn("33333333-3333-3333-3333-333333333333")

failures = []


def check(label: str, condition: bool, detail: str = ""):
    print(("PASS" if condition else "FAIL"), label, detail)
    if not condition:
        failures.append(label)


def test_recoverability_acceptance():
    # 1. Shared-key trap: one key action defeats every plan.
    trap = verify_recoverability(load("demo-inventory.json"),
                                 make_contract(["key-x", "key-c"], [KEY_X, KEY_C]), BOUNDS)
    print("\n[trap]", trap["verdict"], "| witness:", [s["action"] for s in (trap["witness"] or {}).get("steps", [])],
          "| mode A:", trap["mode_a"])
    check("trap verdict", trap["verdict"] == "violation_found")
    check("trap witness is the shared key",
          trap["witness"] is not None and len(trap["witness"]["steps"]) == 1
          and trap["witness"]["steps"][0]["resource_id"] == "key-x"
          and trap["witness"]["steps"][0]["action"] in {"kms:DisableKey", "kms:ScheduleKeyDeletion"})
    check("trap minimum killing set is the shared key atom",
          trap["minimum_killing_set"] is not None
          and trap["minimum_killing_set"]["atoms"] == ["key:key-x"]
          and trap["minimum_killing_set"]["composed_witness_verified"] is True)
    check("trap mode A agreement", trap["mode_a"]["agreement"] is True)
    json.dumps(trap)
    
    # 2. Safe key separation: recovery survives the same attacker.
    safe = verify_recoverability(load("demo-inventory-safe.json"),
                                 make_contract(["key-y", "key-c"], [KEY_Y, KEY_C]), BOUNDS)
    print("\n[safe]", safe["verdict"], "| unkillable plan:", safe["unkillable_plan"], "| mode A:", safe["mode_a"])
    check("safe verdict", safe["verdict"] == "holds_within_bounds")
    check("safe has an unkillable plan", safe["unkillable_plan"] == "rp-b")
    check("safe mode A agreement", safe["mode_a"]["agreement"] is True)
    json.dumps(safe)
    
    # 3. Shared recovery role: the attacker inherits the recovery path.
    shared = verify_recoverability(load("demo-inventory-shared-role.json", shared_role=True),
                                   make_contract(["key-x", "key-c"], [KEY_X, KEY_C]), BOUNDS)
    print("\n[shared-role]", shared["verdict"],
          "| witness:", [(s["action"], s["resource_id"]) for s in (shared["witness"] or {}).get("steps", [])],
          "| mode A:", shared["mode_a"])
    check("shared-role verdict", shared["verdict"] == "violation_found")
    # The shortest witness is still the shared key (one step beats four). What
    # the shared role changes is the backward analysis: recovery points the
    # attacker could not touch in the trap become falsifiable once the
    # recovery role is acquirable, so single-point killing sets appear.
    def falsifiable_atoms(result):
        return {a["id"] for plan in result["plans"] for a in plan["requirements"]
                if a["falsifiable_within_bound"]}
    check("shared role exposes every recovery point",
          {"recovery_point:rp-b", "recovery_point:rp-c"} <= falsifiable_atoms(shared)
          and not ({"recovery_point:rp-b", "recovery_point:rp-c"} & falsifiable_atoms(trap)))
    check("shared role admits an all-points killing set the trap does not",
          ["recovery_point:rp-a", "recovery_point:rp-b", "recovery_point:rp-c"] in shared["killing_sets"]
          and ["recovery_point:rp-a", "recovery_point:rp-b", "recovery_point:rp-c"] not in trap["killing_sets"])
    check("shared-role mode A agreement", shared["mode_a"]["agreement"] is True)
    json.dumps(shared)
    
    # 4. Hardening the trap: cheapest verified fix protects the shared key.
    hardened = harden_recoverability(load("demo-inventory.json"),
                                     make_contract(["key-x", "key-c"], [KEY_X, KEY_C]), BOUNDS)
    print("\n[hardening]", hardened["hardening"]["status"],
          "| selected:", [c["id"] for c in hardened["hardening"]["selected_controls"]],
          "| cost:", hardened["hardening"]["total_cost"])
    check("hardening verified", hardened["hardening"]["status"] == "verified_candidate")
    check("hardening selects shared-key protection",
          [c["id"] for c in hardened["hardening"]["selected_controls"]] == ["protect-key:key-x"])
    check("hardened verdict holds", hardened["verdict"] == "holds_within_bounds")
    json.dumps(hardened)
    
    # 5. Incomplete evidence must stay unknown: strip coverage from the trap.
    raw = json.loads((DEMO_DIR / "demo-inventory.json").read_text())
    incomplete = verify_recoverability({"payload": raw["payload"]},
                                       make_contract(["key-x", "key-c"], [KEY_X, KEY_C]), BOUNDS)
    print("\n[incomplete evidence]", incomplete["verdict"])
    check("incomplete evidence is unknown", incomplete["verdict"] == "unknown")
    json.dumps(incomplete)
    
    print("\n%d failure(s)" % len(failures))
    assert not failures, failures


def test_state_budget_returns_unknown_with_reason():
    result = verify_recoverability(load('demo-inventory.json'),
        make_contract(['key-x', 'key-c'], [KEY_X, KEY_C]),
        {**BOUNDS, 'max_states': 1}, _mode_a_agreement=False)
    assert result['verdict'] == 'unknown'
    assert not result['exploration']['exhausted']
    assert any('max_states' in reason for reason in result['unknown_reasons'])


def test_composed_witness_cannot_exceed_attack_bound():
    from app.engine.recoverability import RecoverabilityModel, _compose_witness
    model = RecoverabilityModel(load('demo-inventory.json'),
        make_contract(['key-x', 'key-c'], [KEY_X, KEY_C]), {**BOUNDS, 'attack_depth': 0})
    step = {'actor': DEVOPS, 'action': 'kms:DisableKey', 'resource_id': 'key-x'}
    assert _compose_witness(model, frozenset({'key:key-x'}), {'key:key-x': [step]}) == (None, None)


def test_killing_set_optimizer_respects_deadline_and_proves_optimum(monkeypatch):
    from time import monotonic

    import pytest
    from app.engine import recoverability

    solver = pytest.importorskip("z3")
    options = [{"a", "b"}, {"b", "c"}]
    costs = {"a": 1, "b": 3, "c": 1}
    fallback = [frozenset({"b"})]
    actual = recoverability._minimum_cost_killing_set

    assert actual(options, costs, fallback, deadline=monotonic() + 1) == (
        frozenset({"a", "c"}), "z3_optimal",
    )

    real_optimizer = solver.Optimize
    optimizer_budgets = []

    class InconclusiveOptimizer:
        def __init__(self):
            self.optimizer = real_optimizer()

        def __getattr__(self, name):
            return getattr(self.optimizer, name)

        def set(self, *, timeout):
            optimizer_budgets.append(timeout)
            self.optimizer.set(timeout=timeout)

        def check(self):
            return solver.unknown

    monkeypatch.setattr(solver, "Optimize", InconclusiveOptimizer)
    assert actual(options, costs, fallback, deadline=monotonic() + 1) == (
        frozenset({"b"}), "bounded_enumeration",
    )
    assert len(optimizer_budgets) == 1
    assert 0 < optimizer_budgets[0] <= 1000
    assert actual(options, costs, fallback, deadline=monotonic() - 1) == (
        frozenset({"b"}), "bounded_enumeration",
    )
    assert len(optimizer_budgets) == 1


def test_production_killing_set_is_an_estimate_with_independently_replayed_witness(monkeypatch):
    from app.engine import recoverability

    def forbidden_optimizer(*_args, **_kwargs):
        raise AssertionError("native optimization entered the production verification path")

    compute = recoverability._minimum_cost_killing_set

    def verify(*args, **kwargs):
        assert kwargs.get("allow_soft_optimizer") is False
        return compute(*args, **kwargs)

    monkeypatch.setattr(recoverability, "_minimum_cost_killing_set", verify)
    if recoverability.z3 is not None:
        monkeypatch.setattr(recoverability.z3, "Optimize", forbidden_optimizer)
    result = verify_recoverability(load("demo-inventory.json"),
        make_contract(["key-x", "key-c"], [KEY_X, KEY_C]), BOUNDS, _mode_a_agreement=False)
    assert result["verdict"] == "violation_found"
    assert result["minimum_killing_set"]["method"] == "bounded_enumeration"
    assert result["minimum_killing_set"]["composed_witness_verified"] is True
