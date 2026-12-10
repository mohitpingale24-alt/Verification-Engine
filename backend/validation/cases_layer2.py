"""Layer 2 case set for the O2 reference checker (Standard A, Gate 17).

Held-out + development cases with hand-computed expectations.  Expectations
come from the test files (acceptance tests, O3 findings, test_engine) and
from the black-box probing record of 2026-12-07 -- never from reading the
engine's implementation.  Where a hand expectation is a judgement call
rather than a direct reading, the case is marked ``judgement`` in the note
field and the harness still reports checker-vs-engine agreement as the
primary result.

Fixture builders below are copied from the case files (attributed):
  * complete_evidence / make_contract / load -- tests/test_recoverability.py
  * configuration (O3) -- gate17-discharge-work/test_o3_findings.py
  * configuration variants -- tests/test_engine.py (grace period, immutable
    vault, disabled key, pending deletion)

EXCLUDED by design: the HelperRole / trusted_closure fixture (documented
expected divergence -- the engine answers ``unknown`` with
``Direct same-account trust grant without identity allow is unsupported``
where a direct-authorization checker answers falsified; see the note).

PROVISIONAL: expectations were derived against the VM engine copy, which
predates Mac commit d905c69.  Counts are provisional until the fresh Mac
files arrive and the harness is re-run on them.
"""

from __future__ import annotations

import json
import os
from copy import deepcopy
from pathlib import Path

DEMO_DIR = Path(os.environ.get("ERI_DEMO_DIR") or "/home/hatch/workspace/eri_demo")
ACCOUNT = "123456789012"
DEVOPS = f"arn:aws:iam::{ACCOUNT}:role/DevOpsRole"
RECOVERY = f"arn:aws:iam::{ACCOUNT}:role/RecoveryRole"
BOUNDS4 = {"attack_depth": 4, "recovery_depth": 8, "max_states": 20000,
           "timeout_seconds": 120}
BOUNDS_O3 = {"attack_depth": 2, "recovery_depth": 8, "max_states": 20000,
             "timeout_seconds": 10}


def key_arn(suffix: str) -> str:
    return f"arn:aws:kms:ap-south-1:{ACCOUNT}:key/{suffix}"


KEY_X = key_arn("11111111-1111-1111-1111-111111111111")
KEY_C = key_arn("22222222-2222-2222-2222-222222222222")
KEY_Y = key_arn("33333333-3333-3333-3333-333333333333")


# --- copied from tests/test_recoverability.py (fixture builders) -----------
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


def make_contract(required_key_ids, decrypt_key_arns, backup_ids=None):
    return {
        "name": "Payments recovery contract (2.0 verification fixture)",
        "snapshot_id": "demo-snapshot",
        "workload_id": "i-payments",
        "compromised_principal_arn": DEVOPS,
        "recovery_principal_arn": RECOVERY,
        "backup_ids": backup_ids or ["rp-a", "rp-b", "rp-c"],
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


def load_raw(filename: str):
    """The raw demo payload, no evidence completion (incomplete evidence)."""
    data = json.loads((DEMO_DIR / filename).read_text())
    return {"payload": data["payload"]}


# --- copied from gate17-discharge-work/test_o3_findings.py -----------------
_O3_ACCOUNT = "123456789012"
_O3_REGION = "us-east-1"
_O3_ATTACKER = f"arn:aws:iam::{_O3_ACCOUNT}:role/Production"
_O3_RECOVERY = f"arn:aws:iam::{_O3_ACCOUNT}:role/Recovery"
_O3_RESTORE = f"arn:aws:iam::{_O3_ACCOUNT}:role/BackupRestore"
_O3_KEY = f"arn:aws:kms:{_O3_REGION}:{_O3_ACCOUNT}:key/11111111-2222-3333-4444-555555555555"
_O3_VAULT = f"arn:aws:backup:{_O3_REGION}:{_O3_ACCOUNT}:backup-vault:Recovery"
_O3_RP = f"recovery-point::arn:aws:ec2:{_O3_REGION}::{_O3_ACCOUNT}:snapshot/snap-001"
_O3_RP_ARN = f"arn:aws:ec2:{_O3_REGION}:{_O3_ACCOUNT}:snapshot/snap-001"
_O3_WORKLOAD = f"arn:aws:ec2:{_O3_REGION}:{_O3_ACCOUNT}:volume/vol-001"


def _o3_policy(actions, resource="*", effect="Allow", **extra):
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": effect, "Action": actions, "Resource": resource, **extra}]}


def _o3_principal(arn, actions):
    return {"arn": arn, "account_id": _O3_ACCOUNT,
            "identity_policies": [_o3_policy(actions)],
            "trust_policy": {"Version": "2012-10-17", "Statement": []},
            "session_policies": [],
            "coverage": {"identity_policies_complete": True,
                         "boundary_complete": True, "trust_complete": True,
                         "session_policies": "absent", "scp": "absent",
                         "rcp": "absent"}}


def o3_configuration(attacks=None, locked=True, lock_date="2026-10-01T00:00:00Z",
                     state="Enabled", recovery_actions=None):
    """O3 fixture, with test_engine.py's parameters merged in."""
    restore = _o3_principal(_O3_RESTORE, ["ec2:CreateVolume", "kms:Decrypt"])
    restore["trust_policy"] = {"Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole",
         "Principal": {"Service": "backup.amazonaws.com"}}]}
    snapshot = {
        "account_id": _O3_ACCOUNT, "regions": [_O3_REGION],
        "collected_at": "2026-10-11T00:00:00Z", "source": "import",
        "resources": [
            {"id": _O3_WORKLOAD, "type": "ebs_volume", "account_id": _O3_ACCOUNT,
             "region": _O3_REGION, "properties": {"state": "available"}},
            {"id": _O3_KEY, "type": "kms_key", "account_id": _O3_ACCOUNT,
             "region": _O3_REGION, "properties": {
                 "state": state,
                 "key_id": "11111111-2222-3333-4444-555555555555",
                 "key_spec": "SYMMETRIC_DEFAULT", "multi_region": False,
                 "Origin": "AWS_KMS", "key_policy_complete": True,
                 "grants_complete": True, "grants": [],
                 "key_policy": _o3_policy(
                     "kms:*",
                     Principal={"AWS": f"arn:aws:iam::{_O3_ACCOUNT}:root"})}},
            {"id": _O3_VAULT, "type": "backup_vault", "account_id": _O3_ACCOUNT,
             "region": _O3_REGION, "properties": {
                 "locked": locked, "lock_date": lock_date,
                 "lock_mode": "compliance" if locked else "none",
                 "access_policy_complete": True}},
            {"id": _O3_RP, "type": "recovery_point", "account_id": _O3_ACCOUNT,
             "region": _O3_REGION, "properties": {
                 "arn": _O3_RP_ARN, "resource_type": "EBS",
                 "status": "COMPLETED",
                 "created_at": "2026-10-10T23:30:00Z", "encrypted": True,
                 "restore_metadata": {"availabilityZone": "us-east-1a",
                                      "volumeType": "gp3"}}}],
        "principals": [
            _o3_principal(_O3_ATTACKER, attacks or ["ec2:DescribeVolumes"]),
            _o3_principal(_O3_RECOVERY, recovery_actions or
                          ["backup:StartRestoreJob", "iam:PassRole",
                           "kms:EnableKey", "kms:CancelKeyDeletion"]),
            restore],
        "relationships": [
            {"source": _O3_RP, "target": _O3_KEY, "kind": "encrypted_by"},
            {"source": _O3_RP, "target": _O3_VAULT, "kind": "stored_in"},
            {"source": _O3_WORKLOAD, "target": _O3_RP, "kind": "backed_up_by"}],
        "gaps": []}
    contract = {
        "name": "Volume recovery", "workload_id": _O3_WORKLOAD,
        "compromised_principal_arn": _O3_ATTACKER,
        "recovery_principal_arn": _O3_RECOVERY, "backup_ids": [_O3_RP],
        "required_key_ids": [], "rpo_minutes": 60,
        "incident_at": "2026-10-11T00:00:00Z",
        "destination": {"account_id": _O3_ACCOUNT, "region": _O3_REGION,
                        "network_available": True,
                        "provisioning_available": True, "compatible": True,
                        "restore_role_arn": _O3_RESTORE},
        "validation": {"description": "Mount volume and verify checksum",
                       "evidence_status": "declared",
                       "required_actions": [
                           {"principal_arn": _O3_RESTORE,
                            "action": "ec2:CreateVolume",
                            "resource_arn": "*"}]},
        "required_operations": [
            {"principal_arn": _O3_RECOVERY, "action": "kms:EnableKey",
             "resource_arn": _O3_KEY}]}
    return snapshot, contract


# --- hand-built composition fixture ----------------------------------------
def comp_configuration(n, attacker_key_idx=None, rp_types=None, depth=2):
    """N independent plans, each with its own key.

    Plan i is falsified iff the attacker can DisableKey key i (attacker
    holds the identity allow only for the keys in attacker_key_idx).
    Recovery holds no EnableKey/CancelKeyDeletion, so a disabled key
    stays falsified.  Key i's ARN sorts in creation order (suffixes
    111..1, 222..2, 333..3, ...), so sorted atom order is plan order.
    """
    suffixes = ["11111111-1111-1111-1111-111111111111",
                "22222222-2222-2222-2222-222222222222",
                "33333333-3333-3333-3333-333333333333",
                "44444444-4444-4444-4444-444444444444"]
    attacker_key_idx = set(range(n)) if attacker_key_idx is None else set(attacker_key_idx)
    rp_types = rp_types or {}
    keys, rps = [], []
    for i in range(n):
        keys.append(f"arn:aws:kms:{_O3_REGION}:{_O3_ACCOUNT}:key/{suffixes[i]}")
        rps.append(f"recovery-point::arn:aws:ec2:{_O3_REGION}::{_O3_ACCOUNT}:snapshot/snap-00{i+1}")
    restore = _o3_principal(_O3_RESTORE, ["ec2:CreateVolume", "kms:Decrypt"])
    restore["trust_policy"] = {"Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole",
         "Principal": {"Service": "backup.amazonaws.com"}}]}
    resources = [
        {"id": _O3_WORKLOAD, "type": "ebs_volume", "account_id": _O3_ACCOUNT,
         "region": _O3_REGION, "properties": {"state": "available"}},
        {"id": _O3_VAULT, "type": "backup_vault", "account_id": _O3_ACCOUNT,
         "region": _O3_REGION, "properties": {
             "locked": True, "lock_date": "2026-10-01T00:00:00Z",
             "lock_mode": "compliance", "access_policy_complete": True}},
    ]
    rels = []
    for i in range(n):
        resources.append(
            {"id": keys[i], "type": "kms_key", "account_id": _O3_ACCOUNT,
             "region": _O3_REGION, "properties": {
                 "state": "Enabled", "key_id": suffixes[i],
                 "key_spec": "SYMMETRIC_DEFAULT", "multi_region": False,
                 "Origin": "AWS_KMS", "key_policy_complete": True,
                 "grants_complete": True, "grants": [],
                 "key_policy": _o3_policy(
                     "kms:*",
                     Principal={"AWS": f"arn:aws:iam::{_O3_ACCOUNT}:root"})}})
        resources.append(
            {"id": rps[i], "type": "recovery_point", "account_id": _O3_ACCOUNT,
             "region": _O3_REGION, "properties": {
                 "arn": f"arn:aws:ec2:{_O3_REGION}:{_O3_ACCOUNT}:snapshot/snap-00{i+1}",
                 "resource_type": rp_types.get(i, "EBS"),
                 "status": "COMPLETED",
                 "created_at": "2026-10-10T23:30:00Z", "encrypted": True,
                 "restore_metadata": {"availabilityZone": "us-east-1a",
                                      "volumeType": "gp3"}}})
        rels.append({"source": rps[i], "target": keys[i], "kind": "encrypted_by"})
        rels.append({"source": rps[i], "target": _O3_VAULT, "kind": "stored_in"})
        rels.append({"source": _O3_WORKLOAD, "target": rps[i], "kind": "backed_up_by"})
    attacker = _o3_principal(_O3_ATTACKER, [])
    attacker["identity_policies"] = [_o3_policy(
        ["kms:DisableKey"], [keys[i] for i in sorted(attacker_key_idx)])]
    snapshot = {
        "account_id": _O3_ACCOUNT, "regions": [_O3_REGION],
        "collected_at": "2026-10-11T00:00:00Z", "source": "import",
        "resources": resources,
        "principals": [attacker,
                       _o3_principal(_O3_RECOVERY,
                                     ["backup:StartRestoreJob", "iam:PassRole"]),
                       restore],
        "relationships": rels, "gaps": []}
    contract = {
        "name": "Composition fixture", "workload_id": _O3_WORKLOAD,
        "compromised_principal_arn": _O3_ATTACKER,
        "recovery_principal_arn": _O3_RECOVERY, "backup_ids": rps,
        "required_key_ids": [], "rpo_minutes": 60,
        "incident_at": "2026-10-11T00:00:00Z",
        "destination": {"account_id": _O3_ACCOUNT, "region": _O3_REGION,
                        "network_available": True,
                        "provisioning_available": True, "compatible": True,
                        "restore_role_arn": _O3_RESTORE},
        "validation": {"description": "Mount volume and verify checksum",
                       "evidence_status": "declared",
                       "required_actions": [
                           {"principal_arn": _O3_RESTORE,
                            "action": "ec2:CreateVolume",
                            "resource_arn": "*"}]},
        "required_operations": []}
    bounds = {"attack_depth": depth, "recovery_depth": 8, "max_states": 20000,
              "timeout_seconds": 10}
    return {"payload": snapshot}, contract, bounds, keys, rps


# --- mutation helpers on the trap fixture ----------------------------------
def _trap():
    return load("demo-inventory.json")


def _res(payload, rid):
    return next(r for r in payload["resources"] if r["id"] == rid)


def _princ(payload, name):
    return next(p for p in payload["principals"] if p["name"] == name)


def _drop_statement(payload, principal_name, sid):
    stmts = _princ(payload, principal_name)["identity_policies"][0]["Statement"]
    _princ(payload, principal_name)["identity_policies"][0]["Statement"] = [
        s for s in stmts if s.get("Sid") != sid]


def _add_statement(payload, principal_name, stmt):
    _princ(payload, principal_name)["identity_policies"][0]["Statement"].append(stmt)


_TRAP_CONTRACT = lambda decrypt=None: make_contract(
    ["key-x", "key-c"], decrypt if decrypt is not None else [KEY_X, KEY_C])
_AUTH_ATOMS = [f"recovery_authority:{b}" for b in ("rp-a", "rp-b", "rp-c")]


def _case(name, snapshot, contract, bounds, expected, note=""):
    return {"name": name, "snapshot": snapshot, "contract": contract,
            "bounds": bounds, "expected": expected, "note": note}


def build_cases():
    cases = []
    E = lambda **kw: kw  # expected-dict shorthand

    # --- acceptance fixtures (tests/test_recoverability.py) ---
    cases.append(_case(
        "trap", _trap(), _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="violation_found", min_cost=1, min_atoms=["key:key-x"],
          killing_sets=[["key:key-x"]], witness_len=1,
          witness_step={"actions": {"kms:DisableKey", "kms:ScheduleKeyDeletion"},
                        "resource_id": "key-x"},
          attack_states=6, exhausted=True, unkillable_plan=None),
        "acceptance test 1"))
    cases.append(_case(
        "safe", load("demo-inventory-safe.json"),
        make_contract(["key-y", "key-c"], [KEY_Y, KEY_C]), BOUNDS4,
        E(verdict="holds_within_bounds", killing_sets=[], witness_len=None,
          attack_states=6, exhausted=True, unkillable_plan="rp-b"),
        "acceptance test 2"))
    cases.append(_case(
        "shared", load("demo-inventory-shared-role.json", shared_role=True),
        _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="violation_found", min_cost=1, min_atoms=["key:key-x"],
          killing_sets_contains=[["recovery_point:rp-a", "recovery_point:rp-b",
                                  "recovery_point:rp-c"]],
          falsifiable_superset={"recovery_point:rp-b", "recovery_point:rp-c"},
          witness_len=1,
          witness_step={"actions": {"kms:DisableKey", "kms:ScheduleKeyDeletion"},
                        "resource_id": "key-x"},
          attack_states=58, exhausted=True),
        "acceptance test 3"))
    cases.append(_case(
        "raw-trap", load_raw("demo-inventory.json"), _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="unknown", killing_sets=[], attack_states=1, exhausted=True,
          unknown_contains=["Unsupported KMS key type: key-c",
                            "Unsupported KMS key type: key-x"]),
        "acceptance test 5: incomplete evidence; true raw reasons are the "
        "unsupported-key-type reasons, not the double-wrap 'not collected' list"))
    cases.append(_case(
        "trap-maxstates1", _trap(), _TRAP_CONTRACT(),
        {**BOUNDS4, "max_states": 1},
        E(verdict="unknown", exhausted=False, attack_states=1,
          unknown_contains=["Analysis exceeded max_states"]),
        "test_state_budget_returns_unknown_with_reason"))
    snap = _trap()
    _drop_statement(snap["payload"], "RecoveryRole", "RestoreSubmission")
    cases.append(_case(
        "trap-maxstates1-cost0", snap, _TRAP_CONTRACT(),
        {**BOUNDS4, "max_states": 1},
        E(verdict="violation_found", min_cost=0,
          min_atoms=_AUTH_ATOMS, witness_len=0,
          unknown_contains=["Analysis exceeded max_states"]),
        "cost-0 violation beats the state budget (probed precedence)"))
    cases.append(_case(
        "trap-depth0", _trap(), _TRAP_CONTRACT(), {**BOUNDS4, "attack_depth": 0},
        E(verdict="holds_within_bounds", killing_sets=[], attack_states=1,
          exhausted=True),
        "no falsification within a zero bound; plans initially satisfied"))

    # --- cost-0 violations (authority / destination / validation) ---
    snap = _trap()
    _drop_statement(snap["payload"], "RecoveryRole", "RestoreSubmission")
    cases.append(_case(
        "trap-no-srj", snap, _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="violation_found", min_cost=0, min_atoms=_AUTH_ATOMS,
          witness_len=0),
        "authority falsified in the initial state"))
    snap = _trap()
    _drop_statement(snap["payload"], "RecoveryRole", "PassRestoreRole")
    cases.append(_case(
        "trap-no-passrole", snap, _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="violation_found", min_cost=0, min_atoms=_AUTH_ATOMS,
          witness_len=0),
        "authority falsified in the initial state"))
    snap = _trap()
    _princ(snap["payload"], "RecoveryRole")["trust_policy"] = {
        "Version": "2012-10-17", "Statement": []}
    cases.append(_case(
        "trap-dest-untrusted", snap, _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="violation_found", min_cost=0,
          min_atoms=[f"destination:{RECOVERY}"], witness_len=0),
        "destination falsified in the initial state (empty trust)"))
    snap = _trap()
    _add_statement(snap["payload"], "RecoveryRole",
                   {"Sid": "DenyDecryptX", "Effect": "Deny",
                    "Action": ["kms:Decrypt"], "Resource": [KEY_X]})
    cases.append(_case(
        "trap-validation-deny-x", snap, make_contract(["key-x", "key-c"], [KEY_X]),
        BOUNDS4,
        E(verdict="violation_found", min_cost=0,
          min_atoms=["validation_contract:i-payments"], witness_len=0),
        "validation falsified in the initial state; 1 denied action"))
    snap = _trap()
    _add_statement(snap["payload"], "RecoveryRole",
                   {"Sid": "DenyDecryptXY", "Effect": "Deny",
                    "Action": ["kms:Decrypt"], "Resource": [KEY_X, KEY_C]})
    cases.append(_case(
        "trap-validation-deny-xy", snap, _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="violation_found", min_cost=0,
          min_atoms=["validation_contract:i-payments"], witness_len=0),
        "validation falsified in the initial state; 2 denied actions"))
    snap = _trap()
    _add_statement(snap["payload"], "DevOpsRole",
                   {"Sid": "TamperKeyPolicy", "Effect": "Allow",
                    "Action": ["kms:PutKeyPolicy"], "Resource": [KEY_X]})
    cases.append(_case(
        "trap-putkeypolicy", snap, _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="violation_found", min_cost=1, witness_len=1,
          min_atoms=None,  # tie: [key:key-x] vs [validation_contract], both cost 1
          killing_sets_contains=[["key:key-x"], ["validation_contract:i-payments"]]),
        "PutKeyPolicy falsifies validation at cost 1; ties key:key-x at cost 1"))

    # --- recovery-point type / association / missing evidence ---
    snap = _trap()
    for rid in ("rp-a", "rp-b", "rp-c"):
        _res(snap["payload"], rid)["properties"]["resource_type"] = "RDS"
    cases.append(_case(
        "trap-rds-all-depth0", snap, _TRAP_CONTRACT(),
        {**BOUNDS4, "attack_depth": 0},
        E(verdict="unknown", killing_sets=[]),
        "all plans unknown, none falsifiable within the bound"))
    cases.append(_case(
        "trap-rds-all-depth4", snap, _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="violation_found", min_cost=1, min_atoms=["key:key-x"],
          witness_len=1),
        "unknown recovery-point atoms do not block a real witness"))
    snap = _trap()
    _res(snap["payload"], "rp-a")["properties"]["resource_type"] = "RDS"
    cases.append(_case(
        "trap-rds-single", snap, _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="violation_found", min_cost=1, min_atoms=["key:key-x"],
          witness_len=1),
        "one unknown plan does not block the shared-key witness"))
    snap = _trap()
    _res(snap["payload"], "rp-a")["properties"]["resource_type"] = "RDS"
    cases.append(_case(
        "trap-single-rp-rds-depth0", snap,
        make_contract(["key-x", "key-c"], [KEY_X, KEY_C], backup_ids=["rp-a"]),
        {**BOUNDS4, "attack_depth": 0},
        E(verdict="unknown", killing_sets=[]),
        "single unknown plan, no satisfied plan, no killing set -> "
        "unknown (rule e': unknown needs BOTH no killing set and no "
        "satisfied plan)"))
    snap = _trap()
    _res(snap["payload"], "rp-b")["properties"]["resource_type"] = "RDS"
    _res(snap["payload"], "rp-c")["properties"]["resource_type"] = "RDS"
    cases.append(_case(
        "trap-single-rp-other-rds-depth0", snap,
        make_contract(["key-x", "key-c"], [KEY_X, KEY_C], backup_ids=["rp-a"]),
        {**BOUNDS4, "attack_depth": 0},
        E(verdict="holds_within_bounds", killing_sets=[]),
        "unknown atoms on non-contract RPs do not poison the verdict"))
    snap = load("demo-inventory-safe.json")
    _res(snap["payload"], "rp-b")["properties"]["resource_type"] = "RDS"
    cases.append(_case(
        "safe-rds-rpb", snap, make_contract(["key-y", "key-c"], [KEY_Y, KEY_C]),
        BOUNDS4,
        E(verdict="holds_within_bounds", unkillable_plan="rp-b"),
        "one unknown plan, another plan satisfied with no falsifiable atoms"))
    snap = _trap()
    snap["payload"]["resources"] = [r for r in snap["payload"]["resources"]
                                    if r["id"] != "rp-b"]
    cases.append(_case(
        "trap-missing-rp", snap, _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="violation_found", min_cost=1, witness_len=1,
          min_atoms=None,  # 3-way tie at cost 1 (see killing_sets_contains)
          killing_sets_contains=[
              ["recovery_authority:rp-b", "key:key-x"],
              ["key:key-x", "recovery_point:rp-b"],
              ["key:key-x", "association:rp-b"]]),
        "missing RP falsifies its plan's recovery-point, authority and "
        "association atoms at cost 0, but the plan carries no key atoms, "
        "so every killing set pairs one of those with key:key-x"))
    snap = _trap()
    for rel in snap["payload"]["relationships"]:
        if rel.get("kind") == "backed_up_by":
            rel["source"] = "i-other"
    cases.append(_case(
        "trap-assoc-wrong", snap, _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="violation_found", min_cost=1, min_atoms=["key:key-x"],
          witness_len=1),
        "association atoms unknown, shared-key witness still realizes"))
    snap = _trap()
    snap["payload"]["resources"] = [r for r in snap["payload"]["resources"]
                                    if r["id"] != "i-payments"]
    cases.append(_case(
        "trap-missing-workload", snap, _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="unknown",
          unknown_contains=["Contract workload resource was not collected"]),
        "structural gap dominates even a verified witness"))
    snap = _trap()
    snap["payload"]["principals"] = [p for p in snap["payload"]["principals"]
                                     if p["name"] != "RecoveryRole"]
    cases.append(_case(
        "trap-missing-recovery", snap, _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="unknown",
          unknown_contains=["Required recovery principal not collected: "
                            + RECOVERY]),
        "structural gap"))
    snap = _trap()
    snap["payload"]["principals"] = [p for p in snap["payload"]["principals"]
                                     if p["name"] != "DevOpsRole"]
    cases.append(_case(
        "trap-missing-compromised", snap, _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="unknown",
          unknown_contains=["Required compromised principal not collected: "
                            + DEVOPS]),
        "structural gap"))
    snap = _trap()
    snap["payload"]["resources"] = [r for r in snap["payload"]["resources"]
                                    if r["id"] != "key-x"]
    cases.append(_case(
        "trap-missing-key", snap, _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="unknown",
          unknown_contains=["Required key not collected: key-x"]),
        "structural gap"))
    snap = _trap()
    snap["payload"].pop("collected_at", None)
    cases.append(_case(
        "trap-no-collected-at", snap, _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="unknown",
          unknown_contains=["Inventory collection time missing"]),
        "structural gap"))
    snap = _trap()
    _res(snap["payload"], "key-x")["properties"].pop("state", None)
    cases.append(_case(
        "trap-key-no-state", snap, _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="unknown"),
        "key state missing -> key atom unknown, no satisfied plan"))
    snap = _trap()
    contract = _TRAP_CONTRACT()
    contract["destination"].update({"compatible": False, "network_available": False,
                                   "provisioning_available": False})
    cases.append(_case(
        "trap-dest-flags", snap, contract, BOUNDS4,
        E(verdict="violation_found", min_cost=0,
          min_atoms=[f"destination:{RECOVERY}"], witness_len=0),
        "CORRECTED 2026-12-07: destination flags DO falsify (each false "
        "flag is a cost-0 falsification); the earlier 'no effect' probe "
        "reading was wrong"))
    snap = _trap()
    _res(snap["payload"], "vault-main")["properties"]["access_policy_complete"] = False
    cases.append(_case(
        "trap-vault-coverage", snap, _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="violation_found", min_cost=1, min_atoms=["key:key-x"],
          witness_len=1,
          unknown_contains=["Backup vault access policy coverage unverified"]),
        "violation with attack-unknown reasons listed (probed)"))
    snap = _trap()
    _princ(snap["payload"], "DevOpsRole")["coverage"]["identity_policies_complete"] = False
    cases.append(_case(
        "trap-attacker-coverage", snap, _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="unknown"),
        "attacker actions unverifiable -> no witness, unknown"))
    snap = load("demo-inventory-safe.json")
    _princ(snap["payload"], "RecoveryRole")["coverage"]["identity_policies_complete"] = False
    cases.append(_case(
        "safe-recovery-coverage", snap,
        make_contract(["key-y", "key-c"], [KEY_Y, KEY_C]), BOUNDS4,
        E(verdict="unknown"),
        "recovery authorizations unverifiable, no satisfied plan"))
    snap = _trap()
    _princ(snap["payload"], "RecoveryRole")["coverage"]["identity_policies_complete"] = False
    cases.append(_case(
        "trap-recovery-coverage", snap, _TRAP_CONTRACT(), BOUNDS4,
        E(verdict="unknown"),
        "CORRECTED 2026-12-07: with recovery identity coverage incomplete "
        "the post-attack key repair is unknown, so key:key-x is NOT "
        "falsifiable and no killing set exists -- both sides agree unknown. "
        "The earlier 'witness beats atom-unknowns' reading was wrong for "
        "this shape: the witness never forms."))

    # --- O3 fixtures (gate17-discharge-work/test_o3_findings.py) ---
    snap, contract = o3_configuration()
    cases.append(_case(
        "o3-holds", {"payload": snap}, contract, BOUNDS_O3,
        E(verdict="holds_within_bounds", killing_sets=[], attack_states=1,
          exhausted=True, unkillable_plan=_O3_RP),
        "O3 holds fixture: 1 plan, 6 atoms, no attacks"))
    snap, contract = o3_configuration(state="Disabled")
    cases.append(_case(
        "o3-key-disabled", {"payload": snap}, contract, BOUNDS_O3,
        E(verdict="holds_within_bounds", killing_sets=[]),
        "initially-Disabled key is repairable (test_engine.py:129)"))
    snap, contract = o3_configuration(attacks=["ec2:DescribeVolumes", "kms:DisableKey"])
    cases.append(_case(
        "o3-attacker-disablekey", {"payload": snap}, contract, BOUNDS_O3,
        E(verdict="holds_within_bounds", killing_sets=[]),
        "identity allow alone cannot bypass the key policy (probed)"))
    snap, contract = o3_configuration(
        attacks=["backup:DeleteRecoveryPoint",
                 "backup:DeleteBackupVaultLockConfiguration"],
        lock_date="2026-10-20T00:00:00Z")
    snap["resources"][2]["properties"]["lock_mode"] = "compliance_grace"
    cases.append(_case(
        "o3-grace", {"payload": snap}, contract, BOUNDS_O3,
        E(verdict="violation_found", min_cost=2,
          min_atoms=[f"recovery_point:{_O3_RP}"], witness_len=2,
          witness_step_set={("backup:DeleteBackupVaultLockConfiguration", _O3_VAULT),
                            ("backup:DeleteRecoveryPoint", _O3_RP)}),
        "grace period: lock removal then deletion (test_engine.py:119)"))
    snap, contract = o3_configuration(
        attacks=["backup:DeleteRecoveryPoint",
                 "backup:DeleteBackupVaultLockConfiguration"],
        lock_date="2026-10-20T00:00:00Z")
    snap["resources"][2]["properties"]["lock_mode"] = "compliance_grace"
    cases.append(_case(
        "o3-grace-depth1", {"payload": snap}, contract,
        {**BOUNDS_O3, "attack_depth": 1},
        E(verdict="holds_within_bounds", killing_sets=[]),
        "2-step sequence does not fit in a depth-1 bound"))
    snap, contract = o3_configuration(
        attacks=["backup:DeleteRecoveryPoint",
                 "backup:DeleteBackupVaultLockConfiguration"])
    cases.append(_case(
        "o3-immutable", {"payload": snap}, contract, BOUNDS_O3,
        E(verdict="holds_within_bounds", killing_sets=[], attack_states=1,
          exhausted=True),
        "immutable vault blocks deletion (test_engine.py:111)"))
    snap, contract = o3_configuration(state="PendingDeletion")
    snap["principals"][1]["identity_policies"] = [_o3_policy(
        ["backup:StartRestoreJob", "iam:PassRole", "kms:CancelKeyDeletion"])]
    cases.append(_case(
        "o3-pending-no-enable", {"payload": snap}, contract, BOUNDS_O3,
        E(verdict="violation_found", min_cost=0,
          min_atoms=[f"key:{_O3_KEY}"], witness_len=0),
        "cancel without enable falsifies the key at cost 0 "
        "(test_engine.py:136-142)"))

    # --- composition fixtures (hand-built, hand-computed) ---
    snap, contract, bounds, keys, rps = comp_configuration(2, depth=1)
    cases.append(_case(
        "comp-2plan-depth1", snap, contract, bounds,
        E(verdict="holds_within_bounds",
          killing_sets=[[f"key:{keys[0]}", f"key:{keys[1]}"]],
          min_cost=2, witness_len=None),
        "killing set exists but composition needs 2 steps > depth 1"))
    snap, contract, bounds, keys, rps = comp_configuration(2, depth=2)
    cases.append(_case(
        "comp-2plan-depth2", snap, contract, bounds,
        E(verdict="violation_found", min_cost=2,
          min_atoms=[f"key:{k}" for k in keys], witness_len=2,
          witness_step_set={("kms:DisableKey", keys[0]),
                            ("kms:DisableKey", keys[1])}),
        "same fixture at depth 2: 2-step witness"))
    snap, contract, bounds, keys, rps = comp_configuration(3, depth=3)
    cases.append(_case(
        "comp-3plan-depth3", snap, contract, bounds,
        E(verdict="violation_found", min_cost=3,
          min_atoms=[f"key:{k}" for k in keys], witness_len=3,
          witness_step_set={("kms:DisableKey", keys[0]),
                            ("kms:DisableKey", keys[1]),
                            ("kms:DisableKey", keys[2])}),
        "composition order: 3 independent keys, 3-step witness"))
    snap, contract, bounds, keys, rps = comp_configuration(
        3, attacker_key_idx=[0], rp_types={1: "RDS", 2: "RDS"}, depth=2)
    cases.append(_case(
        "comp-1falsified-2unknown", snap, contract, bounds,
        E(verdict="unknown", killing_sets=[]),
        "1 falsifiable plan + 2 unknown plans with no falsifiable atoms: "
        "no hitting set, no satisfied plan -> unknown"))
    return cases


if __name__ == "__main__":
    for c in build_cases():
        print(f"{c['name']:32s} {c['expected'].get('verdict')}")
    print(f"{len(build_cases())} cases")
