"""Fail-closed decoder for the documented, fixed complete-policy input family.

This is an explicit grammar, not a general IAM evaluator. No fixture generator,
production engine or other reference implementation is imported.
"""
import json
from .policy_kernel import Spec


class UnsupportedSource(ValueError):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def require(condition, reason):
    if not condition:
        raise UnsupportedSource(reason)


def allow(action, resource="*", **extra):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def decode(source):
    """Derive Spec only after validating every supplied field against the grammar.

    List order of resources, relationships and principals is immaterial. All
    other spelling/ordering is intentionally exact; extra fields are refused.
    """
    try:
        return _decode(source)
    except (KeyError, TypeError, IndexError, StopIteration, ValueError, AttributeError) as error:
        if isinstance(error, UnsupportedSource):
            raise
        raise UnsupportedSource(f"Malformed or out-of-fragment source: {error}") from error


def _decode(source):
    snapshot, contract, bounds = (source[key] for key in ("snapshot", "contract", "bounds"))
    account, regions = snapshot["account_id"], snapshot["regions"]
    require(isinstance(account, str) and len(account) == 12 and account.isdigit(), "Account")
    require(isinstance(regions, list) and len(regions) == 1 and isinstance(regions[0], str), "Region")
    region = regions[0]
    workload = contract["workload_id"]
    parent, responder = contract["compromised_principal_arn"], contract["recovery_principal_arn"]
    service = contract["destination"]["restore_role_arn"]
    principals = snapshot["principals"]
    identities = [p["arn"] for p in principals]
    require(len(identities) == len(set(identities)) == 4, "Four distinct roles required")
    require(len({parent, responder, service}) == 3 and {parent, responder, service} <= set(identities), "Required roles")
    child, = set(identities) - {parent, responder, service}
    require(all(role.startswith(f"arn:aws:iam::{account}:role/") for role in identities), "Same-account roles")
    require(workload.startswith(f"arn:aws:ec2:{region}:{account}:volume/"), "Workload identity")
    backups = tuple(contract["backup_ids"])
    require(len(backups) == len(set(backups)) == 2, "Two distinct backups required")
    resources = snapshot["resources"]
    by_id = {r["id"]: r for r in resources}
    require(len(by_id) == len(resources), "Duplicate resource identity")
    keys = tuple(sorted(r["id"] for r in resources if r["type"] == "kms_key"))
    require(1 <= len(keys) <= 2 and all(key.startswith(f"arn:aws:kms:{region}:{account}:key/") for key in keys), "Physical keys")
    vaults = [r["id"] for r in resources if r["type"] == "backup_vault"]
    require(len(vaults) == 1 and vaults[0].startswith(f"arn:aws:backup:{region}:{account}:backup-vault:"), "Vault")
    vault = vaults[0]
    encrypted = [r for r in snapshot["relationships"] if r["kind"] == "encrypted_by"]
    require(len(encrypted) == 2 and {r["source"] for r in encrypted} == set(backups), "Unique backup encryption edges")
    targets = {r["source"]: r["target"] for r in encrypted}
    require(set(targets.values()) <= set(keys), "Unknown physical encryption key")
    slots = tuple(keys.index(targets[b]) for b in backups)
    timing = bounds["containment_timing"]
    recovery = timing["recovery"]
    held = timing["initial_attacker_role_arns"]
    require(held in ([parent], [parent, child]), "Initial held sessions")
    delay = timing["operation_delays"]["iam:PutRolePolicy"]["max_ticks"]
    lag = timing["observation_lag_ticks"]
    require(type(delay) is int and delay in (0, 1) and type(lag) is int and lag in (0, 1), "Delay/lag domain")
    restores = recovery["restore_outcomes"]
    require(restores in (["COMPLETED"], ["COMPLETED", "FAILED"]), "Restore outcome domain")
    spec = Spec(keys, (parent, child), responder, workload, backups, slots,
                held=3 if len(held) == 2 else 1, delay=delay, lag=lag, restores=tuple(restores))

    def resource(identity, kind, properties):
        return {"id": identity, "type": kind, "account_id": account, "region": region, "properties": properties}

    expected_resources = [resource(workload, "ebs_volume", {"state": "available"})]
    expected_resources += [resource(key, "kms_key", {
        "state": "Enabled", "key_spec": "SYMMETRIC_DEFAULT", "multi_region": False, "Origin": "AWS_KMS",
        "key_policy": {"Statement": [allow("kms:*", Principal={"AWS": f"arn:aws:iam::{account}:root"})]},
        "key_policy_complete": True, "grants_complete": True, "grants": []}) for key in keys]
    expected_resources.append(resource(vault, "backup_vault", {"locked": True, "lock_mode": "compliance",
        "lock_date": "2026-10-01T00:00:00+00:00", "access_policy_complete": True}))
    for backup in backups:
        arn = by_id[backup]["properties"]["arn"]
        require(arn.startswith(f"arn:aws:ec2:{region}:{account}:snapshot/") and backup == "recovery-point::" + arn, "Backup identity")
        expected_resources.append(resource(backup, "recovery_point", {"arn": arn, "resource_type": "EBS",
            "status": "COMPLETED", "created_at": "2026-10-10T23:30:00+00:00", "encrypted": True,
            "restore_metadata": {"availabilityZone": region + "a", "volumeType": "gp3", "volumeSize": "8"}}))

    coverage = {"identity_policies_complete": True, "boundary_complete": True, "trust_complete": True,
                "session_policies": "absent", "scp": "absent", "rcp": "absent"}

    def principal(identity, statements, trust=()):
        return {"arn": identity, "account_id": account, "identity_policies": [{"Statement": statements}],
                "trust_policy": {"Statement": list(trust)}, "session_policies": [], "coverage": coverage}

    expected_principals = [
        principal(parent, [allow("kms:DisableKey"), allow("sts:AssumeRole", child)]),
        principal(child, [allow("kms:DisableKey")], [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": parent}}]),
        principal(responder, [allow("iam:PutRolePolicy", [parent, child]), allow([
            "kms:EnableKey", "kms:CancelKeyDeletion", "backup:StartRestoreJob", "iam:PassRole", "backup:DescribeRestoreJob"])]),
        principal(service, [allow(["ec2:CreateVolume", "kms:Decrypt"])], [
            {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "backup.amazonaws.com"}}])]
    expected_relations = [edge for backup in backups for edge in (
        {"source": workload, "target": backup, "kind": "backed_up_by"},
        {"source": backup, "target": targets[backup], "kind": "encrypted_by"},
        {"source": backup, "target": vault, "kind": "stored_in"})]
    expected_snapshot = {"account_id": account, "regions": [region], "source": "import",
        "collected_at": "2026-10-11T00:00:00+00:00", "gaps": [], "resources": expected_resources,
        "principals": expected_principals, "relationships": expected_relations}
    expected_contract = {"name": "Generated reference-only recovery contract", "workload_id": workload,
        "compromised_principal_arn": parent, "recovery_principal_arn": responder, "backup_ids": list(backups),
        "required_key_ids": [], "incident_at": "2026-10-11T00:00:00+00:00", "rpo_minutes": 60,
        "destination": {"account_id": account, "region": region, "restore_role_arn": service,
            "network_available": True, "provisioning_available": True, "compatible": True},
        "validation": {"description": "Declared model-only application success predicate", "evidence_status": "declared",
            "required_actions": [{"principal_arn": service, "action": "ec2:CreateVolume", "resource_arn": "*"}]},
        "required_operations": []}
    interval = {"min_ticks": 0, "max_ticks": delay}
    expected_timing = {"tick_seconds": 1.0, "horizon_ticks": 4,
        "operation_delays": {op: interval for op in ("iam:PutRolePolicy", "kms:CancelKeyDeletion", "kms:EnableKey")},
        "observation_lag_ticks": lag, "observation_fields": ["keys", "deleted", "denied_roles"],
        "initial_attacker_role_arns": held, "sessions_complete": True,
        "assumptions_reference": "Generated joint finite-model assumptions; not AWS measurements",
        "max_belief_states": 10000, "recovery_containment": "strategy_specific",
        "recovery": {"deadline_ticks": 12, "sessions_valid_through_tick": 32,
            "operation_delays": {op: interval for op in ("sts:AssumeRole", "kms:CancelKeyDeletion", "kms:EnableKey",
                "backup:StartRestoreJob", "backup:WaitForRestoreCompletion", "application:Validate")},
            "observation_fields": ["keys", "deleted", "denied_roles", "restore_jobs", "application_validation"],
            "restore_outcomes": restores, "validation_outcomes": ["passed"],
            "assumptions_reference": "Generated serial recovery assumptions; not a provider guarantee"}}
    expected = {"snapshot": expected_snapshot, "contract": expected_contract,
        "bounds": {"attack_depth": 1, "recovery_depth": 8, "max_states": 200000, "timeout_seconds": 60,
                   "containment_timing": expected_timing, "strategy_certificate": True}}
    # Compare the complete documents, including fields not read above. Nothing
    # unknown is silently discarded; JSON comparison also distinguishes bool/int.
    normalized = {**source, "snapshot": dict(snapshot)}
    for field in ("resources", "principals", "relationships"):
        normalized["snapshot"][field] = sorted(snapshot[field], key=canonical)
        expected_snapshot[field] = sorted(expected_snapshot[field], key=canonical)
    require(canonical(normalized) == canonical(expected), "Source differs from the closed policy grammar")
    return spec
