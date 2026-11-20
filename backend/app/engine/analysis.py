"""Resource-aware bounded attack exploration and repair/restore planning.

This engine operates on imported/collected AWS facts, never seeded scenarios.
Finite operation templates and evidence bounds are exported with every result.
"""
from __future__ import annotations

from collections import OrderedDict, deque
from copy import deepcopy
from dataclasses import dataclass, replace
from datetime import timedelta
import hashlib
import json
from time import monotonic
from typing import Any

from .inventory import Inventory, arn, prop, timestamp
from .policy import Authorizer, Decision, account, document, evaluate_document

VERSION = "1.5.0"
OPERATION_SCOPE = ["sts:AssumeRole", "kms:DisableKey", "kms:ScheduleKeyDeletion",
                   "kms:PutKeyPolicy (deny trusted principals template)", "kms:CancelKeyDeletion", "kms:EnableKey",
                   "backup:DeleteRecoveryPoint", "backup:DeleteBackupVaultLockConfiguration",
                   "ec2:DeleteSnapshot", "iam:PutRolePolicy (deny-all template)",
                   "iam:UpdateAssumeRolePolicy (add compromised principal template)",
                   "iam:DeleteRolePermissionsBoundary", "backup:StartRestoreJob", "iam:PassRole"]
REFERENCES = [
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html",
    "https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html",
    "https://docs.aws.amazon.com/kms/latest/APIReference/API_CancelKeyDeletion.html",
    "https://docs.aws.amazon.com/kms/latest/APIReference/API_ScheduleKeyDeletion.html",
    "https://docs.aws.amazon.com/aws-backup/latest/devguide/vault-lock.html",
    "https://docs.aws.amazon.com/aws-backup/latest/devguide/restoring-a-backup.html",
    "https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html",
]


@dataclass(frozen=True)
class State:
    keys: tuple[tuple[str, str], ...]
    deleted: frozenset[str] = frozenset()
    unlocked: frozenset[str] = frozenset()
    denied_roles: frozenset[str] = frozenset()
    denied_keys: frozenset[str] = frozenset()
    attacker_roles: frozenset[str] = frozenset()
    changed_trust: frozenset[str] = frozenset()
    removed_boundaries: frozenset[str] = frozenset()

    def key(self, identity: str) -> str:
        return dict(self.keys).get(identity, "Unknown")

    def key_update(self, identity: str, status: str) -> State:
        keys = dict(self.keys)
        keys[identity] = status
        return replace(self, keys=tuple(sorted(keys.items())))


def _step(actor: str, action: str, resource: str, effect: str, **extra) -> dict:
    return {"actor": actor, "action": action, "resource_id": resource, "effect": effect, **extra}


def _hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str, separators=(",", ":")).encode()).hexdigest()


def _context_token(value: Any):
    """Freeze supported context values without conflating their Python types.

    Policy conditions treat collections conservatively and stringify scalar
    values. A string that resembles a collection must therefore never share a
    memoized decision with that collection. Exotic values bypass the cache.
    """
    if type(value) is float:
        # Equality collapses signed zero, while StringEquals conditions see
        # distinct string forms. hex() preserves the scalar's exact identity.
        return (float, value.hex())
    if value is None or type(value) in {str, bool, int}:
        return (type(value), value)
    if type(value) is dict:
        return (dict, frozenset((_context_token(k), _context_token(v)) for k, v in value.items()))
    if type(value) in {list, tuple}:
        return (type(value), tuple(_context_token(v) for v in value))
    if type(value) in {set, frozenset}:
        return (type(value), frozenset(_context_token(v) for v in value))
    raise TypeError("Context value cannot be memoized exactly")


class LimitReached(Exception):
    pass


class Model:
    def __init__(self, snapshot: dict, contract: dict, bounds: dict):
        self.inventory = Inventory(snapshot)
        self.certificate_source = (snapshot, contract, bounds) if bounds.get("strategy_certificate") is True else None
        self.contract = contract
        self.bounds = {"attack_depth": 3, "recovery_depth": 8, "max_states": 20000, "timeout_seconds": 60,
                       **(bounds or {})}
        for key, lo, hi in [("attack_depth", 0, 6), ("recovery_depth", 1, 16), ("max_states", 1, 200000)]:
            try:
                self.bounds[key] = max(lo, min(hi, int(self.bounds[key])))
            except (TypeError, ValueError):
                raise ValueError(f"Invalid analysis bound: {key}") from None
        self.bounds["timeout_seconds"] = max(.01, min(300, float(self.bounds["timeout_seconds"])))
        self.deadline = monotonic() + self.bounds["timeout_seconds"]
        self.visited = 0
        self.recovery_queries = 0
        self.recovery_full_queries = 0
        self.recovery_existential_queries = 0
        self.recovery_full_cache_hits = 0
        self.recovery_existential_cache_hits = 0
        self.recovery_alternatives_checked = 0
        self.unknown = set()
        self.last_attack_unknown: set[str] = set()
        self.compromised = contract.get("compromised_principal_arn", "")
        self.recovery = contract.get("recovery_principal_arn", "")
        self.independent = contract.get("independent_recovery_principal_arn")
        self.restore_role = contract.get("destination", {}).get("restore_role_arn")
        self.trusted = frozenset(p for p in (self.recovery, self.independent) if p and p != self.compromised)
        self.protected = set(self.trusted) | ({self.restore_role} if self.restore_role else set())
        self.backups = list(dict.fromkeys(contract.get("backup_ids", [])))
        self.key_ids = set()
        for b in self.backups:
            for k in self.inventory.backup_keys(b, contract.get("required_key_ids", [])):
                resource = self.inventory.get(k)
                self.key_ids.add(resource["id"] if resource else k)
        self.roles = sorted(p for p in self.inventory.principals if ":role/" in p)
        initial_keys = []
        for identity in sorted(self.key_ids):
            resource = self.inventory.get(identity)
            key_state = str(prop(resource or {}, "state", "KeyState", default="Unknown"))
            canonical = {"enabled": "Enabled", "disabled": "Disabled", "pending_deletion": "PendingDeletion",
                         "pendingdeletion": "PendingDeletion", "deleted": "Deleted"}.get(key_state.lower(), key_state)
            initial_keys.append((identity, canonical))
        self.initial = State(tuple(initial_keys), attacker_roles=frozenset({self.compromised}) if self.compromised else frozenset())
        self._auth_cache: OrderedDict[tuple, Authorizer] = OrderedDict()
        self._decision_cache: OrderedDict[tuple, Decision] = OrderedDict()
        self._restore_check_cache: OrderedDict[tuple, tuple[str, tuple[str, ...], str | None]] = OrderedDict()
        self._backup_key_cache: dict[str, tuple[str, ...]] = {}
        self._key_state_cache: OrderedDict[int, tuple[tuple, dict[str, str]]] = OrderedDict()
        self._freshness_cache: dict[str, dict] = {}
        self._recovery_cache: dict[State, tuple[str, list[dict]]] = {}
        self._recovery_capability_cache: dict[State, tuple[str, list[dict]]] = {}

    @staticmethod
    def policy_state(state: State) -> tuple:
        # These are exactly the fields used when constructing Authorizer.
        # Physical key state, vault lock and deletion do not change policies.
        return (state.denied_roles, state.denied_keys, state.changed_trust, state.removed_boundaries)

    @staticmethod
    def _remember(cache: OrderedDict, token: tuple, value):
        # Eviction affects work only; it never changes the explored graph or
        # the recovery/authorization answer. Bound memory for large accounts.
        cache[token] = value
        cache.move_to_end(token)
        if len(cache) > 8192:
            cache.popitem(last=False)

    def backup_key_ids(self, backup: dict) -> tuple[str, ...]:
        """Canonical immutable dependencies used by restore-state cache keys."""
        backup_id = backup["id"]
        if backup_id not in self._backup_key_cache:
            keys = self.inventory.backup_keys(backup_id, self.contract.get("required_key_ids", []))
            self._backup_key_cache[backup_id] = tuple(
                (resource["id"] if (resource := self.inventory.get(key)) else key) for key in keys)
        return self._backup_key_cache[backup_id]

    def key_states(self, state: State) -> dict[str, str]:
        # State.keys is immutable. Retaining the tuple alongside its identity
        # prevents object-id reuse from matching a different physical state.
        token = id(state.keys)
        cached = self._key_state_cache.get(token)
        if cached is not None and cached[0] is state.keys:
            self._key_state_cache.move_to_end(token)
            return cached[1]
        result = dict(state.keys)
        self._key_state_cache[token] = (state.keys, result)
        if len(self._key_state_cache) > 64:
            self._key_state_cache.popitem(last=False)
        return result

    def check_limit(self):
        if monotonic() > self.deadline:
            raise LimitReached("Analysis exceeded timeout_seconds")
        if self.visited >= self.bounds["max_states"]:
            raise LimitReached("Analysis exceeded max_states")

    def structural_gaps(self) -> list[str]:
        issues = []
        for label, identity in (("compromised", self.compromised), ("recovery", self.recovery)):
            if not identity:
                issues.append(f"Declared {label} principal is missing")
            elif identity not in self.inventory.principals:
                issues.append(f"Required {label} principal not collected: {identity}")
        if self.recovery == self.compromised:
            issues.append("Recovery principal is compromised; independent trusted recovery contract required")
        if not self.backups:
            issues.append("No recovery alternatives were selected")
        if self.inventory.collected_at is None:
            issues.append("Inventory collection time missing")
        if self.contract.get("workload_id") not in self.inventory.resources:
            issues.append("Contract workload resource was not collected")
        return issues

    def authorizer(self, state: State) -> Authorizer:
        policy_state = self.policy_state(state)
        if policy_state in self._auth_cache:
            self._auth_cache.move_to_end(policy_state)
            return self._auth_cache[policy_state]
        principals = dict(self.inventory.principals)
        resources = dict(self.inventory.resources)
        # Policy documents are read-only input; copy only mutated principals
        # and keys instead of copying the entire account for every state.
        for identity in state.denied_roles | state.removed_boundaries | state.changed_trust:
            if identity in principals:
                principals[identity] = deepcopy(principals[identity])
        for identity in state.denied_keys:
            if identity in resources:
                resources[identity] = deepcopy(resources[identity])
        for p in state.denied_roles:
            if p in principals:
                principals[p]["_denied"] = True
        for p in state.removed_boundaries:
            if p in principals:
                principals[p].pop("permissions_boundary", None)
        for p in state.changed_trust:
            if p in principals:
                trust = document(principals[p].get("trust_policy")) or {"Version": "2012-10-17", "Statement": []}
                if isinstance(trust, dict):
                    statements = trust.get("Statement", [])
                    trust["Statement"] = (statements if isinstance(statements, list) else [statements]) + [
                        {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": self.compromised}}]
                    principals[p]["trust_policy"] = trust
        for k in state.denied_keys:
            resource = resources.get(k)
            if resource:
                policy = document(resource.get("properties", {}).get("key_policy"))
                if isinstance(policy, dict):
                    statements = policy.get("Statement", [])
                    policy["Statement"] = (statements if isinstance(statements, list) else [statements]) + [
                        {"Sid": "ModeledRecoveryDeny", "Effect": "Deny", "Action": "kms:*", "Resource": "*",
                         "Principal": {"AWS": sorted(self.protected)}}]
                    resource["properties"]["key_policy"] = policy
        auth = Authorizer(principals, resources)
        # Keep recently used policy views instead of permanently retaining
        # the first 32 probes. Exact policy-state keys preserve authority;
        # eviction affects rebuilding work only, never solver branches.
        self._auth_cache[policy_state] = auth
        if len(self._auth_cache) > 32:
            self._auth_cache.popitem(last=False)
        return auth

    def context(self, principal: str, extra: dict | None = None) -> dict:
        return {**self.inventory.principals.get(principal, {}).get("request_context", {}), **(extra or {})}

    def authorize(self, state: State, actor: str, action: str, resource_id: str,
                  context: dict | None = None) -> Decision:
        merged_context = self.context(actor, context)
        try:
            token = ("authorize", self.policy_state(state), actor, action, resource_id,
                     _context_token(merged_context))
        except (TypeError, RecursionError):
            token = None
        if token is not None and token in self._decision_cache:
            self._decision_cache.move_to_end(token)
            return self._decision_cache[token]
        is_backup = action.lower().startswith("backup:")
        resource = (self.inventory.get(resource_id, "recovery_point") if is_backup else None) or self.inventory.get(resource_id)
        target_arn = arn(resource) if resource else resource_id
        # Backup recovery-point access includes the vault policy. Its denies
        # apply to requests with the actual recovery point ARN.
        if is_backup and resource and resource.get("type") == "recovery_point":
            vault = self.inventory.vault(resource_id)
            decision = self.authorizer(state).authorize(actor, action, target_arn,
                                                       merged_context, vault["id"] if vault else None)
        else:
            decision = self.authorizer(state).authorize(actor, action, target_arn, merged_context,
                                                       resource["id"] if resource else None)
        if token is not None:
            self._remember(self._decision_cache, token, decision)
        return decision

    def assume(self, state: State, actor: str, role: str) -> Decision:
        context = self.context(actor)
        try:
            token = ("assume", self.policy_state(state), actor, role, _context_token(context))
        except (TypeError, RecursionError):
            token = None
        if token is not None and token in self._decision_cache:
            self._decision_cache.move_to_end(token)
            return self._decision_cache[token]
        decision = self.authorizer(state).assume(actor, role, context)
        if token is not None:
            self._remember(self._decision_cache, token, decision)
        return decision

    def unknown_decision(self, decision: Decision, action: str, resource: str):
        if decision.value == "unknown":
            reasons = {f"{action} on {resource}: {reason}" for reason in decision.reasons}
            self.unknown.update(reasons)
            self.last_attack_unknown.update(reasons)

    def attacks(self, state: State) -> list[tuple[dict, State]]:
        actions = []
        self.last_attack_unknown = set()
        key_states = self.key_states(state)

        def gap(reason: str):
            self.unknown.add(reason)
            self.last_attack_unknown.add(reason)

        def add(actor, operation, target, effect, next_state, context=None):
            decision = self.authorize(state, actor, operation, target, context)
            self.unknown_decision(decision, operation, target)
            if decision.allowed:
                resource = self.inventory.get(target)
                actions.append((_step(actor, operation, target, effect, resource_arn=arn(resource) if resource else target,
                                      request_context=context or {}), next_state))

        for actor in sorted(state.attacker_roles):
            for key_id in sorted(self.key_ids):
                self.check_limit()
                key = self.inventory.get(key_id)
                if not key:
                    gap(f"Required key not collected: {key_id}")
                    continue
                if prop(key, "multi_region", "MultiRegion") is not False or prop(key, "origin", "Origin") != "AWS_KMS" or prop(key, "key_spec", "KeySpec") != "SYMMETRIC_DEFAULT":
                    gap(f"Unsupported KMS key type: {key_id}")
                    continue
                if key_states.get(key_id, "Unknown") == "Enabled":
                    add(actor, "kms:DisableKey", key_id, "Key is Disabled", state.key_update(key_id, "Disabled"))
                if key_states.get(key_id, "Unknown") in {"Enabled", "Disabled"}:
                    add(actor, "kms:ScheduleKeyDeletion", key_id, "Key is PendingDeletion; earliest deletion is seven days later",
                        state.key_update(key_id, "PendingDeletion"), {"kms:ScheduleKeyDeletionPendingWindowInDays": "7"})
                if key_id not in state.denied_keys and document(prop(key, "key_policy")) is not None:
                    successor = replace(state, denied_keys=state.denied_keys | {key_id})
                    # Both safety-check request forms are in the finite set.
                    # The normal form is service-executable only if the caller
                    # retains PutKeyPolicy permission under the new policy.
                    retained = self.authorize(successor, actor, "kms:PutKeyPolicy", key_id,
                                              {"kms:BypassPolicyLockoutSafetyCheck": "false"})
                    if retained.allowed:
                        add(actor, "kms:PutKeyPolicy", key_id, "Explicit deny for declared recovery and restore principals",
                            successor, {"kms:BypassPolicyLockoutSafetyCheck": "false"})
                    elif retained.value == "unknown":
                        self.unknown_decision(retained, "kms:PutKeyPolicy safety-check guard", key_id)
                    add(actor, "kms:PutKeyPolicy", key_id, "Explicit deny for declared recovery and restore principals",
                        successor, {"kms:BypassPolicyLockoutSafetyCheck": "true"})
            for backup_id in self.backups:
                self.check_limit()
                backup = self.inventory.get(backup_id)
                if not backup or backup_id in state.deleted:
                    continue
                if backup.get("type") != "recovery_point":
                    if backup.get("type") == "ebs_snapshot":
                        # Snapshot service deletion is supported, but direct
                        # CreateVolume recovery is outside this Backup workflow.
                        add(actor, "ec2:DeleteSnapshot", backup_id, "Snapshot is deleted", replace(state, deleted=state.deleted | {backup_id}))
                    continue
                vault = self.inventory.vault(backup_id)
                if not vault:
                    gap(f"Recovery-point vault association missing: {backup_id}")
                    continue
                mode, missing = self.inventory.lock(vault["id"], self.inventory.collected_at)
                for reason in missing:
                    gap(reason)
                unlocked = vault["id"] in state.unlocked or mode == "none"
                if unlocked:
                    add(actor, "backup:DeleteRecoveryPoint", backup_id, "Recovery point is deleted", replace(state, deleted=state.deleted | {backup_id}))
                elif mode in {"governance", "compliance_grace"}:
                    add(actor, "backup:DeleteBackupVaultLockConfiguration", vault["id"], "Vault lock removed",
                        replace(state, unlocked=state.unlocked | {vault["id"]}))
            for role in self.roles:
                self.check_limit()
                if role not in state.attacker_roles:
                    decision = self.assume(state, actor, role)
                    self.unknown_decision(decision, "sts:AssumeRole", role)
                    if decision.allowed:
                        actions.append((_step(actor, "sts:AssumeRole", role, "Attacker acquires derived role session", resource_arn=role),
                                        replace(state, attacker_roles=state.attacker_roles | {role})))
                if role in self.protected and role not in state.denied_roles:
                    add(actor, "iam:PutRolePolicy", role, "Explicit deny-all inline policy blocks role operations", replace(state, denied_roles=state.denied_roles | {role}))
                if role not in state.changed_trust:
                    add(actor, "iam:UpdateAssumeRolePolicy", role, "Trust additionally allows compromised role", replace(state, changed_trust=state.changed_trust | {role}))
                if role not in state.removed_boundaries and self.inventory.principals[role].get("permissions_boundary"):
                    add(actor, "iam:DeleteRolePermissionsBoundary", role, "Permissions boundary removed", replace(state, removed_boundaries=state.removed_boundaries | {role}))
        return actions

    def freshness(self, backup: dict) -> dict:
        backup_id = backup.get("id")
        if backup is self.inventory.resources.get(backup_id) and backup_id in self._freshness_cache:
            return dict(self._freshness_cache[backup_id])
        incident = timestamp(self.contract.get("incident_at"))
        created = timestamp(prop(backup, "created_at", "CreationDate", "StartTime"))
        if incident is None or created is None:
            return {"status": "unknown", "reason": "Incident reference or recovery-point creation time missing"}
        age = (incident - created).total_seconds() / 60
        if age < 0:
            return {"status": "unknown", "age_minutes": age, "reason": "Recovery point follows incident; clean pre-incident content is not established"}
        rpo = self.contract.get("rpo_minutes")
        if not isinstance(rpo, (int, float)) or rpo < 0:
            return {"status": "unknown", "reason": "Valid RPO minutes required"}
        result = {"status": "meets" if age <= rpo else "exceeds", "age_minutes": age, "rpo_minutes": rpo,
                  "reference": incident.isoformat(), "created_at": created.isoformat()}
        if backup is self.inventory.resources.get(backup_id):
            self._freshness_cache[backup_id] = result
        return dict(result)

    def restore_checks(self, state: State, backup: dict, actors: frozenset[str]) -> tuple[str, list[str], str | None]:
        # Each backup retains its own check and public plan. Only the immutable
        # fact query is shared between states that cannot change its answer:
        # identical policy mutations, reachable actors and its required keys.
        # Other backups' deletion/lock/key state remains in the search graph.
        token = None
        if backup is self.inventory.resources.get(backup.get("id")):
            states = self.key_states(state)
            token = (self.policy_state(state), backup["id"], actors,
                     tuple((key, states.get(key, "Unknown")) for key in self.backup_key_ids(backup)))
        if token is not None and token in self._restore_check_cache:
            self._restore_check_cache.move_to_end(token)
            status, reasons, actor = self._restore_check_cache[token]
            return status, list(reasons), actor
        status, reasons, actor = self._restore_checks(state, backup, actors)
        if token is not None:
            self._remember(self._restore_check_cache, token, (status, tuple(reasons), actor))
        return status, reasons, actor

    def runtime_restore_checks(self, state: State, backup: dict) -> tuple[str, list[str], str | None]:
        """Service execution after acceptance does not recheck submission authority."""
        if backup["id"] in state.deleted:
            return "violation", ["Recovery point was deleted before restore completion"], None
        return self._restore_checks(state, backup, frozenset(), check_submission=False)

    def _restore_checks(self, state: State, backup: dict, actors: frozenset[str], *, check_submission=True) -> tuple[str, list[str], str | None]:
        failed = []
        unknown = []
        destination = self.contract.get("destination", {})
        workload_id = self.contract.get("workload_id", "")
        workload = self.inventory.get(workload_id)
        recorded_source = prop(backup, "resource_arn", "ResourceArn")
        declared_association = backup["id"] in self.inventory.related(workload_id, "backed_up_by")
        actual_association = bool(workload and recorded_source == arn(workload))
        if not declared_association and not actual_association:
            unknown.append("Selected recovery point is not associated with the declared workload; reviewed data-equivalence evidence is required")
        if backup.get("type") != "recovery_point":
            unknown.append("Direct EBS snapshot restore is outside the supported AWS Backup workflow")
        resource_type = str(prop(backup, "resource_type", "ResourceType", default="")).upper()
        if resource_type not in {"EBS", "EC2"}:
            unknown.append("Supported recovery point resource types are EBS and EC2")
        if resource_type == "EC2":
            # AMI registration/disable and all backing snapshot dependencies
            # must be extracted before a complete EC2 recovery claim.
            unknown.append("EC2 AMI activation and backing-volume dependency semantics are not yet covered")
        status = str(prop(backup, "status", "Status", default="UNKNOWN")).upper()
        if status not in {"COMPLETED", "AVAILABLE"}:
            (unknown if status in {"UNKNOWN", "CREATING", "PARTIAL", "EXPIRED", "DELETING"} else failed).append(f"Recovery point status: {status}")
        for field in ("network_available", "provisioning_available", "compatible"):
            if destination.get(field) is False:
                failed.append(f"Destination {field} is false; no provision/repair workflow was declared")
            elif destination.get(field) is not True:
                unknown.append(f"Destination {field} evidence was not declared")
        if destination.get("region") != backup.get("region") or destination.get("account_id") != backup.get("account_id"):
            unknown.append("Cross-region/cross-account copy-before-restore is outside this action library")
        metadata = destination.get("restore_metadata") or prop(backup, "restore_metadata", "RestoreMetadata")
        if not isinstance(metadata, dict) or not metadata:
            unknown.append("Actual restore metadata is missing")
        if resource_type == "EBS" and isinstance(metadata, dict) and not any(k in metadata for k in ("availabilityZone", "AvailabilityZone", "availability_zone")):
            unknown.append("EBS restore metadata must name a destination Availability Zone")
        if not self.restore_role:
            unknown.append("Destination restore_role_arn was not supplied")
        else:
            trust = self.authorizer(state).service_trust(self.restore_role, "backup.amazonaws.com")
            if not trust.allowed:
                (unknown if trust.value == "unknown" else failed).extend(trust.reasons)
        vault = self.inventory.vault(backup["id"])
        if not vault:
            unknown.append("Recovery-point vault association is missing")
        elif prop(vault, "access_policy_complete") is not True:
            unknown.append("Recovery-point vault access policy coverage is incomplete")
        candidates = []
        for actor in sorted(actors) if check_submission else ():
            start = self.authorize(state, actor, "backup:StartRestoreJob", "*")
            if vault and prop(vault, "access_policy") is not None:
                resource_check = evaluate_document(prop(vault, "access_policy"), "backup:StartRestoreJob", "*", actor,
                                                   {"aws:PrincipalArn": actor, "aws:PrincipalAccount": account(actor), **self.context(actor)}, True, True)
                if resource_check.value == "unknown" or any(reason.startswith("Explicit deny") for reason in resource_check.reasons):
                    start = resource_check
            passed = self.authorize(state, actor, "iam:PassRole", self.restore_role or "", {"iam:PassedToService": "backup.amazonaws.com"})
            if start.allowed and passed.allowed:
                candidates.append(actor)
            elif "unknown" in {start.value, passed.value}:
                unknown.extend(start.reasons + passed.reasons)
        if check_submission and not candidates:
            if not unknown:
                failed.append("No reachable trusted principal can start restore and pass its service role")
        validation = self.contract.get("validation", {})
        required_actions = validation.get("required_actions")
        if not isinstance(required_actions, list) or not required_actions:
            unknown.append("Reviewed destination/service-role required_actions contract is missing")
        else:
            for requirement in required_actions:
                if not isinstance(requirement, dict) or not requirement.get("action") or not requirement.get("resource_arn"):
                    unknown.append("Malformed required restore action")
                    continue
                actor = requirement.get("principal_arn") or self.restore_role
                resource_arn = requirement["resource_arn"]
                d = self.authorize(state, actor or "", requirement["action"], resource_arn, requirement.get("context"))
                if not d.allowed:
                    (unknown if d.value == "unknown" else failed).extend([f"Restore dependency {requirement['action']}: {r}" for r in d.reasons])
        # Fresh key operations are performed by the execution role, rather
        # than assuming the human who submits a restore does the decryption.
        keys = self.inventory.backup_keys(backup["id"], self.contract.get("required_key_ids", []))
        encrypted = prop(backup, "encrypted", "IsEncrypted")
        if prop(backup, "encryption_association_complete") is False:
            unknown.append("Underlying recovery-point encryption associations were incompletely collected")
        if encrypted is True and not keys:
            unknown.append("Encrypted recovery point has no observed encryption-key association")
        if encrypted is None:
            unknown.append("Recovery-point encryption status is missing")
        for k in keys:
            resource = self.inventory.get(k)
            kid = resource["id"] if resource else k
            key_state = self.key_states(state).get(kid, "Unknown")
            if not resource:
                unknown.append(f"Required key not collected: {kid}")
            elif prop(resource, "multi_region", "MultiRegion") is not False or prop(resource, "origin", "Origin") != "AWS_KMS" or prop(resource, "key_spec", "KeySpec") != "SYMMETRIC_DEFAULT":
                unknown.append(f"Unsupported or incompletely described key type: {kid}")
            if key_state != "Enabled":
                failed.append(f"Required key {kid} is {key_state}")
                if key_state not in {"Disabled", "PendingDeletion", "Deleted"}:
                    unknown.append(f"Unsupported or missing KMS key state: {kid} {key_state}")
            if self.restore_role:
                decision = self.authorize(state, self.restore_role, "kms:Decrypt", kid, {"kms:ViaService": f"ec2.{backup.get('region')}.amazonaws.com"})
                if not decision.allowed:
                    (unknown if decision.value == "unknown" else failed).extend([f"Restore decrypt {kid}: {r}" for r in decision.reasons])
        if not validation.get("description"):
            unknown.append("Application validation success test is missing")
        if validation.get("evidence_status") not in {"declared", "measured"}:
            unknown.append("Application validation evidence status is missing")
        return ("unknown", list(dict.fromkeys(failed + unknown)), candidates[0] if candidates else None) if unknown else ("violation", failed, None) if failed else ("holds", [], candidates[0] if candidates else None)

    def rto(self, steps: list[dict]) -> dict:
        objective = self.contract.get("rto_minutes")
        if objective is None:
            return {"status": "not_requested"}
        validation = self.contract.get("validation", {})
        measurement = validation.get("measured_restore_minutes")
        if validation.get("evidence_status") != "measured" or not isinstance(measurement, (int, float)) or measurement < 0 or not validation.get("artifact_reference"):
            return {"status": "unknown", "reason": "RTO requires actual restore-and-validation duration and its artifact"}
        repairs = validation.get("repair_step_minutes", {})
        total = float(measurement)
        for step in steps:
            if step["action"] in {"backup:StartRestoreJob", "application:Validate", "backup:WaitForRestoreCompletion"}:
                continue
            duration = repairs.get(step["action"])
            if not isinstance(duration, (int, float)) or duration < 0:
                return {"status": "unknown", "reason": f"No bounded timing evidence for {step['action']}"}
            total += duration
        # Measured time is evidence for an observed execution; never promote
        # an empirical duration into a cloud-provider guaranteed upper bound.
        return {"status": "observed_meets" if total <= objective else "observed_exceeds",
                "minutes": total, "rto_minutes": objective,
                "guaranteed": False, "reason": "Conditional estimate based on supplied observation; no AWS restore-time SLA"}

    def _plan_backup(self, state: State, backup_id: str) -> dict:
        """Expand one complete bounded recovery query without altering its BFS."""
        self.check_limit()
        self.recovery_alternatives_checked += 1
        backup = self.inventory.get(backup_id)
        plan = {"backup_id": backup_id, "steps": [], "feasible": None, "unmet": [], "freshness": {"status": "unknown"}, "rto": {"status": "unknown"}, "evidence_level": "model_with_declared_application_dependencies"}
        if not backup:
            plan["unmet"] = ["Recovery point not collected"]
            return plan
        plan["freshness"] = self.freshness(backup)
        if backup_id in state.deleted:
            plan.update(feasible=False, unmet=["Recovery point deleted in reachable modeled state"])
            return plan
        if plan["freshness"]["status"] == "exceeds":
            plan.update(feasible=False, unmet=["Recovery point exceeds RPO relative to incident"])
            return plan
        queue = deque([(state, self.trusted, [])])
        seen = {(state, self.trusted)}
        uncertain = set()
        unmet = set()
        success = None
        while queue:
            self.check_limit()
            current, actors, steps = queue.popleft()
            self.visited += 1
            status, reasons, actor = self.restore_checks(current, backup, actors)
            if status == "holds" and len(steps) + 3 <= self.bounds["recovery_depth"]:
                complete_steps = steps + [
                    _step(actor or self.recovery, "backup:StartRestoreJob", backup_id, "Submit declared restore metadata and execution role", restore_role_arn=self.restore_role, resource_arn=arn(backup)),
                    _step(actor or self.recovery, "backup:WaitForRestoreCompletion", backup_id, "Require actual COMPLETED job evidence; model assumes completion under declared dependencies"),
                    _step(actor or self.recovery, "application:Validate", self.contract.get("workload_id", ""), self.contract.get("validation", {}).get("description", ""))]
                success = complete_steps
                break
            if status == "unknown":
                uncertain.update(reasons)
            else:
                unmet.update(reasons)
            if len(steps) + 3 >= self.bounds["recovery_depth"]:
                unmet.add("Recovery action depth exhausted before complete restore and validation")
                continue
            successors = []
            current_keys = self.key_states(current)
            for trusted_actor in sorted(actors):
                for role in self.roles:
                    self.check_limit()
                    if role in actors or role in current.attacker_roles:
                        continue
                    decision = self.assume(current, trusted_actor, role)
                    if decision.value == "unknown":
                        uncertain.update(decision.reasons)
                    if decision.allowed:
                        successors.append((current, actors | {role}, steps + [_step(trusted_actor, "sts:AssumeRole", role, "Acquire an authorized recovery role session")]))
                for key_id in sorted(self.key_ids):
                    key_state = current_keys.get(key_id, "Unknown")
                    operation = "kms:CancelKeyDeletion" if key_state == "PendingDeletion" else "kms:EnableKey" if key_state == "Disabled" else None
                    if operation is None:
                        if key_state not in {"Enabled", "PendingDeletion", "Disabled", "Deleted"}:
                            uncertain.add(f"Unsupported or missing key state: {key_id} {key_state}")
                        continue
                    decision = self.authorize(current, trusted_actor, operation, key_id)
                    if decision.value == "unknown":
                        uncertain.update(decision.reasons)
                    if decision.allowed:
                        target_state = "Disabled" if operation == "kms:CancelKeyDeletion" else "Enabled"
                        successors.append((current.key_update(key_id, target_state), actors, steps + [_step(trusted_actor, operation, key_id, f"Key becomes {target_state}")]))
            for successor in successors:
                token = (successor[0], successor[1])
                if token not in seen:
                    seen.add(token)
                    queue.append(successor)
        if success is not None:
            plan.update(steps=success, feasible=True, unmet=[], recovery_kind="after_dependency_repair" if len(success) > 3 else "direct_restore", rto=self.rto(success))
            if plan["freshness"]["status"] == "unknown":
                plan["feasible"] = None
                plan["unmet"] = [plan["freshness"].get("reason", "Freshness evidence missing")]
            if plan["rto"]["status"] == "unknown":
                plan["feasible"] = None
                plan["unmet"].append(plan["rto"].get("reason", "RTO evidence missing"))
            # RTO observations only establish conditional feasibility.
            if plan["rto"]["status"] == "observed_exceeds":
                plan["feasible"] = None
                plan["unmet"].append("Observed duration exceeds RTO; faster unobserved execution is not ruled out")
        else:
            plan.update(feasible=None if uncertain else False, unmet=sorted(uncertain | unmet))
        return plan

    def plan_recovery(self, state: State, *, complete: bool = True) -> tuple[str, list[dict]]:
        """Return all public plans, or privately prove the existential capability.

        A recovery contract is an OR over its selected alternatives. Internal
        invariant guards need only one complete feasible witness. Public and
        failing/unknown queries retain all alternatives and original evidence.
        The two caches are separate: a witness never satisfies a full query.
        """
        if not complete:
            self.check_limit()
        if state in self._recovery_cache:
            if complete:
                self.recovery_full_cache_hits += 1
            else:
                self.recovery_existential_cache_hits += 1
            return self._recovery_cache[state]
        if not complete and state in self._recovery_capability_cache:
            self.recovery_existential_cache_hits += 1
            return self._recovery_capability_cache[state]
        self.recovery_queries += 1
        if complete:
            self.recovery_full_queries += 1
        else:
            self.recovery_existential_queries += 1
        plans = []
        for backup_id in self.backups:
            plan = self._plan_backup(state, backup_id)
            plans.append(plan)
            if not complete and plan["feasible"] is True:
                result = ("holds", [plan])
                self._recovery_capability_cache[state] = result
                return result
        result = "holds" if any(p["feasible"] is True for p in plans) else "unknown" if not plans or any(p["feasible"] is None for p in plans) else "violation"
        # An exhausted existential query has the complete negative/unknown
        # evidence, so a later full public request may safely share it.
        self._recovery_cache[state] = (result, plans)
        return result, plans


def _strategy(model: Model, analysis_status: str, counterexamples: list[dict]) -> dict:
    from .containment import synthesize_containment
    from .timed import synthesize_timed_containment
    strategy = synthesize_containment(model)
    strategy["timed_model"] = synthesize_timed_containment(model)
    strategy["mode_a_status"] = analysis_status
    strategy["counterexample_count"] = len(counterexamples)
    return strategy


def analyze_inventory(snapshot: dict, contract: dict, bounds: dict | None = None) -> dict:
    """Analyze every known reachable attack prefix within a declared finite bound.

    A supported counterexample can establish a modeled violation. A positive
    result requires complete known attack/recovery queries in this action set.
    """
    started = monotonic()
    model = Model(snapshot, contract, bounds or {})
    coverage = [{"component": "operation semantics", "status": "supported_fragment", "details": OPERATION_SCOPE},
                {"component": "containment", "status": "assumed", "details": "Mode A assumes externally completed containment; no free repair is performed"},
                {"component": "application", "status": "declared", "details": "Dependency/validation contract is human declared; metadata cannot establish application health"},
                {"component": "timing", "status": "bounded_model", "details": "Atomic untimed completed API transitions; propagation, races, arbitrary new policies and session expiration are outside this model"},
                {"component": "live validation", "status": "not_performed", "details": "This engine reads facts and produces proposals without calling AWS"}]
    structural = model.structural_gaps()
    if model.inventory.gaps:
        coverage.append({"component": "collection gaps", "status": "incomplete", "details": model.inventory.gaps})
    for gap in model.inventory.gaps:
        if not isinstance(gap, dict) or not gap.get("resource_id") or gap.get("resource_id") in model.key_ids | set(model.backups) | model.protected:
            structural.append(f"Relevant inventory collection gap: {gap.get('message', gap) if isinstance(gap, dict) else gap}")
    model.unknown.update(structural)
    attack_sequences = []
    findings = []
    initial_plans = []
    status = "unknown"
    attack_states = 0
    explored_depth = 0
    exhausted = False
    recovery_unknown = set()
    try:
        queue = deque([(model.initial, [])])
        seen = {model.initial}
        while queue:
            model.check_limit()
            state, trace = queue.popleft()
            attack_states += 1
            model.visited += 1
            explored_depth = max(explored_depth, len(trace))
            recovery_status, plans = model.plan_recovery(state, complete=not trace)
            if recovery_status != "holds":
                recovery_status, plans = model.plan_recovery(state)
            if not trace:
                initial_plans = plans
            if recovery_status == "violation":
                if len(attack_sequences) < 24:
                    attack_sequences.append({"steps": trace, "outcome": "No declared recovery alternative succeeds within recovery depth", "recovery_plans": plans, "mode": "A", "containment_assumed": True})
                # Continue to find independent failures for hardening. Bounded
                # max states/timeout can still terminate with a valid witness.
            elif recovery_status == "unknown":
                recovery_unknown.update(reason for plan in plans for reason in plan["unmet"])
            if len(trace) < model.bounds["attack_depth"]:
                for operation, successor in model.attacks(state):
                    if successor not in seen:
                        seen.add(successor)
                        queue.append((successor, trace + [operation]))
        exhausted = True
    except LimitReached as exc:
        model.unknown.add(str(exc))
    model.unknown.update(recovery_unknown)
    # Missing structural facts block broad failure claims; however unsupported
    # unrelated branches do not invalidate an entirely supported witness.
    if attack_sequences and not structural:
        status = "violation"
    elif exhausted and not model.unknown:
        status = "holds_within_bounds"
    else:
        status = "unknown"
    for i, attack in enumerate(attack_sequences):
        resources = sorted({s["resource_id"] for s in attack["steps"]})
        findings.append({"id": f"bounded-violation-{i+1}", "title": "Executable modeled sequence defeats the recovery contract",
                         "severity": "critical" if attack["steps"] else "high", "resource_ids": resources or model.backups,
                         "explanation": attack["outcome"], "evidence": {"attack_sequence_index": i, "action_count": len(attack["steps"]), "scope": "Finite Mode A with assumed containment"}})
    for i, reason in enumerate(sorted(model.unknown)[:80]):
        findings.append({"id": f"coverage-{i+1}", "title": "Evidence or semantics coverage gap", "severity": "info", "resource_ids": [], "explanation": reason, "evidence": {"result_impact": "Blocks a supported-scope holds conclusion"}})
    coverage.append({"component": "bounded exploration", "status": "complete" if exhausted else "incomplete", "details": {
        "attack_states": attack_states, "recovery_queries": model.recovery_queries, "total_states": model.visited,
        "explored_depth": explored_depth, "recovery_full_queries": model.recovery_full_queries,
        "recovery_existential_queries": model.recovery_existential_queries,
        "recovery_full_cache_hits": model.recovery_full_cache_hits,
        "recovery_existential_cache_hits": model.recovery_existential_cache_hits,
        "recovery_alternatives_checked": model.recovery_alternatives_checked,
        "budget_accounting": "Actual attack and per-alternative repair states expanded; successful internal OR queries may stop at one complete witness"}})
    coverage.append({"component": "authorization and recovery evidence", "status": "complete" if not model.unknown else "incomplete", "details": sorted(model.unknown)})
    strategy = _strategy(model, status, attack_sequences)
    coverage.append({"component": "atomic containment game", "status": strategy["atomic_model_status"],
                     "details": {"synthesis_complete": strategy["synthesis_complete"], "graph_complete": strategy["graph_complete"],
                                 "evaluated_game_states": strategy["evaluated_game_states"], "actual_aws_verified": False}})
    timed = strategy["timed_model"]
    coverage.append({"component": "delayed observation-based containment", "status": timed["model_status"],
                     "details": {"configured": timed["status"] != "not_configured",
                                 "synthesis_complete": timed["synthesis_complete"],
                                 "evaluated_belief_states": timed.get("evaluated_belief_states", 0),
                                 "goal": timed.get("goal", "containment"),
                                 "model_recovery_strategy_verified": timed.get("model_recovery_strategy_verified", False),
                                 "model_overall_restore_deadline_verified": timed.get("model_overall_restore_deadline_verified", False),
                                 "actual_aws_verified": False, "common_recovery_strategy_verified": False,
                                 "overall_restore_deadline_verified": False}})
    return {"status": status,
            "summary": {"mode": "A", "label": {"holds_within_bounds": "Recovery holds in the declared finite operation model", "violation": "Bounded recovery contract violation", "unknown": "Evidence or semantic coverage incomplete"}[status],
                        "finding_count": len(findings), "violation_count": len(attack_sequences), "gap_count": len(model.unknown),
                        "initial_recoverable": any(p["feasible"] is True for p in initial_plans), "attack_states": attack_states,
                        "analysis_complete": exhausted, "duration_seconds": round(monotonic() - started, 4),
                        "live_cloud_verified": False, "mode_b_verified": False,
                        "mode_b_atomic_status": strategy["atomic_model_status"],
                        "mode_b_timed_status": timed["model_status"]},
            "coverage": coverage, "findings": findings, "recovery_plans": initial_plans, "attack_sequences": attack_sequences,
            "strategy": strategy, "hardening": {"status": "not_requested"}, "bounds": model.bounds,
            "evidence": {"engine_version": VERSION, "snapshot_sha256": _hash(model.inventory.payload), "contract_sha256": _hash(contract),
                         "operation_scope": OPERATION_SCOPE, "primary_references": REFERENCES,
                         "assumptions": ["Role sessions in the contract are authenticated and declared trusted or compromised", "API transitions are completed atomically", "Policies outside the supported fragment return unknown", "Containment is completed externally before each recovery query", "Declared application dependencies and metadata are accurate", "No waiting for key destruction, arbitrary IAM policy synthesis, AMI activation, or account closure is modeled"],
                         "claim_scope": "Conditional finite-model recoverability, not unrestricted AWS safety, live restore success, permanent impossibility, or a winning real-cloud containment strategy"}}
