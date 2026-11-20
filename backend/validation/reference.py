"""Independent exhaustive reference for a deliberately small atomic fragment.

This module imports no production engine code. It checks one same-account EBS
Backup alternative, one symmetric AWS_KMS-origin customer key and three
roles with complete, unconditional policies. A numeric product state, repair
BFS and bottom-up game table provide an independent implementation of the
finite model. It is neither an AWS provider-conformance test nor a live restore.
"""
from __future__ import annotations

from collections import deque
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase
from itertools import product
from time import monotonic

REFERENCE_VERSION = "1.0.0"
FRAGMENT = "single-EBS-Backup/root-delegating-KMS/unconditional-three-role/atomic"
_KEY_VALUES = {"Enabled": 0, "Disabled": 1, "PendingDeletion": 2, "Deleted": 3}
_EXCLUDED_ATTACKS = ("kms:PutKeyPolicy", "sts:AssumeRole", "iam:UpdateAssumeRolePolicy",
                     "iam:DeleteRolePermissionsBoundary")


class UnsupportedFragment(ValueError):
    """The reference must refuse facts outside its explicitly checked domain."""


def _require(condition, reason):
    if not condition:
        raise UnsupportedFragment(reason)


def _instant(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError):
        raise UnsupportedFragment("An ISO timestamp with a timezone is required") from None
    _require(parsed.tzinfo is not None, "A timezone is required")
    return parsed.astimezone(timezone.utc)


def _items(value):
    return value if isinstance(value, list) else [value]


def _statements(document, *, principals=False):
    _require(isinstance(document, dict), "Policy document must be a mapping")
    _require("Statement" in document, "An explicit policy Statement collection is required")
    statements = _items(document["Statement"])
    for statement in statements:
        _require(isinstance(statement, dict), "Malformed policy statement")
        permitted = {"Sid", "Effect", "Action", "Resource"} | ({"Principal"} if principals else set())
        _require(set(statement) <= permitted, "Conditions, NotAction/NotResource and other policy forms are unsupported")
        _require(statement.get("Effect") in {"Allow", "Deny"}, "Unknown policy effect")
        for field in ("Action", "Resource"):
            # Trust statements may omit Resource, meaning the role itself.
            if field == "Resource" and principals and field not in statement:
                continue
            values = _items(statement.get(field))
            _require(values and all(isinstance(v, str) and v for v in values), "Malformed policy action/resource")
            _require(all("${" not in v for v in values), "Policy variables are outside the reference fragment")
        if principals:
            _require(isinstance(statement.get("Principal"), dict), "Principal mapping is required")
    return statements


def _decision(documents, action, resource):
    """Identity union: explicit deny wins; an absent grant is denied."""
    granted = False
    for document in documents:
        for statement in _statements(document):
            actions = _items(statement["Action"])
            resources = _items(statement["Resource"])
            if any(fnmatchcase(action.lower(), a.lower()) for a in actions) and any(fnmatchcase(resource, r) for r in resources):
                if statement["Effect"] == "Deny":
                    return False
                granted = True
    return granted


class _Reference:
    def __init__(self, snapshot, contract, bounds):
        _require(isinstance(snapshot, dict) and isinstance(contract, dict), "Inventory and contract mappings required")
        _require(isinstance(bounds, dict), "Bounds must be a mapping")
        _require(isinstance(contract.get("destination"), dict) and isinstance(contract.get("validation"), dict), "Destination and validation mappings required")
        _require(not snapshot.get("gaps"), "Collection gaps are outside the closed reference fragment")
        self.account = snapshot.get("account_id")
        _require(isinstance(self.account, str) and len(self.account) == 12 and self.account.isdigit(), "Single AWS account required")
        regions = snapshot.get("regions")
        _require(isinstance(regions, list) and len(regions) == 1 and isinstance(regions[0], str), "Exactly one region required")
        self.region = regions[0]
        self.observed = _instant(snapshot.get("collected_at"))
        self.incident = _instant(contract.get("incident_at"))
        self.attack_depth = bounds.get("attack_depth", 3)
        self.recovery_depth = bounds.get("recovery_depth", 8)
        self.limit = bounds.get("max_states", 20000)
        timeout = bounds.get("timeout_seconds", 60)
        _require(type(self.attack_depth) is int and 0 <= self.attack_depth <= 6, "Attack depth outside reference range")
        _require(type(self.recovery_depth) is int and 1 <= self.recovery_depth <= 16, "Recovery depth outside reference range")
        _require(type(self.limit) is int and self.limit > 0 and isinstance(timeout, (int, float)) and timeout > 0, "Positive state/time limits required")
        self.deadline = monotonic() + timeout
        self.examined = 0
        self.repair_queries = 0
        self.game_cells = 0
        _require(contract.get("rto_minutes") is None and not contract.get("independent_recovery_principal_arn"), "RTO and additional recovery actors are excluded")
        self.roles = (contract.get("compromised_principal_arn"), contract.get("recovery_principal_arn"),
                      contract.get("destination", {}).get("restore_role_arn"))
        _require(all(isinstance(r, str) and r.startswith(f"arn:aws:iam::{self.account}:role/") for r in self.roles)
                 and len(set(self.roles)) == 3, "Exactly three distinct same-account IAM roles required")
        raw_principals = snapshot.get("principals", [])
        _require(isinstance(raw_principals, list) and len(raw_principals) == 3
                 and all(isinstance(p, dict) for p in raw_principals), "Exactly three principal mappings required")
        _require(all(isinstance(p.get("arn"), str) for p in raw_principals), "String principal ARNs required")
        principals = {p["arn"]: p for p in raw_principals}
        _require(set(principals) == set(self.roles), "Required roles were not collected uniquely")
        self.policies = []
        for role in self.roles:
            principal = principals[role]
            _require(not any(str(k).startswith("_") for k in principal), "Internal principal mutation markers are excluded")
            _require(principal.get("account_id") == self.account, "Principal account mismatch")
            coverage = principal.get("coverage", {})
            _require(all(coverage.get(k) is True for k in ("identity_policies_complete", "boundary_complete", "trust_complete")), "Principal coverage incomplete")
            _require(all(coverage.get(k) in {"absent", "not_applicable"} for k in ("session_policies", "scp", "rcp")), "Session and organization policy layers must be absent")
            _require(not principal.get("session_policies") and principal.get("permissions_boundary") is None and not principal.get("request_context"), "Session policies, boundaries and request context are excluded")
            documents = principal.get("identity_policies")
            _require(isinstance(documents, list), "Identity policy collection missing")
            for doc in documents:
                _statements(doc)
            self.policies.append(documents)
        for role in self.roles[:2]:
            _require(not _statements(principals[role].get("trust_policy"), principals=True), "Recovery/attacker role assumption paths are excluded")
        trust = _statements(principals[self.roles[2]].get("trust_policy"), principals=True)
        _require(len(trust) == 1 and trust[0].get("Principal") == {"Service": "backup.amazonaws.com"}
                 and trust[0].get("Action") == "sts:AssumeRole" and trust[0].get("Resource", "*") in {"*", self.roles[2]}, "Only direct Backup service trust is supported")
        self.service_trust = trust[0]["Effect"] == "Allow"
        resources = snapshot.get("resources", [])
        _require(isinstance(resources, list) and len(resources) == 4 and all(isinstance(r, dict) for r in resources), "Exactly four resources required")
        _require(all(isinstance(r.get("id"), str) and isinstance(r.get("type"), str) for r in resources), "String resource identifiers and types required")
        self.resources = {r["id"]: r for r in resources}
        _require(len(self.resources) == 4, "Duplicate resource identifiers")
        for resource in resources:
            _require(resource.get("account_id") == self.account and resource.get("region") == self.region, "Resource account/region mismatch")
            properties = resource.get("properties", {})
            _require(isinstance(properties, dict), "Resource properties must be a mapping")
            if resource.get("type") != "recovery_point":
                _require(properties.get("arn", resource.get("id")) == resource.get("id"), "Alternate resource ARN aliases are excluded")
            permitted_properties = {
                "ebs_volume": {"state", "arn"},
                "kms_key": {"state", "key_id", "key_spec", "multi_region", "Origin", "origin", "key_policy",
                            "key_policy_complete", "grants_complete", "grants", "arn"},
                "backup_vault": {"locked", "lock_mode", "lock_date", "access_policy_complete", "access_policy", "arn"},
                "recovery_point": {"arn", "resource_type", "status", "created_at", "encrypted", "restore_metadata",
                                   "encryption_association_complete", "resource_arn"},
            }
            _require(resource.get("type") in permitted_properties
                     and set(properties) <= permitted_properties[resource["type"]], "Noncanonical resource properties are outside the closed fragment")
        types = {r.get("type"): r for r in resources}
        _require(set(types) == {"ebs_volume", "kms_key", "backup_vault", "recovery_point"}, "One resource of each supported type required")
        self.workload = types["ebs_volume"]["id"]
        self.key = types["kms_key"]["id"]
        self.vault = types["backup_vault"]["id"]
        self.backup = types["recovery_point"]["id"]
        _require(contract.get("workload_id") == self.workload and contract.get("backup_ids") == [self.backup]
                 and not contract.get("required_key_ids"), "Exactly one selected backup and its observed key required")
        raw_relations = snapshot.get("relationships", [])
        _require(isinstance(raw_relations, list) and all(isinstance(r, dict) for r in raw_relations), "Relationship mappings required")
        _require(all(all(isinstance(r.get(k), str) for k in ("source", "target", "kind")) for r in raw_relations), "String relationship identifiers and kind required")
        relations = {(r["source"], r["target"], r["kind"]) for r in raw_relations}
        _require(relations == {(self.workload, self.backup, "backed_up_by"), (self.backup, self.key, "encrypted_by"),
                               (self.backup, self.vault, "stored_in")}, "Exact workload/key/vault associations required")
        kp = types["kms_key"].get("properties", {})
        _require("origin" not in kp or "Origin" not in kp or kp["origin"] == kp["Origin"], "Conflicting origin aliases are excluded")
        _require(kp.get("key_spec") == "SYMMETRIC_DEFAULT" and kp.get("multi_region") is False
                 and kp.get("Origin", kp.get("origin")) == "AWS_KMS", "Only single-region symmetric AWS_KMS-origin keys supported")
        _require(kp.get("key_policy_complete") is True and kp.get("grants_complete") is True and kp.get("grants") == [], "Complete key policy and empty grants required")
        key_statements = _statements(kp.get("key_policy"), principals=True)
        _require(len(key_statements) == 1 and key_statements[0].get("Effect") == "Allow"
                 and key_statements[0].get("Action") == "kms:*" and key_statements[0].get("Resource") == "*"
                 and key_statements[0].get("Principal") == {"AWS": f"arn:aws:iam::{self.account}:root"}, "Only account-root delegation key policy supported")
        _require(kp.get("state") in _KEY_VALUES, "Unsupported key state")
        vp = types["backup_vault"].get("properties", {})
        _require(vp.get("access_policy_complete") is True and vp.get("access_policy") is None, "Complete absent vault access policy required")
        _require(type(vp.get("locked")) is bool, "Known boolean vault lock required")
        if vp.get("locked") is False:
            self.lock_mode = "none"
        elif vp.get("lock_mode") == "governance":
            self.lock_mode = "removable"
        else:
            _require(vp.get("lock_mode") in {"compliance", "compliance_grace"}, "Known compliance/governance lock required")
            self.lock_mode = "immutable" if self.observed >= _instant(vp.get("lock_date")) else "removable"
        bp = types["recovery_point"].get("properties", {})
        _require(bp.get("resource_arn", self.workload) == self.workload, "Conflicting recovery-point workload evidence is excluded")
        _require(bp.get("resource_type") == "EBS" and bp.get("status") == "COMPLETED" and bp.get("encrypted") is True
                 and bp.get("encryption_association_complete") is not False and not bp.get("required_key_ids")
                 and not bp.get("kms_key_id") and not bp.get("KmsKeyId"), "One completed encrypted EBS recovery point without alternate key aliases required")
        self.backup_arn = bp.get("arn")
        _require(isinstance(self.backup_arn, str) and self.backup_arn.startswith(f"arn:aws:ec2:{self.region}:{self.account}:snapshot/"), "EBS backup snapshot ARN required")
        destination = contract.get("destination", {})
        _require(set(destination) <= {"account_id", "region", "restore_role_arn", "network_available",
                                     "provisioning_available", "compatible", "restore_metadata", "declared_resources"}
                 and not destination.get("declared_resources"), "Additional destination dependencies are outside the fragment")
        _require(destination.get("account_id") == self.account and destination.get("region") == self.region, "Same-account/region restore required")
        _require(all(type(destination.get(k)) is bool for k in ("network_available", "provisioning_available", "compatible")), "Known destination evidence required")
        self.destination_ok = all(destination[k] for k in ("network_available", "provisioning_available", "compatible"))
        metadata = destination.get("restore_metadata") or bp.get("restore_metadata")
        _require(isinstance(metadata, dict) and isinstance(metadata.get("availabilityZone"), str) and metadata["availabilityZone"], "EBS Availability Zone metadata required")
        for supplied in (metadata, bp.get("restore_metadata"), destination.get("restore_metadata")):
            if supplied is not None:
                _require(isinstance(supplied, dict) and set(supplied) <= {"availabilityZone", "volumeType", "volumeSize"}, "Archive/file-level/changed-encryption and other restore metadata are excluded")
        validation = contract.get("validation", {})
        _require(validation.get("description") and validation.get("evidence_status") in {"declared", "measured"}, "Application validation declaration required")
        _require(validation.get("required_actions") == [{"principal_arn": self.roles[2], "action": "ec2:CreateVolume", "resource_arn": "*"}], "Only the explicit CreateVolume service-role dependency is supported")
        rpo = contract.get("rpo_minutes")
        _require(type(rpo) in {int, float} and rpo >= 0, "Nonnegative RPO required")
        age = (self.incident - _instant(bp.get("created_at"))).total_seconds() / 60
        _require(age >= 0, "Post-incident clean-content evidence is outside the fragment")
        self.fresh = age <= rpo
        # Authority for a production transition we omit must never disappear
        # silently, including permission obtained through a wildcard Allow.
        for index in (0, 1):
            for operation in _EXCLUDED_ATTACKS:
                targets = [self.key] if operation.startswith("kms:") else self.roles
                _require(not any(_decision(self.policies[index], operation, target) for target in targets),
                         f"Excluded transition authority: {operation}")
        self.initial = (_KEY_VALUES[kp["state"]], 0, int(self.lock_mode == "none"), 0)
        self.recovery_cache = {}

    def tick(self):
        self.examined += 1
        if self.examined > self.limit or monotonic() > self.deadline:
            raise TimeoutError("Independent reference state/time limit reached")

    def allowed(self, state, actor, action, resource):
        return not state[3] & (1 << actor) and _decision(self.policies[actor], action, resource)

    def attacks(self, state):
        key, deleted, unlocked, denies = state
        moves = []
        def add(action, resource, successor):
            if self.allowed(state, 0, action, resource):
                moves.append((action, successor))
        if key == 0:
            add("kms:DisableKey", self.key, (1, deleted, unlocked, denies))
        if key in (0, 1):
            add("kms:ScheduleKeyDeletion", self.key, (2, deleted, unlocked, denies))
        if not deleted:
            if unlocked:
                add("backup:DeleteRecoveryPoint", self.backup_arn, (key, 1, unlocked, denies))
            elif self.lock_mode == "removable":
                add("backup:DeleteBackupVaultLockConfiguration", self.vault, (key, deleted, 1, denies))
        for target in (1, 2):
            if not denies & (1 << target):
                add("iam:PutRolePolicy", self.roles[target], (key, deleted, unlocked, denies | (1 << target)))
        return moves

    def responses(self, state):
        key, deleted, unlocked, denies = state
        moves = []
        if not denies & 1 and self.allowed(state, 1, "iam:PutRolePolicy", self.roles[0]):
            moves.append(("iam:PutRolePolicy", (key, deleted, unlocked, denies | 1)))
        if key in (1, 2):
            action = "kms:EnableKey" if key == 1 else "kms:CancelKeyDeletion"
            if self.allowed(state, 1, action, self.key):
                moves.append((action, (0 if key == 1 else 1, deleted, unlocked, denies)))
        return moves

    def recover(self, state):
        """Independent shortest repair BFS; submit, complete, validate cost 3."""
        if state in self.recovery_cache:
            return self.recovery_cache[state]
        self.repair_queries += 1
        key, deleted, unlocked, denies = state
        static = (not deleted and self.fresh and self.destination_ok and self.service_trust
                  and self.allowed(state, 1, "backup:StartRestoreJob", "*")
                  and self.allowed(state, 1, "iam:PassRole", self.roles[2])
                  and self.allowed(state, 2, "ec2:CreateVolume", "*")
                  and self.allowed(state, 2, "kms:Decrypt", self.key))
        answer = (False, ())
        if static:
            queue = deque([(key, ())])
            seen = {key}
            while queue:
                self.tick()
                current, path = queue.popleft()
                if current == 0 and len(path) + 3 <= self.recovery_depth:
                    answer = (True, path + ("backup:StartRestoreJob", "backup:WaitForRestoreCompletion", "application:Validate"))
                    break
                if len(path) + 3 >= self.recovery_depth or current not in (1, 2):
                    continue
                action, target = ("kms:EnableKey", 0) if current == 1 else ("kms:CancelKeyDeletion", 1)
                if target not in seen and self.allowed(state, 1, action, self.key):
                    seen.add(target)
                    queue.append((target, path + (action,)))
        self.recovery_cache[state] = answer
        return answer

    def mode_a(self):
        queue = deque([(self.initial, ())])
        seen = {self.initial}
        witness = None
        while queue:
            self.tick()
            state, trace = queue.popleft()
            if not self.recover(state)[0] and witness is None:
                witness = trace
            if len(trace) < self.attack_depth:
                for operation, successor in self.attacks(state):
                    if successor not in seen:
                        seen.add(successor)
                        queue.append((successor, trace + (operation,)))
        return ("violation" if witness is not None else "holds_within_bounds"), witness, len(seen)

    def mode_b(self):
        """Tabulate all product states in increasing response-round order.

        Children always have one fewer defender turn. The attack budget may
        remain unchanged on wait, so iteration is by response turns first.
        """
        states = tuple(product(range(4), range(2), range(2), range(8)))
        recovery = {state: self.recover(state)[0] for state in states}
        attacker = {state: self.attacks(state) for state in states}
        defender = {state: self.responses(state) for state in states}
        previous = {}
        for responses_left in range(self.recovery_depth + 1):
            current = {}
            for attacks_left in range(self.attack_depth + 1):
                for state in states:
                    self.tick()
                    self.game_cells += 1
                    if not recovery[state]:
                        winning = False
                    elif state[3] & 1 or not attacker[state]:
                        winning = True
                    elif responses_left == 0:
                        winning = False
                    else:
                        winning = False
                        for _, after_defender in defender[state]:
                            if not recovery[after_defender]:
                                continue
                            branches = [(after_defender, attacks_left)]
                            if attacks_left:
                                branches.extend((successor, attacks_left - 1) for _, successor in attacker[after_defender])
                            if all(previous[(child, remaining)] for child, remaining in branches):
                                winning = True
                                break
                    current[(state, attacks_left)] = winning
            previous = current
        return "winning_within_model" if previous[(self.initial, self.attack_depth)] else "no_winning_strategy"


def reference_analyze(snapshot: dict, contract: dict, bounds: dict | None = None) -> dict:
    """Return independently computed labels or explicitly refuse unsupported facts."""
    started = monotonic()
    result = {"reference_version": REFERENCE_VERSION, "fragment": FRAGMENT,
              "supported": False, "status": "unknown", "atomic_model_status": "unknown",
              "live_cloud_verified": False, "provider_conformance_verified": False,
              "scope": "Generated/imported model facts only; atomic completion and declared application dependencies assumed"}
    model = None
    try:
        model = _Reference(snapshot, contract, bounds or {})
        result["supported"] = True
        status, witness, states = model.mode_a()
        result.update(status=status, attack_witness=None if witness is None else list(witness), attack_states=states,
                      initial_recovery_steps=list(model.recover(model.initial)[1]))
        result["atomic_model_status"] = model.mode_b()
        result["complete"] = True
    except UnsupportedFragment as exc:
        result.update(reason=str(exc), complete=False)
    except TimeoutError as exc:
        result.update(reason=str(exc), complete=False)
    if model:
        result.update(examined_states=model.examined, recovery_queries=model.repair_queries, game_cells=model.game_cells)
    result["duration_seconds"] = round(monotonic() - started, 6)
    return result


def _generated_fixture():
    """AWS-shaped finite-model facts only; never an observed inventory."""
    account, region = "123456789012", "us-east-1"
    attacker, recovery, restore = (f"arn:aws:iam::{account}:role/{name}" for name in ("ModelAttacker", "ModelRecovery", "ModelRestore"))
    key = f"arn:aws:kms:{region}:{account}:key/11111111-2222-3333-4444-555555555555"
    workload = f"arn:aws:ec2:{region}:{account}:volume/vol-00000000000000001"
    vault = f"arn:aws:backup:{region}:{account}:backup-vault:ModelValidation"
    backup_arn = f"arn:aws:ec2:{region}:{account}:snapshot/snap-00000000000000001"
    backup = "recovery-point::" + backup_arn
    def policy(actions, resource="*", effect="Allow"):
        return {"Statement": [{"Effect": effect, "Action": actions, "Resource": resource}]}
    def principal(role, actions):
        return {"arn": role, "account_id": account, "identity_policies": [policy(actions)], "trust_policy": {"Statement": []},
                "session_policies": [], "coverage": {"identity_policies_complete": True, "boundary_complete": True,
                "trust_complete": True, "session_policies": "absent", "scp": "absent", "rcp": "absent"}}
    restore_principal = principal(restore, ["ec2:CreateVolume", "kms:Decrypt"])
    restore_principal["trust_policy"] = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "backup.amazonaws.com"}}]}
    key_policy = policy("kms:*")
    key_policy["Statement"][0]["Principal"] = {"AWS": f"arn:aws:iam::{account}:root"}
    incident = datetime(2026, 10, 11, tzinfo=timezone.utc)
    snapshot = {"account_id": account, "regions": [region], "source": "import", "collected_at": incident.isoformat(), "gaps": [],
                "resources": [{"id": workload, "type": "ebs_volume", "account_id": account, "region": region, "properties": {"state": "available"}},
                              {"id": key, "type": "kms_key", "account_id": account, "region": region, "properties": {"state": "Enabled", "key_spec": "SYMMETRIC_DEFAULT", "multi_region": False, "Origin": "AWS_KMS", "key_policy": key_policy, "key_policy_complete": True, "grants_complete": True, "grants": []}},
                              {"id": vault, "type": "backup_vault", "account_id": account, "region": region, "properties": {"locked": True, "lock_mode": "compliance", "lock_date": (incident - timedelta(days=10)).isoformat(), "access_policy_complete": True}},
                              {"id": backup, "type": "recovery_point", "account_id": account, "region": region, "properties": {"arn": backup_arn, "resource_type": "EBS", "status": "COMPLETED", "created_at": (incident - timedelta(minutes=30)).isoformat(), "encrypted": True, "restore_metadata": {"availabilityZone": region + "a", "volumeType": "gp3", "volumeSize": "8"}}}],
                "principals": [principal(attacker, ["ec2:DescribeVolumes"]), principal(recovery, ["backup:StartRestoreJob", "iam:PassRole", "kms:EnableKey", "kms:CancelKeyDeletion"]), restore_principal],
                "relationships": [{"source": workload, "target": backup, "kind": "backed_up_by"}, {"source": backup, "target": key, "kind": "encrypted_by"}, {"source": backup, "target": vault, "kind": "stored_in"}]}
    contract = {"name": "Generated reference-only recovery contract", "workload_id": workload, "compromised_principal_arn": attacker,
                "recovery_principal_arn": recovery, "backup_ids": [backup], "required_key_ids": [], "incident_at": incident.isoformat(), "rpo_minutes": 60,
                "destination": {"account_id": account, "region": region, "restore_role_arn": restore, "network_available": True, "provisioning_available": True, "compatible": True},
                "validation": {"description": "Declared model-only application success predicate", "evidence_status": "declared", "required_actions": [{"principal_arn": restore, "action": "ec2:CreateVolume", "resource_arn": "*"}]}, "required_operations": []}
    return snapshot, contract, {"attack_depth": 2, "recovery_depth": 8, "max_states": 20000, "timeout_seconds": 10}


def generated_reference_cases():
    """Yield deterministic input variations for reproducible differential checks.

    Every case is a generated model test. Results are computed independently
    by reference_analyze, never stored as canned application output.
    """
    def case(identity, family, mutate=lambda s, c, b: None):
        snapshot, contract, bounds = _generated_fixture()
        mutate(snapshot, contract, bounds)
        return {"id": identity, "family": family, "input_kind": "generated_model_test", "snapshot": snapshot,
                "contract": contract, "bounds": bounds}
    def actions(snapshot, actor, values, resource="*"):
        snapshot["principals"][actor]["identity_policies"] = [{"Statement": [{"Effect": "Allow", "Action": values, "Resource": resource}]}]
    yield case("baseline", "direct_restore")
    for state in ("Disabled", "PendingDeletion", "Deleted"):
        yield case("initial-" + state.lower(), "initial_key_state", lambda s, c, b, state=state: s["resources"][1]["properties"].update(state=state))
    for state, depth in (("Enabled", 2), ("Enabled", 3), ("Disabled", 3), ("Disabled", 4), ("PendingDeletion", 4), ("PendingDeletion", 5)):
        yield case(f"depth-{state.lower()}-{depth}", "complete_recovery_action_bound", lambda s, c, b, state=state, depth=depth: (s["resources"][1]["properties"].update(state=state), b.update(recovery_depth=depth)))
    for operation in ("kms:DisableKey", "kms:ScheduleKeyDeletion", "iam:PutRolePolicy"):
        for containment in (False, True):
            def mutate(s, c, b, operation=operation, containment=containment):
                actions(s, 0, [operation])
                if containment:
                    s["principals"][1]["identity_policies"][0]["Statement"].append({"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": c["compromised_principal_arn"]})
            yield case(f"attack-{operation.replace(':', '-').lower()}-contain-{str(containment).lower()}", "defender_authority", mutate)
    for repair in ("kms:EnableKey", "kms:CancelKeyDeletion"):
        def mutate(s, c, b, repair=repair):
            actions(s, 0, ["kms:DisableKey" if repair == "kms:EnableKey" else "kms:ScheduleKeyDeletion"])
            retained = [a for a in s["principals"][1]["identity_policies"][0]["Statement"][0]["Action"] if a != repair]
            actions(s, 1, retained)
        yield case("missing-" + repair.replace(":", "-").lower(), "recovery_repair_authority", mutate)
    for mode in ("none", "governance", "compliance_grace", "compliance"):
        for depth in (1, 2):
            def mutate(s, c, b, mode=mode, depth=depth):
                actions(s, 0, ["backup:DeleteRecoveryPoint", "backup:DeleteBackupVaultLockConfiguration"])
                properties = s["resources"][2]["properties"]
                properties.update(locked=mode != "none", lock_mode=mode)
                if mode == "compliance_grace":
                    properties["lock_date"] = "2026-10-20T00:00:00Z"
                b["attack_depth"] = depth
            yield case(f"vault-{mode}-depth-{depth}", "vault_lock_ordering", mutate)
    for operation in ("kms:DisableKey", "backup:DeleteRecoveryPoint", "iam:PutRolePolicy"):
        def mutate(s, c, b, operation=operation):
            actions(s, 0, [operation])
            s["principals"][0]["identity_policies"][0]["Statement"].append({"Effect": "Deny", "Action": operation, "Resource": "*"})
        yield case("deny-" + operation.replace(":", "-").lower(), "explicit_deny_precedence", mutate)
    yield case("role-mutation-resource-outside", "resource_matching", lambda s, c, b: actions(s, 0, ["iam:PutRolePolicy"], c["compromised_principal_arn"]))
    yield case("key-action-case-insensitive", "action_matching", lambda s, c, b: actions(s, 0, ["KMS:DISABLEKEY"]))
    yield case("key-resource-case-sensitive", "resource_matching", lambda s, c, b: actions(s, 0, ["kms:DisableKey"], s["resources"][1]["id"].upper()))
    yield case("rpo-stale", "rpo", lambda s, c, b: c.update(rpo_minutes=10))
    yield case("rpo-exact-boundary", "rpo", lambda s, c, b: c.update(rpo_minutes=30))
    for dependency in ("kms:Decrypt", "ec2:CreateVolume"):
        yield case("restore-missing-" + dependency.replace(":", "-").lower(), "restore_execution_role", lambda s, c, b, dependency=dependency: actions(s, 2, [a for a in ("kms:Decrypt", "ec2:CreateVolume") if a != dependency]))
    yield case("backup-service-trust-denied", "service_trust", lambda s, c, b: s["principals"][2]["trust_policy"]["Statement"][0].update(Effect="Deny"))
    for field in ("network_available", "provisioning_available", "compatible"):
        yield case("destination-" + field + "-false", "declared_destination", lambda s, c, b, field=field: c["destination"].update({field: False}))
    yield case("restore-submit-permission-absent", "restore_submission", lambda s, c, b: actions(s, 1, ["iam:PassRole", "kms:EnableKey", "kms:CancelKeyDeletion"]))
    yield case("restore-passrole-permission-absent", "restore_submission", lambda s, c, b: actions(s, 1, ["backup:StartRestoreJob", "kms:EnableKey", "kms:CancelKeyDeletion"]))

