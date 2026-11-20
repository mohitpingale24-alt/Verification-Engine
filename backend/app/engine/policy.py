"""Conservative authorization for the explicitly documented IAM role fragment.

No AWS calls occur here. Unknown request context or uncollected policy layers are
never silently treated as an allow. Decisions carry the reason for their scope.
"""
from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
import json
from typing import Any


@dataclass(frozen=True)
class Decision:
    value: str
    reasons: tuple[str, ...] = ()

    @property
    def allowed(self) -> bool:
        return self.value == "allow"


def values(value: Any) -> list:
    return value if isinstance(value, list) else [value]


def account(arn: str) -> str:
    parts = str(arn).split(":")
    return parts[4] if len(parts) > 4 else ""


def document(value: Any) -> dict | None:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, TypeError):
            return None
    return value if isinstance(value, dict) else None


def match(pattern: Any, actual: str, case_sensitive: bool = True) -> bool | None:
    if not isinstance(pattern, str) or "${" in pattern:
        return None
    return fnmatchcase(actual if case_sensitive else actual.lower(),
                       pattern if case_sensitive else pattern.lower())


def _patterns(patterns: Any, actual: str, case_sensitive: bool = True) -> bool | None:
    outcomes = [match(p, actual, case_sensitive) for p in values(patterns)]
    return True if True in outcomes else None if None in outcomes else False


def conditions(conditions: Any, context: dict) -> bool | None:
    if not isinstance(conditions, dict):
        return None
    outcomes = []
    for operator, clauses in conditions.items():
        if not isinstance(clauses, dict):
            outcomes.append(None)
            continue
        for key, expected in clauses.items():
            if key not in context:
                # Absence from collected context is lack of evidence, not proof
                # that AWS omits this context key in the eventual request.
                outcomes.append(None)
                continue
            actual = context[key]
            if isinstance(actual, (dict, list, tuple, set)):
                outcomes.append(None)
                continue
            if operator == "Null":
                outcomes.append(str(actual is None).lower() in [str(e).lower() for e in values(expected)])
                continue
            if actual is None:
                outcomes.append(operator.endswith("IfExists"))
                continue
            op = operator.removesuffix("IfExists")
            if op in {"StringEquals", "ArnEquals", "StringNotEquals", "ArnNotEquals", "StringEqualsIgnoreCase"}:
                expected_values = [str(e) for e in values(expected)]
                actual_values = [str(a) for a in values(actual)]
                if any("${" in e for e in expected_values):
                    outcomes.append(None)
                    continue
                if op == "StringEqualsIgnoreCase":
                    expected_values = [e.lower() for e in expected_values]
                    actual_values = [a.lower() for a in actual_values]
                ok = any(a == e for a in actual_values for e in expected_values)
                outcomes.append(not ok if "NotEquals" in op else ok)
            elif op in {"StringLike", "ArnLike", "StringNotLike", "ArnNotLike"}:
                checks = [_patterns(expected, str(a)) for a in values(actual)]
                ok = True if True in checks else None if None in checks else False
                outcomes.append(None if ok is None else not ok if "NotLike" in op else ok)
            elif op == "Bool":
                outcomes.append(str(actual).lower() in [str(e).lower() for e in values(expected)])
            elif op in {"NumericEquals", "NumericLessThan", "NumericLessThanEquals", "NumericGreaterThan", "NumericGreaterThanEquals"}:
                try:
                    a = float(actual)
                    outcomes.append(any({"NumericEquals": a == float(e), "NumericLessThan": a < float(e),
                                         "NumericLessThanEquals": a <= float(e), "NumericGreaterThan": a > float(e),
                                         "NumericGreaterThanEquals": a >= float(e)}[op] for e in values(expected)))
                except (TypeError, ValueError):
                    outcomes.append(None)
            else:
                outcomes.append(None)
    return False if False in outcomes else None if None in outcomes else True


def _principal_match(spec: Any, principal_arn: str, allow_account: bool = False) -> bool | None:
    if spec == "*":
        return True
    if not isinstance(spec, dict):
        return None
    if any(k not in {"AWS", "Service"} for k in spec):
        return None
    checks = []
    if "Service" in spec:
        checks.append(_patterns(spec["Service"], principal_arn) if not principal_arn.startswith("arn:") else False)
    for p in values(spec.get("AWS", [])):
        if p == "*" or p == principal_arn:
            checks.append(True)
        elif isinstance(p, str) and p.endswith(":root"):
            checks.append(bool(allow_account and account(p) == account(principal_arn)))
        elif isinstance(p, str) and p.isdigit():
            checks.append(bool(allow_account and p == account(principal_arn)))
        elif isinstance(p, str) and ("*" in p or ":assumed-role/" in p or p.startswith("AROA")):
            checks.append(None)
        else:
            checks.append(False)
    return True if True in checks else None if None in checks else False


def evaluate_document(policy: Any, action: str, resource: str, principal_arn: str,
                      context: dict | None = None, resource_policy: bool = False,
                      allow_account: bool = False, trust: bool = False) -> Decision:
    doc = document(policy)
    if doc is None:
        return Decision("unknown", ("Missing or malformed policy document",))
    if "Statement" not in doc:
        return Decision("unknown", ("Missing policy Statement",))
    statements = doc.get("Statement", [])
    if not isinstance(statements, (dict, list)):
        return Decision("unknown", ("Malformed policy Statement",))
    allowed = False
    uncertain = []
    for statement in values(statements):
        if not isinstance(statement, dict):
            uncertain.append("Malformed policy statement")
            continue
        checks = []
        if "Action" in statement:
            checks.append(_patterns(statement["Action"], action, False))
        elif "NotAction" in statement:
            m = _patterns(statement["NotAction"], action, False)
            checks.append(None if m is None else not m)
        else:
            checks.append(None)
        if not trust:
            if "Resource" in statement:
                checks.append(_patterns(statement["Resource"], resource))
            elif "NotResource" in statement:
                m = _patterns(statement["NotResource"], resource)
                checks.append(None if m is None else not m)
            else:
                checks.append(None)
        if resource_policy:
            checks.append(_principal_match(statement.get("Principal"), principal_arn, allow_account)
                          if "NotPrincipal" not in statement else None)
        if "Condition" in statement:
            checks.append(conditions(statement["Condition"], context or {}))
        if False in checks:
            continue
        if None in checks or statement.get("Effect") not in {"Allow", "Deny"}:
            uncertain.append(f"Unsupported statement or missing context in {statement.get('Sid', 'unnamed statement')}")
            continue
        if statement["Effect"] == "Deny":
            return Decision("deny", (f"Explicit deny in {statement.get('Sid', 'policy')}",))
        allowed = True
    # An unknown deny can override a supported allow, so remain conservative.
    if uncertain:
        return Decision("unknown", tuple(uncertain))
    return Decision("allow" if allowed else "deny", () if allowed else ("No applicable allow",))


def union(decisions: list[Decision]) -> Decision:
    # 'deny' without an explicit deny is absence of an allow, not an overriding
    # deny. This is why explicit deny reasons are carried separately.
    denies = [d for d in decisions if any(r.startswith("Explicit deny") for r in d.reasons)]
    if denies:
        return denies[0]
    unknown = [d for d in decisions if d.value == "unknown"]
    if unknown:
        return Decision("unknown", tuple(r for d in unknown for r in d.reasons))
    return Decision("allow" if any(d.allowed for d in decisions) else "deny",
                    () if any(d.allowed for d in decisions) else ("No applicable allow",))


class Authorizer:
    def __init__(self, principals: dict[str, dict], resources: dict[str, dict]):
        self.principals = principals
        self.resources = resources
        # The per-state view is immutable. Preserve the old first-match
        # behavior for ARN aliases without scanning the account per request.
        self._resource_arns = {}
        for target in resources.values():
            alias = target.get("properties", {}).get("arn")
            if isinstance(alias, str):
                self._resource_arns.setdefault(alias, target)

    def authorize(self, arn: str, action: str, resource: str, context: dict | None = None,
                  resource_id: str | None = None) -> Decision:
        principal = self.principals.get(arn)
        if principal is None:
            return Decision("unknown", (f"Principal not collected: {arn}",))
        if ":assumed-role/" in arn or ":user/" in arn:
            return Decision("unknown", ("Only normalized IAM role principals are supported",))
        context = {"aws:PrincipalArn": arn, "aws:PrincipalAccount": account(arn), **(context or {})}
        if principal.get("_denied"):
            return Decision("deny", ("Explicit deny in modeled role policy",))
        policies = principal.get("identity_policies")
        if not isinstance(policies, list):
            return Decision("unknown", ("Identity policies not collected",))
        identity = union([evaluate_document(p, action, resource, arn, context) for p in policies])
        explicit = any(r.startswith("Explicit deny") for r in identity.reasons)
        if explicit:
            return identity
        restrictions = []
        if principal.get("permissions_boundary") is not None:
            restrictions.append(evaluate_document(principal["permissions_boundary"], action, resource, arn, context))
        sessions = principal.get("session_policies")
        if isinstance(sessions, list) and sessions:
            # All supplied session policies form one permission set, then
            # intersect with role identity permissions.
            restrictions.append(union([evaluate_document(p, action, resource, arn, context) for p in sessions]))
        denied = [d for d in restrictions if d.value == "deny"]
        if denied:
            return denied[0]
        uncertain = [r for d in restrictions if d.value == "unknown" for r in d.reasons]
        if identity.value == "unknown":
            uncertain.extend(identity.reasons)
        coverage = principal.get("coverage", {})
        for label in ("identity_policies_complete", "boundary_complete"):
            if coverage.get(label) is not True:
                uncertain.append(f"Unverified policy coverage: {label}")
        for label in ("session_policies", "scp", "rcp"):
            if coverage.get(label) not in {"absent", "complete", "not_applicable"}:
                uncertain.append(f"Unverified policy coverage: {label}")
            elif coverage.get(label) == "complete" and label in {"scp", "rcp"}:
                uncertain.append(f"Present {label.upper()} semantics not implemented")
        target = self.resources.get(resource_id or resource)
        if target is None:
            target = self._resource_arns.get(resource)
        if action.lower().startswith("kms:"):
            if target is None:
                return Decision("unknown", ("KMS key resource is missing",))
            props = target.get("properties", {})
            policy = props.get("key_policy", props.get("KeyPolicy"))
            if props.get("key_policy_complete") is not True:
                uncertain.append("KMS key policy coverage is unverified")
            direct = evaluate_document(policy, action, resource, arn, context, True)
            delegation = evaluate_document(policy, action, resource, arn, context, True, True)
            if any(r.startswith("Explicit deny") for r in direct.reasons + delegation.reasons):
                return Decision("deny", direct.reasons + delegation.reasons)
            if props.get("grants", props.get("Grants", [])):
                uncertain.append("KMS grants are present; grant authorization is outside this fragment")
            if props.get("grants_complete") is not True:
                uncertain.append("KMS grant coverage is unverified")
            if action.lower() in {"kms:enablekey", "kms:disablekey", "kms:schedulekeydeletion", "kms:cancelkeydeletion", "kms:putkeypolicy"} and account(arn) != target.get("account_id"):
                return Decision("deny", ("KMS administration API has no cross-account use",))
            if account(arn) != target.get("account_id"):
                grant = Decision("allow") if identity.allowed and delegation.allowed else Decision("unknown", identity.reasons + delegation.reasons) if "unknown" in {identity.value, delegation.value} else Decision("deny", ("Cross-account KMS requires identity and key policy allow",))
            else:
                grant = Decision("allow") if direct.allowed or (delegation.allowed and identity.allowed) else Decision("unknown", identity.reasons + delegation.reasons + direct.reasons) if "unknown" in {identity.value, delegation.value, direct.value} else Decision("deny", ("Key policy does not grant access or enable an applicable identity allow",))
        elif target and target.get("type") == "backup_vault":
            props = target.get("properties", {})
            access = props.get("access_policy")
            if props.get("access_policy_complete") is not True:
                uncertain.append("Backup vault access policy coverage unverified")
            if access is not None:
                resource_decision = evaluate_document(access, action, resource, arn, context, True, True)
                grant = union([identity, resource_decision]) if account(arn) == target.get("account_id") else Decision("unknown", ("Cross-account Backup resource authorization is unsupported",))
            elif props.get("access_policy_complete") is True:
                grant = identity
            else:
                grant = identity
                uncertain.append("Backup vault access policy coverage unverified")
        else:
            grant = identity
        if grant.value == "deny":
            return Decision("unknown", tuple(dict.fromkeys(uncertain + list(grant.reasons)))) if uncertain else grant
        if grant.value == "unknown":
            uncertain.extend(grant.reasons)
        return Decision("unknown", tuple(dict.fromkeys(uncertain))) if uncertain else grant

    def assume(self, caller: str, target: str, context: dict | None = None) -> Decision:
        role = self.principals.get(target)
        if role is None:
            return Decision("unknown", (f"Assumable role not collected: {target}",))
        trust = evaluate_document(role.get("trust_policy"), "sts:AssumeRole", target, caller,
                                  {"aws:PrincipalArn": caller, "aws:PrincipalAccount": account(caller), **(context or {})}, True, True, True)
        identity = self.authorize(caller, "sts:AssumeRole", target, context)
        if identity.value == "deny" and any(r.startswith("Explicit deny") for r in identity.reasons):
            return identity
        if trust.value == "deny":
            return trust
        # Conservatively require caller identity authorization. Same-account
        # direct trust grants without that allow are reported unknown because
        # their boundary/session treatment needs a separate fragment.
        if identity.value == "deny":
            direct = evaluate_document(role.get("trust_policy"), "sts:AssumeRole", target, caller,
                                       context or {}, True, False, True)
            if direct.allowed and account(caller) == account(target):
                return Decision("unknown", ("Direct same-account trust grant without identity allow is unsupported",))
            return identity
        if role.get("coverage", {}).get("trust_complete") is not True:
            return Decision("unknown", ("Role trust coverage incomplete",))
        if identity.allowed and trust.allowed:
            return Decision("allow")
        return Decision("unknown", identity.reasons + trust.reasons)

    def service_trust(self, target: str, service: str, context: dict | None = None) -> Decision:
        role = self.principals.get(target)
        if role is None:
            return Decision("unknown", ("Restore service role was not collected",))
        if role.get("coverage", {}).get("trust_complete") is not True:
            return Decision("unknown", ("Restore service role trust coverage incomplete",))
        return evaluate_document(role.get("trust_policy"), "sts:AssumeRole", target, service,
                                 context or {}, True, False, True)
