"""Retain selected-policy replay for independently acquired attacker sessions.

Every input is generated local validation data. All predeclared attempts are
retained; this driver never opens an application database or calls AWS.
"""
from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app.engine import analyze_inventory
from backend.app.engine.analysis import VERSION
from backend.validation.authority_recovery import (
    _authority_fixture, generated_authority_recovery_cases)
from backend.validation.certificates import (
    CERTIFICATE_VERIFIER_VERSION, _AuthorityCertificateReference,
    canonical_sha256, verify_strategy_certificate)
from backend.validation.reporting import source_manifest
from backend.validation.shared_key_recovery import _shared_key_fixture
from scripts.validate_delayed_validation import _positive_row as _base_positive_row
from scripts.validate_strategy_certificates import (
    POSITIVE_FLAGS, PROVIDER_FLAGS, certificate_mutations, generated_certificate_cases)


EXTRA_SOURCES = (
    "backend/validation/certificates.py", "backend/validation/recovery_closure.py",
    "backend/validation/authority_recovery.py", "backend/validation/shared_key_recovery.py",
    "backend/validation/joint_recovery.py", "backend/validation/reference.py",
    "backend/validation/reporting.py", "scripts/validate_strategy_certificates.py",
    "scripts/validate_delayed_validation.py", "scripts/validate_authority_certificates.py")


def _inputs(case, objective="conservative"):
    inputs = deepcopy({name: case[name] for name in ("snapshot", "contract", "bounds")})
    inputs["bounds"].update(strategy_certificate=True, max_states=200000, timeout_seconds=10)
    inputs["bounds"]["containment_timing"]["recovery_containment"] = objective
    return inputs


def generated_positive_cases():
    for case in generated_authority_recovery_cases():
        if case["hand_checked_model_status"] == "winning_within_model":
            for objective in ("conservative", "strategy_specific"):
                yield {"id": case["id"] + "-" + objective, "family": case["family"],
                       "cohort": "authority_predeclared_winners", "inputs": _inputs(case, objective),
                       "hand_checked_reason": case["hand_checked_reason"]}
    for auxiliaries in (1, 2):
        for lag in (0, 1, 2):
            for visible in (False, True):
                snapshot, contract, bounds = _authority_fixture(auxiliaries, 2)
                roles = [snapshot["principals"][index]["arn"] for index in (0, *range(3, 3 + auxiliaries))]
                for index in (0, *range(3, 3 + auxiliaries)):
                    snapshot["principals"][index]["identity_policies"] = [{"Statement": [
                        {"Effect": "Allow", "Action": "kms:DisableKey", "Resource": "*"}]}]
                snapshot["principals"][1]["identity_policies"][0]["Statement"][1]["Resource"] = roles
                for resource in snapshot["resources"]:
                    if resource["type"] == "kms_key":
                        resource["properties"]["state"] = "Disabled" if auxiliaries == 1 else "PendingDeletion"
                bounds.update(strategy_certificate=True, max_states=200000, timeout_seconds=10)
                timing = bounds["containment_timing"]
                timing.update(initial_attacker_role_arns=roles, horizon_ticks=6,
                              observation_lag_ticks=lag,
                              recovery_containment="conservative" if visible else "strategy_specific")
                timing["operation_delays"]["iam:PutRolePolicy"] = {"min_ticks": 0, "max_ticks": 1}
                if not visible:
                    timing["observation_fields"].remove("attacker_roles")
                recovery = timing["recovery"]
                recovery.update(deadline_ticks=16, sessions_valid_through_tick=16)
                for operation in ("backup:StartRestoreJob", "backup:WaitForRestoreCompletion"):
                    recovery["operation_delays"][operation] = {"min_ticks": 0, "max_ticks": 1}
                recovery["operation_delays"]["application:Validate"] = {"min_ticks": 1, "max_ticks": 3}
                yield {"id": f"stress-held{auxiliaries + 1}-lag{lag}-visible{int(visible)}",
                       "family": "held_sessions_delayed_observation_stress", "cohort": "authority_stress",
                       "inputs": {"snapshot": snapshot, "contract": contract, "bounds": bounds},
                       "hand_checked_reason": "Every initially held dangerous session needs its own effective denial; denying its parent does not erase it. At most three denials, two selected-key repairs, delayed restore and validation, and up to two stale observation ticks fit the supplied sixteen-tick deadline and unchanged response budget."}
    for case in generated_certificate_cases():
        yield {**case, "cohort": "established_distinct_baseline"}
    for helper in (False, True):
        for state in ("Enabled", "Disabled", "PendingDeletion"):
            snapshot, contract, bounds = _shared_key_fixture("shared", helper)
            for resource in snapshot["resources"]:
                if resource["type"] == "kms_key":
                    resource["properties"]["state"] = state
            bounds.update(strategy_certificate=True, max_states=200000, timeout_seconds=10)
            bounds["containment_timing"]["recovery_containment"] = "strategy_specific"
            yield {"id": f"shared-baseline-helper{int(helper)}-{state.lower()}",
                   "family": "established_shared_physical_key", "cohort": "established_shared_baseline",
                   "inputs": {"snapshot": snapshot, "contract": contract, "bounds": bounds},
                   "hand_checked_reason": "The established shared-key reference remains selected. One physical key is repaired once, optional responder helper acquisition is retained, and both backup dependencies use that same key slot."}


def generated_negative_cases():
    identities = {
        "held-derived-depth0-deny0", "held-derived-depth2-deny0", "held3-deny2-deadline6",
        "joint-authority-budget3", "initial-overlap1", "initial-overlap2",
        "caller0-trust1-td0-id0", "acquired-overlap1-immediate0",
        "chain-visible0-depth2-final-deny0", "acquired-universal-restore-failure",
        "acquired-universal-validation-failure", "derived-two-survivors-visible0-deny1-deadline5"}
    for case in generated_authority_recovery_cases():
        if case["id"] in identities:
            yield {"id": case["id"], "family": case["family"], "inputs": _inputs(case),
                   "expected_model_status": case["hand_checked_model_status"],
                   "hand_checked_reason": case["hand_checked_reason"]}


def _verify(certificate, inputs):
    return verify_strategy_certificate(certificate, **inputs, timeout_seconds=10, max_states=200000)


def authority_specific_mutations(certificate, inputs):
    """Deterministic graph and full-source attacks beyond the common families."""
    primary = inputs["contract"]["compromised_principal_arn"]
    protected = {primary, inputs["contract"]["recovery_principal_arn"],
                 inputs["contract"]["destination"]["restore_role_arn"]}
    auxiliaries = [principal for principal in inputs["snapshot"]["principals"] if principal["arn"] not in protected]
    if not auxiliaries:
        return

    def change(identity, mutate, *, external=None, expected="invalid"):
        selected = deepcopy(certificate)
        mutate(selected)
        return {"id": identity, "certificate": selected,
                "inputs": inputs if external is None else external, "expected_status": expected}

    multiple = next((node for node in certificate["nodes"]
                     if len(node["observation"]["fields"].get("attacker_roles", [])) > 1), None)
    if multiple:
        yield change("erase_independently_held_role_observation", lambda value: next(
            node for node in value["nodes"] if node["id"] == multiple["id"]
        )["observation"]["fields"]["attacker_roles"].pop())
    deny = next((node for node in certificate["nodes"]
                 if node["action"].get("action") == "iam:PutRolePolicy"
                 and node["action"].get("resource_id") != primary), None)
    if deny:
        yield change("replace_derived_session_deny_with_parent_deny", lambda value: next(
            node for node in value["nodes"] if node["id"] == deny["id"]
        )["action"].update(resource_id=primary))
    branching = next((node for node in certificate["nodes"] if len(node["branches"]) > 1
                      and any(branch["observation"]["fields"].get("attacker_roles") for branch in node["branches"])), None)
    if branching:
        yield change("drop_observed_role_acquisition_branch", lambda value: next(
            node for node in value["nodes"] if node["id"] == branching["id"]
        )["branches"].pop())
    operation = next(node for node in certificate["nodes"] if "actor" in node["action"])
    yield change("use_attacker_session_as_recovery_actor", lambda value: next(
        node for node in value["nodes"] if node["id"] == operation["id"]
    )["action"].update(actor=auxiliaries[0]["arn"]))
    trust = deepcopy(inputs)
    auxiliary = next(principal for principal in trust["snapshot"]["principals"]
                     if principal["arn"] == auxiliaries[0]["arn"])
    auxiliary["trust_policy"] = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": primary + "-uncollected-caller"}}]}
    yield change("rebind_direct_trust_to_uncollected_caller", lambda value: value.update(
        inputs_sha256={name: canonical_sha256(data) for name, data in trust.items()}), external=trust, expected="unsupported")
    caller = deepcopy(inputs)
    caller["snapshot"]["principals"][0]["identity_policies"].append({"Statement": [
        {"Effect": "Allow", "Action": "iam:UpdateAssumeRolePolicy", "Resource": "*"}]})
    yield change("rebind_caller_with_unmodeled_trust_mutation", lambda value: value.update(
        inputs_sha256={name: canonical_sha256(data) for name, data in caller.items()}), external=caller, expected="unsupported")


def _descriptor(mutation):
    return {"id": mutation["id"], "expected_status": mutation["expected_status"],
            "certificate_sha256": canonical_sha256(mutation["certificate"]),
            "external_inputs_sha256": {name: canonical_sha256(value)
                                         for name, value in mutation["inputs"].items()}}


def _mutation_row(mutation):
    descriptor = _descriptor(mutation)
    checked = _verify(mutation["certificate"], mutation["inputs"])
    return {**descriptor, "descriptor_sha256": canonical_sha256(descriptor), "verification": checked,
            "rejected_as_expected": checked["status"] == mutation["expected_status"]
                and not any(checked[flag] for flag in POSITIVE_FLAGS)}


def remove_auxiliary_trust(inputs):
    changed = deepcopy(inputs)
    primary = {changed["contract"]["compromised_principal_arn"], changed["contract"]["recovery_principal_arn"],
               changed["contract"]["destination"]["restore_role_arn"]}
    for principal in changed["snapshot"]["principals"]:
        if principal["arn"] not in primary:
            principal["trust_policy"] = {"Statement": []}
    return changed


def _positive_row(case):
    row = _base_positive_row(case)
    if isinstance(row["certificate"], dict) and case["cohort"].startswith("authority_"):
        row["mutations"].extend(_mutation_row(mutation)
                                for mutation in authority_specific_mutations(row["certificate"], row["inputs"]))
        changed = remove_auxiliary_trust(row["inputs"])
        selected = deepcopy(row["certificate"])
        selected["inputs_sha256"] = {name: canonical_sha256(value) for name, value in changed.items()}
        row["external_trust_rebinding"] = {
            "inputs": changed, "inputs_sha256": canonical_sha256(changed),
            "certificate_sha256": canonical_sha256(selected), "verification": _verify(selected, changed),
            "source_content_changed": canonical_sha256(changed) != row["inputs_sha256"],
            "reproduction": "Copy the retained certificate and replace inputs_sha256 with canonical hashes of these full external inputs.",
            "scope": "A separate policy replay against deliberately changed external trust facts. Removal does not revoke already held sessions. Success or refusal is retained as observed; it does not rewrite server-pinned assessment inputs or authenticate any fact."}
    return row


def _negative_row(case):
    before = canonical_sha256(case["inputs"])
    timed = analyze_inventory(**case["inputs"])["strategy"]["timed_model"]
    envelope = timed.get("strategy_certificate", {})
    return {**case, "inputs_sha256": before, "inputs_unchanged": canonical_sha256(case["inputs"]) == before,
            "model_status": timed["model_status"],
            "capture": {key: value for key, value in envelope.items() if key != "certificate"},
            "status_as_expected": timed["model_status"] == case["expected_model_status"],
            "capture_unavailable": envelope.get("status") == "unavailable" and "certificate" not in envelope}


def generated_refusal_inputs():
    all_cases = {case["id"]: case for case in generated_authority_recovery_cases()}
    for identity in ("caller0-trust1-td0-id0", "initial-overlap1"):
        yield {"id": identity, "inputs": _inputs(all_cases[identity]), "expected_status": "unsupported",
               "scope": "Selected-policy safety guard refusal; this is not solely constructor rejection."}
    seed = _inputs(all_cases["held-derived-depth1-deny1"])
    for identity in ("too_many_collected_authority_roles", "wildcard_authority_action",
                     "conditional_auxiliary_trust", "responder_helper_and_attacker_auxiliary"):
        changed = deepcopy(seed)
        if identity == "too_many_collected_authority_roles":
            original_auxiliary = changed["snapshot"]["principals"][3]
            for suffix in ("-extra-a", "-extra-b"):
                auxiliary = deepcopy(original_auxiliary)
                auxiliary["arn"] += suffix
                changed["snapshot"]["principals"].append(auxiliary)
        elif identity == "wildcard_authority_action":
            changed["snapshot"]["principals"][0]["identity_policies"].append({"Statement": [
                {"Effect": "Allow", "Action": "sts:*", "Resource": "*"}]})
        elif identity == "conditional_auxiliary_trust":
            changed["snapshot"]["principals"][3]["trust_policy"]["Statement"][0]["Condition"] = {
                "StringEquals": {"aws:PrincipalOrgID": "generated-unproved-condition"}}
        else:
            recovery = changed["snapshot"]["principals"][1]
            helper = deepcopy(recovery)
            helper["arn"] += "-helper"
            helper["identity_policies"] = [{"Statement": []}]
            helper["trust_policy"] = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                       "Principal": {"AWS": recovery["arn"]}}]}
            changed["snapshot"]["principals"].append(helper)
            recovery["identity_policies"].append({"Statement": [
                {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": helper["arn"]}]})
        yield {"id": identity, "inputs": changed, "expected_status": "unsupported",
               "scope": "Full original-source fragment refusal; no policy/trust/resource facts may be discarded by fragment selection."}


def _refusal_rows(cases):
    source = next(case for case in cases if case["cohort"] == "authority_predeclared_winners")
    rows = []
    for case in generated_refusal_inputs():
        certificate = deepcopy(source["certificate"])
        certificate["inputs_sha256"] = {name: canonical_sha256(value) for name, value in case["inputs"].items()}
        checked = _verify(certificate, case["inputs"])
        earlier = None
        origin = "Externally rebound graph used only to probe full-source fragment refusal; not a production policy for these source facts."
        if case["id"] in {"caller0-trust1-td0-id0", "initial-overlap1"}:
            # Preserve the first probe too: a graph rebound to a different
            # initial held/key observation is correctly invalid before the
            # guard runs. The separate exact-root false handoff isolates the
            # guard's explicit unsupported result instead of conflating it
            # with that earlier graph mismatch.
            earlier = {"certificate": certificate, "certificate_sha256": canonical_sha256(certificate),
                       "verification": checked,
                       "scope": "Retained original rebound graph attempt; its initial observation differs and is rejected before the selected safety guard."}
            local_bounds = deepcopy(case["inputs"]["bounds"])
            local_bounds.pop("strategy_certificate", None)
            model = _AuthorityCertificateReference(case["inputs"]["snapshot"],
                                                   case["inputs"]["contract"], local_bounds)
            elapsed, responses, _, _, observation = model.root
            tick, fields = observation
            certificate = {"schema_version": 1, "kind": "cloudsentinel_joint_strategy",
                           "engine_version": "handcrafted-independent-guard-probe",
                           "inputs_sha256": {name: canonical_sha256(value) for name, value in case["inputs"].items()},
                           "root_node_id": "guard-probe-root",
                           "nodes": [{"id": "guard-probe-root", "phase": "containment",
                                      "elapsed_ticks": elapsed, "response_actions_remaining": responses,
                                      "observation": json.loads(json.dumps({"observed_tick": tick, "fields": dict(fields)})),
                                      "action": {"action": "enter_recovery"}, "branches": []}]}
            checked = _verify(certificate, case["inputs"])
            origin = "Handcrafted one-node false handoff with its exact independently reconstructed initial observation. It isolates a protected/uncertain authority guard; no completed production policy or successful replay is claimed."
        rows.append({**case, "inputs_sha256": canonical_sha256(case["inputs"]),
                     "certificate": certificate, "certificate_sha256": canonical_sha256(certificate),
                     "verification": checked,
                     "certificate_origin": origin, "earlier_rebound_source_graph_check": earlier,
                     "refused_as_expected": checked["status"] == case["expected_status"]
                         and not any(checked[flag] for flag in POSITIVE_FLAGS)})
    return rows


def build_report():
    sources = source_manifest(EXTRA_SOURCES)
    cases = [_positive_row(case) for case in generated_positive_cases()]
    negatives = [_negative_row(case) for case in generated_negative_cases()]
    refusals = _refusal_rows(cases)
    mutations = [mutation for case in cases for mutation in case["mutations"]]
    rebindings = [case["external_trust_rebinding"] for case in cases if "external_trust_rebinding" in case]
    checks = [case["verification"] for case in cases if case["verification"] is not None]
    checks.extend(case["verification"] for case in [*mutations, *rebindings, *refusals])
    checks.extend(case["earlier_rebound_source_graph_check"]["verification"] for case in refusals
                  if case["earlier_rebound_source_graph_check"] is not None)
    cohorts = {}
    for cohort in ("authority_predeclared_winners", "authority_stress", "established_distinct_baseline", "established_shared_baseline"):
        selected = [case for case in cases if case["cohort"] == cohort]
        cohorts[cohort] = {"attempted_policies": len(selected),
                           "production_statuses": dict(Counter(case["model_status"] for case in selected)),
                           "capture_statuses": dict(Counter(case["capture"].get("status", "missing") for case in selected)),
                           "verified_policies": sum(bool(case["verification"] and case["verification"]["verified"]) for case in selected),
                           "branching_policies": sum(case.get("branching_node_count", 0) > 0 for case in selected)}
    summary = {"cohorts": cohorts, "attempted_positive_policies": len(cases),
               "complete_production_certificates": sum(case["capture"].get("status") == "available" for case in cases),
               "verified_positive_policies": sum(bool(case["verification"] and case["verification"]["verified"]) for case in cases),
               "incomplete_or_unavailable_positive_captures": sum(case["capture"].get("status") != "available" for case in cases),
               "reference_fragments": dict(Counter(case["verification"].get("reference_fragment", "unconstructed")
                                                    for case in cases if case["verification"])),
               "initial_attacker_role_counts": dict(Counter(str(case["verification"].get("initial_attacker_role_count"))
                    for case in cases if case["verification"] and "initial_attacker_role_count" in case["verification"])),
               "mutation_checks": len(mutations), "mutation_families": len({mutation["id"] for mutation in mutations}),
               "mutations_rejected_as_expected": sum(mutation["rejected_as_expected"] for mutation in mutations),
               "accepted_corruptions": sum(mutation["verification"]["verified"] for mutation in mutations),
               "external_trust_rebindings": len(rebindings),
               "changed_external_trust_rebindings": sum(case["source_content_changed"] for case in rebindings),
               "external_trust_rebinding_statuses": dict(Counter(case["verification"]["status"] for case in rebindings)),
               "negative_cases": len(negatives), "negative_statuses": dict(Counter(case["model_status"] for case in negatives)),
               "negative_statuses_as_expected": sum(case["status_as_expected"] for case in negatives),
               "negative_capture_refusals": sum(case["capture_unavailable"] for case in negatives),
               "source_or_guard_refusals": len(refusals),
               "source_or_guard_refusals_as_expected": sum(case["refused_as_expected"] for case in refusals),
               "earlier_rebound_graph_mismatches_retained": sum(
                   case["earlier_rebound_source_graph_check"] is not None for case in refusals),
               "all_inputs_unchanged": all(case["inputs_unchanged"] for case in [*cases, *negatives]),
               "provider_and_authenticity_flags_remain_false": all(not any(check[flag] for flag in PROVIDER_FLAGS) for check in checks)}
    return {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
            "engine_version": VERSION, "verifier_version": CERTIFICATE_VERIFIER_VERSION,
            "evidence_kind": "generated_local_acquired_attacker_authority_selected_policy_replay",
            "aws_calls": 0, "application_database_writes": 0,
            "environment": {"python": platform.python_version(), "platform": platform.platform()},
            "sources": sources, "sources_unchanged_during_run": source_manifest(EXTRA_SOURCES) == sources,
            "summary": summary, "cases": cases, "negative_cases": negatives, "refusals": refusals,
            "selection": "All 56 predeclared winning authority configurations are attempted under both recovery objectives (112), plus all twelve specified held-session/lag/visibility timing stresses, the complete 25-case distinct baseline and six shared-key/helper states. All 155 positive attempts, twelve predeclared negatives and six structural/guard probes are retained without post-synthesis filtering.",
            "independence": "Whole-source independent authority validation precedes policy-free structural projection. Numeric held-role masks survive source denial and spent attack budgets. Independent closure guards preserve unsupported protected overlap and uncertain direct-trust acquisition; completion-only validation uses the inherited event model. Replay follows only supplied choices and every opposing branch, never synthesizing a replacement. The authority, shared and legacy fragments reuse the earlier independent numeric graph; this is not another independent oracle. Shared physical keys plus acquired attacker authority remain unsupported together.",
            "mutation_reproduction": "Common certificate_mutations() plus authority_specific_mutations() deterministically reproduce each retained corruption from its full inputs and selected certificate. Descriptor hashes bind family, expected status, changed graph hash and external-input hashes. Separate remove_auxiliary_trust() rebindings deliberately change the external subject; replay may verify a still-valid policy, reject an obsolete branch or refuse unsupported evidence. Already held sessions are never removed by trust edits.",
            "claim_scope": "Conditional selected finite-policy replay over the documented distinct-key, three-to-five-role acquired-session fragment and preserved legacy/shared fragments. Generated timing/outcome assumptions are not AWS measurements. Content hashes do not authenticate sources. No live cloud conformance, actual restoration/application result, general theorem, originality or operational deadline guarantee is established. Historical reports remain unchanged."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/validation/authority-certificates-v1.4-20261017.json")
    args = parser.parse_args()
    report = build_report()
    report["report_payload_sha256"] = canonical_sha256(report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    summary = report["summary"]
    print(json.dumps({"report": str(args.output.resolve()), **summary,
                      "sources_unchanged_during_run": report["sources_unchanged_during_run"]}))
    expected = summary["attempted_positive_policies"]
    passed = (summary["complete_production_certificates"] == expected
              and summary["verified_positive_policies"] == expected
              and summary["mutations_rejected_as_expected"] == summary["mutation_checks"]
              and summary["accepted_corruptions"] == 0
              and summary["negative_statuses_as_expected"] == summary["negative_cases"] == 12
              and summary["negative_capture_refusals"] == summary["negative_cases"]
              and summary["source_or_guard_refusals_as_expected"] == summary["source_or_guard_refusals"] == 6
              and summary["all_inputs_unchanged"] and summary["provider_and_authenticity_flags_remain_false"]
              and report["sources_unchanged_during_run"])
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
