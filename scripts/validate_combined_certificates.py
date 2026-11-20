"""Retain selected-policy replay combining shared keys and acquired sessions.

All facts are generated local validation inputs. Every declared attempt is
retained. No network client or application database is opened.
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
from backend.validation.authority_recovery import _authority_fixture, generated_authority_recovery_cases
from backend.validation.certificates import CERTIFICATE_VERIFIER_VERSION, canonical_sha256, verify_strategy_certificate
from backend.validation.reporting import source_manifest
from backend.validation.shared_key_recovery import _shared_key_fixture
from scripts.validate_authority_certificates import authority_specific_mutations, remove_auxiliary_trust
from scripts.validate_delayed_validation import _positive_row as _base_positive_row
from scripts.validate_shared_key_certificates import shared_certificate_mutations, split_topology_inputs
from scripts.validate_strategy_certificates import (
    POSITIVE_FLAGS, PROVIDER_FLAGS, certificate_mutations, generated_certificate_cases)

EXTRA_SOURCES = (
    "backend/validation/certificates.py", "backend/validation/recovery_closure.py",
    "backend/validation/authority_recovery.py", "backend/validation/shared_key_recovery.py",
    "backend/validation/joint_recovery.py", "backend/validation/reference.py",
    "backend/validation/reporting.py", "scripts/validate_strategy_certificates.py",
    "scripts/validate_delayed_validation.py", "scripts/validate_shared_key_certificates.py",
    "scripts/validate_authority_certificates.py", "scripts/validate_combined_certificates.py")


def _policy(snapshot, actor, action, resource="*"):
    snapshot["principals"][actor]["identity_policies"] = [{"Statement": [
        {"Effect": "Allow", "Action": action, "Resource": resource}]}]


def combined_inputs(auxiliaries=1, state="Disabled", lag=0, objective="conservative"):
    snapshot, contract, bounds = _authority_fixture(auxiliaries, 2)
    keys = [resource["id"] for resource in snapshot["resources"] if resource["type"] == "kms_key"]
    for relation in snapshot["relationships"]:
        if relation["kind"] == "encrypted_by":
            relation["target"] = keys[0]
    snapshot["resources"] = [resource for resource in snapshot["resources"] if resource["id"] != keys[1]]
    next(resource for resource in snapshot["resources"] if resource["type"] == "kms_key")["properties"]["state"] = state
    roles = [snapshot["principals"][index]["arn"] for index in (0, *range(3, 3 + auxiliaries))]
    for actor in (0, *range(3, 3 + auxiliaries)):
        _policy(snapshot, actor, "kms:DisableKey")
    snapshot["principals"][1]["identity_policies"][0]["Statement"][1]["Resource"] = roles
    bounds.update(strategy_certificate=True, max_states=200000, timeout_seconds=10)
    timing = bounds["containment_timing"]
    timing.update(initial_attacker_role_arns=roles, horizon_ticks=6,
                  observation_lag_ticks=lag, recovery_containment=objective)
    timing["operation_delays"]["iam:PutRolePolicy"] = {"min_ticks": 0, "max_ticks": 1}
    recovery = timing["recovery"]
    recovery.update(deadline_ticks=16, sessions_valid_through_tick=16)
    for operation in ("backup:StartRestoreJob", "backup:WaitForRestoreCompletion"):
        recovery["operation_delays"][operation] = {"min_ticks": 0, "max_ticks": 1}
    recovery["operation_delays"]["application:Validate"] = {"min_ticks": 1, "max_ticks": 3}
    return {"snapshot": snapshot, "contract": contract, "bounds": bounds}


def _deletion_input(auxiliaries=1, lag=0, objective="conservative", visible=True):
    inputs = combined_inputs(auxiliaries, "Enabled", lag, objective)
    snapshot, timing = inputs["snapshot"], inputs["bounds"]["containment_timing"]
    _policy(snapshot, 0, "ec2:DescribeVolumes")
    for actor in range(3, 3 + auxiliaries):
        _policy(snapshot, actor, "backup:DeleteRecoveryPoint")
    next(resource for resource in snapshot["resources"] if resource["type"] == "backup_vault")["properties"].update(
        locked=False, lock_mode="none")
    timing["operation_delays"]["iam:PutRolePolicy"] = {"min_ticks": 1, "max_ticks": 1}
    timing["observation_fields"] = ["denied_roles", "attacker_roles"]
    timing["recovery"]["observation_fields"] = ["restore_jobs", "application_validation"] + (["deleted"] if visible else [])
    inputs["bounds"]["attack_depth"] = 1
    return inputs


def _case(identity, family, inputs, reason, cohort="combined_cases"):
    return {"id": identity, "family": family, "cohort": cohort, "inputs": inputs, "hand_checked_reason": reason}


def generated_positive_cases():
    for auxiliaries in (1, 2):
        for state in ("Enabled", "Disabled", "PendingDeletion"):
            for lag in (0, 1, 2):
                for objective in ("conservative", "strategy_specific"):
                    yield _case(f"held{auxiliaries + 1}-{state.lower()}-lag{lag}-{objective}",
                        "held_sessions_shared_key_repair", combined_inputs(auxiliaries, state, lag, objective),
                        "Every independently held dangerous role needs an effective denial. The selected shared physical key needs zero, one or two repairs, never one repair per backup. At most three denials, two repairs, restore/validation intervals and two stale observation ticks fit the supplied sixteen-tick deadline.")
    for target in (1, 2):
        for objective in ("conservative", "strategy_specific"):
            inputs = combined_inputs(0, "Enabled", 0, objective)
            snapshot, timing = inputs["snapshot"], inputs["bounds"]["containment_timing"]
            role = snapshot["principals"][target]["arn"]
            _policy(snapshot, 0, "sts:AssumeRole", role)
            snapshot["principals"][target]["trust_policy"]["Statement"].append({
                "Effect": "Allow", "Action": "sts:AssumeRole",
                "Principal": {"AWS": inputs["contract"]["compromised_principal_arn"]}})
            timing["operation_delays"]["iam:PutRolePolicy"] = {"min_ticks": 0, "max_ticks": 0}
            yield _case(f"three-role-protected-route{target}-{objective}", "immediate_deny_prevents_protected_acquisition",
                        inputs, "An immediate effective parent denial prevents its first AssumeRole request. No protected overlap is admitted; both backups retain their actual one-key dependency.")
    for interval in ((0, 1), (1, 1)):
        for visible in (False, True):
            for objective in ("conservative", "strategy_specific"):
                inputs = combined_inputs(1, "Enabled", 1, objective)
                snapshot, timing = inputs["snapshot"], inputs["bounds"]["containment_timing"]
                _policy(snapshot, 0, "sts:AssumeRole", snapshot["principals"][3]["arn"])
                timing["initial_attacker_role_arns"] = [inputs["contract"]["compromised_principal_arn"]]
                timing["operation_delays"]["iam:PutRolePolicy"] = {"min_ticks": interval[0], "max_ticks": interval[1]}
                if not visible:
                    timing["observation_fields"].remove("attacker_roles")
                yield _case(f"acquire-deny{interval[0]}{interval[1]}-visible{int(visible)}-{objective}",
                    "hidden_acquisition_shared_key", inputs,
                    "Delayed parent denial may admit an independently held derived session. Permission to deny both roles closes every branch before repair/restore; hidden role observations cannot erase that possible authority.")
    for visible in (False, True):
        for objective in ("conservative", "strategy_specific"):
            inputs = combined_inputs(2, "Enabled", 1, objective)
            snapshot, timing = inputs["snapshot"], inputs["bounds"]["containment_timing"]
            first, second = (snapshot["principals"][index]["arn"] for index in (3, 4))
            _policy(snapshot, 0, "sts:AssumeRole", first)
            _policy(snapshot, 3, "sts:AssumeRole", second)
            snapshot["principals"][4]["trust_policy"]["Statement"][0]["Principal"] = {"AWS": first}
            timing["initial_attacker_role_arns"] = [inputs["contract"]["compromised_principal_arn"]]
            timing["operation_delays"]["iam:PutRolePolicy"] = {"min_ticks": 1, "max_ticks": 1}
            if not visible:
                timing["observation_fields"].remove("attacker_roles")
            inputs["bounds"]["attack_depth"] = 3
            yield _case(f"chain-visible{int(visible)}-{objective}", "chained_sessions_shared_key", inputs,
                "A downstream attacker session may survive both source denials. Separate denial authority for every acquired role and the actual shared-key map preserve a complete delayed recovery policy.")
    for auxiliaries in (1, 2):
        for lag in (0, 1):
            for objective in ("conservative", "strategy_specific"):
                yield _case(f"backup-survivor-held{auxiliaries + 1}-lag{lag}-{objective}",
                    "per_backup_deletion_with_shared_key", _deletion_input(auxiliaries, lag, objective),
                    "One bounded attacker deletion can remove either physical backup, including the second, without splitting their common key. A fresh deletion observation permits one surviving backup choice after all dangerous held roles are denied.")
    for case in generated_certificate_cases():
        yield {**case, "cohort": "established_distinct_baseline"}
    for helper in (False, True):
        for state in ("Enabled", "Disabled", "PendingDeletion"):
            snapshot, contract, bounds = _shared_key_fixture("shared", helper)
            next(resource for resource in snapshot["resources"] if resource["type"] == "kms_key")["properties"]["state"] = state
            bounds.update(strategy_certificate=True, max_states=200000, timeout_seconds=10)
            bounds["containment_timing"]["recovery_containment"] = "strategy_specific"
            yield _case(f"shared-helper{int(helper)}-{state.lower()}", "preserved_shared_fragment",
                        {"snapshot": snapshot, "contract": contract, "bounds": bounds},
                        "The established shared-key/helper path remains independently supported.", "established_shared_baseline")
    selected_families = set()
    for case in generated_authority_recovery_cases():
        if case["hand_checked_model_status"] != "winning_within_model" or case["family"] in selected_families:
            continue
        selected_families.add(case["family"])
        inputs = deepcopy({name: case[name] for name in ("snapshot", "contract", "bounds")})
        inputs["bounds"].update(strategy_certificate=True, max_states=200000, timeout_seconds=10)
        inputs["bounds"]["containment_timing"]["recovery_containment"] = "conservative"
        yield _case(case["id"], case["family"], inputs, case["hand_checked_reason"], "established_authority_baseline")
        if len(selected_families) == 8:
            break


def generated_negative_cases():
    for identity in ("deleted_common_key", "dangerous_derived_without_deny_depth0", "hidden_backup_choice",
                     "deadline_one", "session_zero", "response_budget_three", "failed_restore",
                     "possible_failed_validation", "protected_initial_overlap", "unresolved_direct_trust",
                     "downstream_session_without_deny", "containment_horizon_one"):
        inputs = combined_inputs()
        snapshot, bounds = inputs["snapshot"], inputs["bounds"]
        timing, recovery = bounds["containment_timing"], bounds["containment_timing"]["recovery"]
        expected = "no_winning_strategy"
        if identity == "deleted_common_key":
            next(resource for resource in snapshot["resources"] if resource["type"] == "kms_key")["properties"]["state"] = "Deleted"
            reason = "Both physical backups depend on the same irreversibly deleted key. Neither alias supplies an independent survivor."
        elif identity == "dangerous_derived_without_deny_depth0":
            _policy(snapshot, 0, "ec2:DescribeVolumes")
            snapshot["principals"][1]["identity_policies"][0]["Statement"][1]["Resource"] = inputs["contract"]["compromised_principal_arn"]
            bounds["attack_depth"] = 0
            reason = "An already held dangerous derived session survives its source denial and a spent attack counter. Missing authority to deny it prevents durable repair."
        elif identity == "hidden_backup_choice":
            inputs = _deletion_input(1, 0, visible=False)
            reason = "Either physical backup may have been deleted. Without a deletion observation there is no uniform common restore choice."
        elif identity == "deadline_one":
            recovery["deadline_ticks"] = 1
            reason = "Two role denials, one repair and serialized restore/validation cannot fit an absolute deadline of one tick."
        elif identity == "session_zero":
            recovery["sessions_valid_through_tick"] = 0
            expected = "unknown"
            reason = "The first required recovery observation lies beyond declared credential validity; missing lifetime evidence is unknown."
        elif identity == "response_budget_three":
            bounds["recovery_depth"] = 3
            reason = "One required key repair plus the three-step pointwise restore obligation already exceed the available response budget."
        elif identity == "failed_restore":
            recovery["restore_outcomes"] = ["FAILED"]
            reason = "Every supplied restore outcome fails; independent held-role containment cannot establish application restoration."
        elif identity == "possible_failed_validation":
            recovery["validation_outcomes"] = ["passed", "failed"]
            reason = "A universal recovery policy must include the supplied failed validation outcome."
        elif identity == "protected_initial_overlap":
            timing["initial_attacker_role_arns"].append(inputs["contract"]["recovery_principal_arn"])
            expected = "unknown"
            reason = "Attacker-held trusted recovery authority invalidates separation of authority and must remain unsupported."
        elif identity == "unresolved_direct_trust":
            _policy(snapshot, 0, "ec2:DescribeVolumes")
            timing["initial_attacker_role_arns"] = [inputs["contract"]["compromised_principal_arn"]]
            snapshot["principals"][1]["identity_policies"][0]["Statement"].pop(1)
            expected = "unknown"
            reason = "Direct auxiliary trust without caller Allow or explicit Deny remains unresolved, and no available role-deny action closes it."
        elif identity == "downstream_session_without_deny":
            inputs = combined_inputs(2, "Enabled")
            snapshot, timing = inputs["snapshot"], inputs["bounds"]["containment_timing"]
            first, second = (snapshot["principals"][index]["arn"] for index in (3, 4))
            _policy(snapshot, 0, "sts:AssumeRole", first)
            _policy(snapshot, 3, "sts:AssumeRole", second)
            snapshot["principals"][4]["trust_policy"]["Statement"][0]["Principal"] = {"AWS": first}
            snapshot["principals"][1]["identity_policies"][0]["Statement"][1]["Resource"] = [
                inputs["contract"]["compromised_principal_arn"], first]
            timing["initial_attacker_role_arns"] = [inputs["contract"]["compromised_principal_arn"]]
            timing["operation_delays"]["iam:PutRolePolicy"] = {"min_ticks": 1, "max_ticks": 1}
            inputs["bounds"]["attack_depth"] = 3
            reason = "Two delayed source denials admit a downstream dangerous session whose own denial is unavailable. The held session survives both source denials."
        else:
            inputs = combined_inputs(2)
            inputs["bounds"]["containment_timing"]["horizon_ticks"] = 1
            reason = "Three dangerous held sessions require three distinct effective denial requests, exceeding the containment horizon."
        yield {"id": identity, "inputs": inputs, "expected_model_status": expected, "hand_checked_reason": reason}


def combined_specific_mutations(certificate, inputs):
    common = {mutation["id"] for mutation in certificate_mutations(certificate, inputs)}
    seen = set(common)
    for mutation in authority_specific_mutations(certificate, inputs):
        if mutation["id"] not in seen:
            seen.add(mutation["id"])
            yield mutation
    for mutation in shared_certificate_mutations(certificate, inputs):
        if mutation["id"] not in seen:
            seen.add(mutation["id"])
            yield mutation


def _verify(certificate, inputs):
    return verify_strategy_certificate(certificate, **inputs, timeout_seconds=10, max_states=200000)


def _mutation_row(mutation):
    descriptor = {"id": mutation["id"], "expected_status": mutation["expected_status"],
                  "certificate_sha256": canonical_sha256(mutation["certificate"]),
                  "external_inputs_sha256": {name: canonical_sha256(value) for name, value in mutation["inputs"].items()}}
    checked = _verify(mutation["certificate"], mutation["inputs"])
    return {**descriptor, "descriptor_sha256": canonical_sha256(descriptor), "verification": checked,
            "rejected_as_expected": checked["status"] == mutation["expected_status"]
                and not any(checked[flag] for flag in POSITIVE_FLAGS)}


def _positive_row(case):
    row = _base_positive_row(case)
    if isinstance(row["certificate"], dict) and case["cohort"] == "combined_cases":
        row["mutations"].extend(_mutation_row(mutation)
                                for mutation in combined_specific_mutations(row["certificate"], row["inputs"]))
        row["external_rebindings"] = []
        for kind, inputs in (("remove_auxiliary_trust", remove_auxiliary_trust(row["inputs"])),
                             ("split_shared_key_same_state", split_topology_inputs(row["inputs"]))):
            selected = deepcopy(row["certificate"])
            selected["inputs_sha256"] = {name: canonical_sha256(value) for name, value in inputs.items()}
            row["external_rebindings"].append({"id": kind, "inputs": inputs,
                "inputs_sha256": canonical_sha256(inputs), "certificate_sha256": canonical_sha256(selected),
                "verification": _verify(selected, inputs),
                "source_content_changed": canonical_sha256(inputs) != row["inputs_sha256"],
                "scope": "Replay against explicitly new external facts. A valid policy may remain valid; an obsolete observed branch or changed repair dependency may fail. This never changes pinned saved assessment inputs or erases existing sessions.",
                "reproduction": "Copy the retained certificate and replace inputs_sha256 with canonical hashes of these retained full external inputs."})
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


def generated_source_probes():
    for identity in ("conditional_identity_policy", "role_permissions_boundary", "unreferenced_physical_key",
                     "ambiguous_encryption_mapping", "incomplete_auxiliary_policy_coverage", "incomplete_shared_key_grants"):
        inputs = combined_inputs()
        snapshot = inputs["snapshot"]
        if identity == "conditional_identity_policy":
            snapshot["principals"][3]["identity_policies"][0]["Statement"][0]["Condition"] = {
                "StringEquals": {"aws:PrincipalOrgID": "generated-unsupported-condition"}}
        elif identity == "role_permissions_boundary":
            snapshot["principals"][3]["permissions_boundary"] = {"Statement": []}
        elif identity == "unreferenced_physical_key":
            key = deepcopy(next(resource for resource in snapshot["resources"] if resource["type"] == "kms_key"))
            key["id"] += "-orphan"
            key["properties"]["arn"] = key["id"]
            snapshot["resources"].append(key)
        elif identity == "ambiguous_encryption_mapping":
            relation = deepcopy(next(relation for relation in snapshot["relationships"] if relation["kind"] == "encrypted_by"))
            snapshot["relationships"].append(relation)
        elif identity == "incomplete_auxiliary_policy_coverage":
            snapshot["principals"][3]["coverage"]["identity_policies_complete"] = False
        else:
            next(resource for resource in snapshot["resources"] if resource["type"] == "kms_key")["properties"]["grants_complete"] = False
        yield {"id": identity, "inputs": inputs, "expected_status": "unsupported"}


def _probe_rows(cases):
    baseline = next(case for case in cases if case["cohort"] == "combined_cases")
    rows = []
    for case in generated_source_probes():
        certificate = deepcopy(baseline["certificate"])
        certificate["inputs_sha256"] = {name: canonical_sha256(value) for name, value in case["inputs"].items()}
        checked = _verify(certificate, case["inputs"])
        rows.append({**case, "inputs_sha256": canonical_sha256(case["inputs"]), "certificate": certificate,
                     "certificate_sha256": canonical_sha256(certificate), "verification": checked,
                     "origin": "Rebound graph probes whole-source constructor refusal; it is not a production policy for malformed or incomplete source evidence.",
                     "refused_as_expected": checked["status"] == case["expected_status"]
                         and not any(checked[flag] for flag in POSITIVE_FLAGS)})
    return rows


def build_report():
    sources = source_manifest(EXTRA_SOURCES)
    cases = [_positive_row(case) for case in generated_positive_cases()]
    negatives = [_negative_row(case) for case in generated_negative_cases()]
    probes = _probe_rows(cases)
    mutations = [mutation for case in cases for mutation in case["mutations"]]
    rebindings = [rebound for case in cases for rebound in case.get("external_rebindings", [])]
    checks = [case["verification"] for case in cases if case["verification"]]
    checks.extend(case["verification"] for case in [*mutations, *rebindings, *probes])
    cohorts = {}
    for cohort in ("combined_cases", "established_distinct_baseline", "established_shared_baseline", "established_authority_baseline"):
        selected = [case for case in cases if case["cohort"] == cohort]
        cohorts[cohort] = {"attempted_policies": len(selected),
                           "production_statuses": dict(Counter(case["model_status"] for case in selected)),
                           "capture_statuses": dict(Counter(case["capture"].get("status", "missing") for case in selected)),
                           "verified_policies": sum(bool(case["verification"] and case["verification"]["verified"]) for case in selected),
                           "branching_policies": sum(case.get("branching_node_count", 0) > 0 for case in selected)}
    combined = [case for case in cases if case["cohort"] == "combined_cases"]
    summary = {"cohorts": cohorts, "attempted_positive_policies": len(cases),
        "complete_production_certificates": sum(case["capture"].get("status") == "available" for case in cases),
        "verified_positive_policies": sum(bool(case["verification"] and case["verification"]["verified"]) for case in cases),
        "incomplete_or_unavailable_positive_captures": sum(case["capture"].get("status") != "available" for case in cases),
        "combined_physical_slot_maps_as_expected": sum(bool(case["verification"] and
            case["verification"].get("reference_fragment") == "shared_key_and_acquired_attacker_roles" and
            case["verification"].get("physical_key_count") == 1 and
            case["verification"].get("backup_count") == 2 and
            case["verification"].get("backup_key_slots") == [0, 0]) for case in combined),
        "reference_fragments": dict(Counter(case["verification"].get("reference_fragment", "unconstructed")
                                             for case in cases if case["verification"])),
        "mutation_checks": len(mutations), "mutation_families": len({mutation["id"] for mutation in mutations}),
        "mutations_rejected_as_expected": sum(mutation["rejected_as_expected"] for mutation in mutations),
        "accepted_corruptions": sum(mutation["verification"]["verified"] for mutation in mutations),
        "external_rebindings": len(rebindings),
        "changed_external_rebindings": sum(case["source_content_changed"] for case in rebindings),
        "external_rebinding_statuses": dict(Counter(case["verification"]["status"] for case in rebindings)),
        "negative_cases": len(negatives), "negative_statuses": dict(Counter(case["model_status"] for case in negatives)),
        "negative_statuses_as_expected": sum(case["status_as_expected"] for case in negatives),
        "negative_capture_refusals": sum(case["capture_unavailable"] for case in negatives),
        "source_refusals": len(probes), "source_refusals_as_expected": sum(case["refused_as_expected"] for case in probes),
        "all_inputs_unchanged": all(case["inputs_unchanged"] for case in [*cases, *negatives]),
        "provider_and_authenticity_flags_remain_false": all(not any(check[flag] for flag in PROVIDER_FLAGS) for check in checks)}
    return {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
        "engine_version": VERSION, "verifier_version": CERTIFICATE_VERIFIER_VERSION,
        "evidence_kind": "generated_local_combined_physical_key_and_attacker_authority_policy_replay",
        "aws_calls": 0, "application_database_writes": 0,
        "environment": {"python": platform.python_version(), "platform": platform.platform()},
        "sources": sources, "sources_unchanged_during_run": source_manifest(EXTRA_SOURCES) == sources,
        "summary": summary, "cases": cases, "negative_cases": negatives, "source_probes": probes,
        "selection": "All 36 held-session/key-state/lag/objective combinations and 24 declared protected-route, hidden acquisition, chain and backup deletion cases are attempted. Baselines include all 25 existing distinct/single cases, six shared-key/helper states and the first hand-declared winner from each of the first eight authority families. All 99 positive attempts, twelve derived negative cases and six source refusals are retained without filtering capture or replay failures.",
        "independence": "Full original principal/policy/trust validation precedes structural projection; the independent shared-key validator retains every original resource/relationship and one physical key slot. The combined attack enumeration visits every held role, physical key and separate physical backup, preserving both deletion bits and acquired sessions. Completion-only events, third-valued authority guards and prefix safety are inherited from the independent numeric references. Replay never synthesizes a replacement or imports production transition helpers. This composition reuses the previous independent graph rather than adding another independently implemented oracle.",
        "mutation_reproduction": "Common certificate_mutations() plus deduplicated authority/shared additions in combined_specific_mutations() reproduce all corruption descriptors. Full input, graph and descriptor hashes are retained. External trust removal and same-state physical-key splitting remain separate new-input replays; genuine still-valid policies may verify and do not authorize changing saved server-pinned inputs.",
        "claim_scope": "Conditional complete selected-policy replay over one/two EBS backups, physical key sharing and three-to-five exact unconditional roles with acquired attacker sessions. Generated timing/outcomes are declarations, not AWS measurements. No source authenticity, live provider correspondence, actual restore/application outcome, general theorem, originality or operational deadline guarantee is established. No application database or historical report is modified."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/validation/combined-certificates-20261017.json")
    args = parser.parse_args()
    report = build_report()
    report["report_payload_sha256"] = canonical_sha256(report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    summary = report["summary"]
    print(json.dumps({"report": str(args.output.resolve()), **summary,
                      "sources_unchanged_during_run": report["sources_unchanged_during_run"]}))
    expected = summary["attempted_positive_policies"]
    passed = (summary["complete_production_certificates"] == expected and summary["verified_positive_policies"] == expected
        and summary["combined_physical_slot_maps_as_expected"] == summary["cohorts"]["combined_cases"]["attempted_policies"]
        and summary["mutations_rejected_as_expected"] == summary["mutation_checks"] and summary["accepted_corruptions"] == 0
        and summary["negative_statuses_as_expected"] == summary["negative_cases"] == 12
        and summary["negative_capture_refusals"] == summary["negative_cases"]
        and summary["source_refusals_as_expected"] == summary["source_refusals"] == 6
        and summary["all_inputs_unchanged"] and summary["provider_and_authenticity_flags_remain_false"]
        and report["sources_unchanged_during_run"])
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
