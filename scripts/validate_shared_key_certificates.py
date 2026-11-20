"""Retain selected-policy replay with one physical key shared by two backups.

Inputs are generated local model configurations, never application inventory.
Every declared attempt is retained, including refusals and exhausted captures.
This driver performs no AWS requests and opens no application database.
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
from backend.validation.certificates import (
    CERTIFICATE_VERIFIER_VERSION, canonical_sha256, verify_strategy_certificate)
from backend.validation.reporting import source_manifest
from backend.validation.shared_key_recovery import (
    _shared_key_fixture, generated_shared_key_recovery_cases)
from scripts.validate_strategy_certificates import (
    POSITIVE_FLAGS, PROVIDER_FLAGS, certificate_mutations, generated_certificate_cases)


EXTRA_SOURCES = (
    "backend/validation/certificates.py", "backend/validation/recovery_closure.py",
    "backend/validation/shared_key_recovery.py", "backend/validation/joint_recovery.py",
    "backend/validation/reference.py", "backend/validation/reporting.py",
    "scripts/validate_strategy_certificates.py", "scripts/validate_shared_key_certificates.py")


def _json(value):
    return json.loads(json.dumps(value, allow_nan=False))


def _fixture_inputs(case, objective):
    inputs = deepcopy({name: case[name] for name in ("snapshot", "contract", "bounds")})
    inputs["bounds"].update(strategy_certificate=True, max_states=200000, timeout_seconds=10)
    inputs["bounds"]["containment_timing"]["recovery_containment"] = objective
    return inputs


def generated_positive_cases():
    for case in generated_shared_key_recovery_cases():
        if (case["design"] == "shared" and case["hand_checked_supported"]
                and case["hand_checked_model_status"] == "winning_within_model"):
            for objective in ("conservative", "strategy_specific"):
                yield {"id": case["id"] + "-" + objective, "family": case["family"],
                       "cohort": "shared_predeclared_winners", "inputs": _fixture_inputs(case, objective),
                       "hand_checked_reason": case["hand_checked_reason"]}
    for lag in (0, 1, 2):
        for helper in (False, True):
            for state in ("Enabled", "Disabled", "PendingDeletion"):
                for objective in ("conservative", "strategy_specific"):
                    snapshot, contract, bounds = _shared_key_fixture("shared", helper)
                    for resource in snapshot["resources"]:
                        if resource["type"] == "kms_key":
                            resource["properties"]["state"] = state
                    bounds.update(strategy_certificate=True, max_states=200000, timeout_seconds=10)
                    timing = bounds["containment_timing"]
                    timing.update(recovery_containment=objective, observation_lag_ticks=lag)
                    recovery = timing["recovery"]
                    recovery.update(deadline_ticks=16, sessions_valid_through_tick=16)
                    for operation in ("backup:StartRestoreJob", "backup:WaitForRestoreCompletion"):
                        recovery["operation_delays"][operation] = {"min_ticks": 0, "max_ticks": 1}
                    recovery["operation_delays"]["application:Validate"] = {"min_ticks": 1, "max_ticks": 3}
                    yield {"id": f"stress-lag{lag}-helper{int(helper)}-{state.lower()}-{objective}",
                           "family": "shared_key_delayed_observation_stress", "cohort": "shared_stress",
                           "inputs": {"snapshot": snapshot, "contract": contract, "bounds": bounds},
                           "hand_checked_reason": "A harmless attacker permits immediate handoff. One physical key is repaired once when necessary. Optional helper acquisition, start/completion intervals 0..1, validation 1..3 and up to two stale observation ticks fit the sixteen-tick deadline and supplied response budget."}
    for case in generated_certificate_cases():
        yield {**case, "cohort": "distinct_or_single_baseline"}


def generated_negative_cases():
    chosen = {
        "permanent-common-failure-shared", "backup-survivor-shared-visible0-d4",
        "race-shared-disablekey-repair0-d4", "budget-shared-pendingdeletion-a4",
        "serial-shared-helper1-pendingdeletion-d4", "universal-shared-restore",
        "universal-shared-validation"}
    for case in generated_shared_key_recovery_cases():
        if case["id"] in chosen:
            yield {"id": case["id"], "family": case["family"],
                   "inputs": _fixture_inputs(case, "conservative"),
                   "expected_model_status": case["hand_checked_model_status"],
                   "hand_checked_reason": case["hand_checked_reason"]}
    snapshot, contract, bounds = _shared_key_fixture("shared", False)
    bounds.update(strategy_certificate=True, max_states=200000, timeout_seconds=10)
    bounds["containment_timing"]["recovery_containment"] = "strategy_specific"
    bounds["containment_timing"]["recovery"]["sessions_valid_through_tick"] = 0
    yield {"id": "shared-session-zero", "family": "declared_session_limit",
           "inputs": {"snapshot": snapshot, "contract": contract, "bounds": bounds},
           "expected_model_status": "unknown",
           "hand_checked_reason": "The first recovery observation exceeds declared session validity. This cannot establish a finite model guarantee or general impossibility."}


def _at(certificate, identity):
    return next(node for node in certificate["nodes"] if node["id"] == identity)


def split_topology_inputs(inputs, *, deleted_clone=False):
    """Declare a genuinely separate second key, retaining the external facts."""
    split = deepcopy(inputs)
    key = next(resource for resource in split["snapshot"]["resources"] if resource["type"] == "kms_key")
    clone = deepcopy(key)
    clone["id"] += "-separate-physical-key"
    if "arn" in clone["properties"]:
        clone["properties"]["arn"] = clone["id"]
    if "key_id" in clone["properties"]:
        clone["properties"]["key_id"] += "-separate-physical-key"
    if deleted_clone:
        clone["properties"]["state"] = "Deleted"
    split["snapshot"]["resources"].append(clone)
    second = sorted(split["contract"]["backup_ids"])[1]
    for relation in split["snapshot"]["relationships"]:
        if relation["source"] == second and relation["kind"] == "encrypted_by":
            relation["target"] = clone["id"]
    return split


def shared_certificate_mutations(certificate, inputs):
    """Reproduce existing mutations and shared-identity-specific attacks."""
    yield from certificate_mutations(certificate, inputs)
    keys = [resource for resource in inputs["snapshot"]["resources"] if resource["type"] == "kms_key"]
    if len(keys) != 1 or len(inputs["contract"]["backup_ids"]) != 2:
        return
    key = keys[0]
    observed = next((node for node in certificate["nodes"]
                     if node["observation"]["fields"].get("keys")), None)
    if observed:
        changed = deepcopy(certificate)
        values = _at(changed, observed["id"])["observation"]["fields"]["keys"]
        values.append([key["id"] + "-cloned-physical-slot", values[0][1]])
        yield {"id": "clone_shared_physical_key_observation", "certificate": changed,
               "inputs": inputs, "expected_status": "invalid"}
        changed = deepcopy(certificate)
        values = _at(changed, observed["id"])["observation"]["fields"]["keys"]
        values.append([key["id"], "Disabled" if values[0][1] != "Disabled" else "Enabled"])
        yield {"id": "split_shared_key_into_inconsistent_observed_states", "certificate": changed,
               "inputs": inputs, "expected_status": "invalid"}
    missing = deepcopy(inputs)
    missing["snapshot"]["resources"] = [resource for resource in missing["snapshot"]["resources"]
                                            if resource["id"] != key["id"]]
    changed = deepcopy(certificate)
    changed["inputs_sha256"] = {name: canonical_sha256(value) for name, value in missing.items()}
    yield {"id": "rebind_missing_shared_physical_key", "certificate": changed,
           "inputs": missing, "expected_status": "unsupported"}
    split = split_topology_inputs(inputs, deleted_clone=True)
    changed = deepcopy(certificate)
    changed["inputs_sha256"] = {name: canonical_sha256(value) for name, value in split.items()}
    yield {"id": "rebind_shared_key_as_independent_deleted_slot", "certificate": changed,
           "inputs": split, "expected_status": "invalid"}
    unsafe = next((node for node in certificate["nodes"]
                   if node["action"].get("action") == "backup:StartRestoreJob"
                   and node["observation"]["fields"].get("deleted")), None)
    if unsafe:
        changed = deepcopy(certificate)
        target = unsafe["observation"]["fields"]["deleted"][0]
        _at(changed, unsafe["id"])["action"]["resource_id"] = target
        yield {"id": "select_observably_deleted_sibling_backup", "certificate": changed,
               "inputs": inputs, "expected_status": "invalid"}


def _verify(certificate, inputs):
    return verify_strategy_certificate(certificate, **inputs, timeout_seconds=10, max_states=200000)


def _mutation_row(mutation):
    descriptor = {"id": mutation["id"], "expected_status": mutation["expected_status"],
                  "certificate_sha256": canonical_sha256(mutation["certificate"]),
                  "external_inputs_sha256": {name: canonical_sha256(value)
                                               for name, value in mutation["inputs"].items()}}
    checked = _verify(mutation["certificate"], mutation["inputs"])
    return {**descriptor, "descriptor_sha256": canonical_sha256(descriptor), "verification": checked,
            "rejected_as_expected": checked["status"] == mutation["expected_status"]
                and not any(checked[flag] for flag in POSITIVE_FLAGS)}


def _positive_row(case):
    inputs = deepcopy(case["inputs"])
    before = canonical_sha256(inputs)
    timed = analyze_inventory(**inputs)["strategy"]["timed_model"]
    envelope = timed.get("strategy_certificate", {})
    certificate = _json(envelope.get("certificate"))
    row = {"id": case["id"], "family": case["family"], "cohort": case["cohort"],
           "inputs": inputs, "inputs_sha256": before,
           "hand_checked_reason": case["hand_checked_reason"], "model_status": timed["model_status"],
           "synthesis_complete": timed["synthesis_complete"],
           "capture": {key: value for key, value in envelope.items() if key != "certificate"},
           "certificate": certificate, "verification": None, "mutations": []}
    if isinstance(certificate, dict):
        row.update(certificate_sha256=canonical_sha256(certificate),
                   node_count=len(certificate["nodes"]),
                   edge_count=sum(len(node["branches"]) for node in certificate["nodes"]),
                   branching_node_count=sum(len(node["branches"]) > 1 for node in certificate["nodes"]),
                   distinct_observed_deletion_sets=sorted({tuple(node["observation"]["fields"].get("deleted", []))
                                                          for node in certificate["nodes"]}),
                   verification=_verify(certificate, inputs),
                   mutations=[_mutation_row(mutation) for mutation in shared_certificate_mutations(certificate, inputs)])
        if case["cohort"] != "distinct_or_single_baseline":
            split = split_topology_inputs(inputs)
            rebound = deepcopy(certificate)
            rebound["inputs_sha256"] = {name: canonical_sha256(value) for name, value in split.items()}
            # A certificate whose observations mention the original single
            # key cannot describe a two-key observation. The generated
            # deletion-only controllers expose no keys, perform no key
            # repairs, and remain valid with two identical Enabled keys.
            observes_keys = any(node["observation"]["fields"].get("keys") for node in certificate["nodes"])
            expected = "invalid" if observes_keys else "verified"
            checked = _verify(rebound, split)
            descriptor = {"id": "same_state_external_topology_rebinding", "expected_status": expected,
                          "certificate_sha256": canonical_sha256(rebound),
                          "external_inputs_sha256": {name: canonical_sha256(value) for name, value in split.items()}}
            row["same_state_topology_rebinding"] = {
                **descriptor, "descriptor_sha256": canonical_sha256(descriptor),
                "inputs": split, "verification": checked, "status_as_expected": checked["status"] == expected,
                "expected_reason": "The selected graph exposes its single-key observation, so it differs from the new two-key observation." if observes_keys else
                    "This generated deletion-only controller observes no key identities and performs no key repairs. Both new keys are Enabled with valid authority; the same backup-survivor policy remains valid under the explicitly changed external facts.",
                "reproduction": "Deep-copy the retained production certificate and replace inputs_sha256 with canonical hashes of these retained external inputs. These are deliberately new expected inputs, never a substitution in the saved assessment API."}
    row["inputs_unchanged"] = canonical_sha256(inputs) == before
    return row


def _negative_row(case):
    inputs = deepcopy(case["inputs"])
    before = canonical_sha256(inputs)
    timed = analyze_inventory(**inputs)["strategy"]["timed_model"]
    envelope = timed.get("strategy_certificate", {})
    return {**case, "inputs": inputs, "inputs_sha256": before,
            "inputs_unchanged": canonical_sha256(inputs) == before,
            "model_status": timed["model_status"],
            "capture": {key: value for key, value in envelope.items() if key != "certificate"},
            "status_as_expected": timed["model_status"] == case["expected_model_status"],
            "capture_unavailable": envelope.get("status") == "unavailable" and "certificate" not in envelope}


def generated_factory_refusals(inputs):
    backup = inputs["contract"]["backup_ids"][0]
    key = next(resource for resource in inputs["snapshot"]["resources"] if resource["type"] == "kms_key")
    for kind in ("missing_encryption_edge", "duplicate_encryption_edge", "nonstring_relationship_target",
                 "orphan_physical_key", "missing_shared_key_resource", "unmodeled_mutation_authority"):
        changed = deepcopy(inputs)
        relations = changed["snapshot"]["relationships"]
        encrypted = next(relation for relation in relations
                         if relation["source"] == backup and relation["kind"] == "encrypted_by")
        if kind == "missing_encryption_edge":
            relations.remove(encrypted)
        elif kind == "duplicate_encryption_edge":
            relations.append(deepcopy(encrypted))
        elif kind == "nonstring_relationship_target":
            encrypted["target"] = [key["id"]]
        elif kind == "orphan_physical_key":
            clone = deepcopy(key)
            clone["id"] += "-orphan"
            clone["properties"]["arn"] = clone["id"]
            changed["snapshot"]["resources"].append(clone)
        elif kind == "missing_shared_key_resource":
            changed["snapshot"]["resources"].remove(next(
                resource for resource in changed["snapshot"]["resources"] if resource["id"] == key["id"]))
        else:
            changed["snapshot"]["principals"][0]["identity_policies"].append({"Statement": [
                {"Effect": "Allow", "Action": "kms:PutKeyPolicy", "Resource": "*"}]})
        yield {"id": kind, "inputs": changed, "expected_status": "unsupported"}


def _refusal_rows(cases):
    baseline = next(case for case in cases if case["cohort"] == "shared_predeclared_winners")
    rows = []
    for case in generated_factory_refusals(baseline["inputs"]):
        certificate = deepcopy(baseline["certificate"])
        certificate["inputs_sha256"] = {name: canonical_sha256(value) for name, value in case["inputs"].items()}
        checked = _verify(certificate, case["inputs"])
        rows.append({**case, "certificate": certificate,
                     "certificate_origin": "Externally rebound valid selected graph, solely to reach constructor validation; not a production policy for malformed inputs",
                     "inputs_sha256": canonical_sha256(case["inputs"]),
                     "certificate_sha256": canonical_sha256(certificate), "verification": checked,
                     "refused_as_expected": checked["status"] == case["expected_status"]
                         and not any(checked[flag] for flag in POSITIVE_FLAGS)})
    return rows


def build_report():
    sources = source_manifest(EXTRA_SOURCES)
    cases = [_positive_row(case) for case in generated_positive_cases()]
    negatives = [_negative_row(case) for case in generated_negative_cases()]
    refusals = _refusal_rows(cases)
    mutations = [mutation for case in cases for mutation in case["mutations"]]
    checks = [case["verification"] for case in cases if case["verification"] is not None]
    checks.extend(mutation["verification"] for mutation in mutations)
    checks.extend(case["verification"] for case in refusals)
    rebindings = [case["same_state_topology_rebinding"] for case in cases if "same_state_topology_rebinding" in case]
    checks.extend(case["verification"] for case in rebindings)
    cohorts = {}
    for cohort in ("shared_predeclared_winners", "shared_stress", "distinct_or_single_baseline"):
        selected = [case for case in cases if case["cohort"] == cohort]
        cohorts[cohort] = {"attempted_policies": len(selected),
                           "production_statuses": dict(Counter(case["model_status"] for case in selected)),
                           "capture_statuses": dict(Counter(case["capture"].get("status", "missing") for case in selected)),
                           "verified_policies": sum(bool(case["verification"] and case["verification"]["verified"]) for case in selected),
                           "branching_policies": sum(case.get("branching_node_count", 0) > 0 for case in selected)}
    shared = [case for case in cases if case["cohort"] != "distinct_or_single_baseline"]
    summary = {"cohorts": cohorts, "attempted_positive_policies": len(cases),
               "complete_production_certificates": sum(case["capture"].get("status") == "available" for case in cases),
               "verified_positive_policies": sum(bool(case["verification"] and case["verification"]["verified"]) for case in cases),
               "incomplete_or_unavailable_positive_captures": sum(case["capture"].get("status") != "available" for case in cases),
               "shared_policies": len(shared),
               "shared_physical_slot_maps_as_expected": sum(
                   bool(case["verification"] and case["verification"].get("reference_fragment") == "shared_physical_key"
                        and case["verification"].get("physical_key_count") == 1
                        and case["verification"].get("backup_count") == 2
                        and case["verification"].get("backup_key_slots") == [0, 0]) for case in shared),
               "shared_policies_with_nonempty_deletion_observations": sum(any(case.get("distinct_observed_deletion_sets", [])) for case in shared),
               "mutation_checks": len(mutations), "mutation_families": len({mutation["id"] for mutation in mutations}),
               "mutations_rejected_as_expected": sum(mutation["rejected_as_expected"] for mutation in mutations),
               "accepted_mutations": sum(mutation["verification"]["verified"] for mutation in mutations),
               "same_state_external_topology_rebindings": len(rebindings),
               "same_state_external_rebinding_statuses": dict(Counter(case["verification"]["status"] for case in rebindings)),
               "same_state_external_rebindings_as_expected": sum(case["status_as_expected"] for case in rebindings),
               "negative_cases": len(negatives),
               "negative_statuses": dict(Counter(case["model_status"] for case in negatives)),
               "negative_statuses_as_expected": sum(case["status_as_expected"] for case in negatives),
               "negative_capture_refusals": sum(case["capture_unavailable"] for case in negatives),
               "structural_or_authority_refusals": len(refusals),
               "structural_or_authority_refusals_as_expected": sum(case["refused_as_expected"] for case in refusals),
               "all_inputs_unchanged": all(case["inputs_unchanged"] for case in [*cases, *negatives]),
               "provider_and_authenticity_flags_remain_false": all(not any(check[flag] for flag in PROVIDER_FLAGS) for check in checks)}
    return {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
            "engine_version": VERSION, "verifier_version": CERTIFICATE_VERIFIER_VERSION,
            "evidence_kind": "generated_local_shared_physical_key_selected_policy_replay",
            "aws_calls": 0, "application_database_writes": 0,
            "environment": {"python": platform.python_version(), "platform": platform.platform()},
            "sources": sources, "sources_unchanged_during_run": source_manifest(EXTRA_SOURCES) == sources,
            "summary": summary, "cases": cases, "negative_cases": negatives, "refusals": refusals,
            "selection": "All nineteen previously declared supported winning shared-key inputs are attempted under both recovery objectives, plus all 36 explicit delayed observation/helper/key-state/objective stresses and the complete 25-case distinct/single baseline generator. No post-synthesis filtering occurs. Eight separately declared negative cases and six malformed-topology/authority refusals remain separate.",
            "independence": "The independent numeric shared-key structural validator and physical slot map are composed with the existing recovery-prefix safety extension and completion-only validation submission adapter. One real key slot controls both backup dependencies, while separate deletion bits retain both physical backups. Replay checks only the supplied control graph; it never synthesizes a replacement and imports no production transition helpers. These extensions reuse the preceding independent numeric graph and are not a second independent oracle.",
            "mutation_reproduction": "shared_certificate_mutations() in this source-hashed driver deterministically reproduces each mutation using the retained certificate and full inputs. Each descriptor hash binds its family, expected status, changed graph hash and external input hashes. Factory-refusal graphs are explicitly rebound constructor probes, not claimed production policies for malformed facts.",
            "claim_scope": "Selected finite-policy replay over the documented one/two-backup physical-key fragment, including shared keys and declared delayed observations/validation. Timings and facts are generated declarations. No producer authenticity, real-world collection freshness, live AWS behavior, restore/application outcome, general proof, originality or operational deadline guarantee is established. No application database or historical report is modified."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/validation/shared-key-certificates-20261017.json")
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
              and summary["shared_physical_slot_maps_as_expected"] == summary["shared_policies"]
              and summary["mutations_rejected_as_expected"] == summary["mutation_checks"]
              and summary["accepted_mutations"] == 0
              and summary["same_state_external_rebindings_as_expected"] == summary["same_state_external_topology_rebindings"] == summary["shared_policies"]
              and summary["negative_statuses_as_expected"] == summary["negative_cases"] == 8
              and summary["negative_capture_refusals"] == summary["negative_cases"]
              and summary["structural_or_authority_refusals_as_expected"] == summary["structural_or_authority_refusals"] == 6
              and summary["all_inputs_unchanged"] and summary["provider_and_authenticity_flags_remain_false"]
              and report["sources_unchanged_during_run"])
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
