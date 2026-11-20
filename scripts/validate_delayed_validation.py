"""Retain independent replay of selected policies with delayed validation.

All inputs are generated local finite-model configurations. This driver makes
no network calls and writes neither application data nor historical reports.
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
from backend.validation.joint_recovery import _joint_fixture
from backend.validation.reporting import source_manifest
from scripts.validate_strategy_certificates import (
    POSITIVE_FLAGS, PROVIDER_FLAGS, certificate_mutations, generated_certificate_cases)


EXTRA_SOURCES = (
    "backend/validation/certificates.py", "backend/validation/recovery_closure.py",
    "backend/validation/joint_recovery.py", "backend/validation/reference.py",
    "backend/validation/reporting.py", "scripts/validate_strategy_certificates.py",
    "scripts/validate_delayed_validation.py")
INTERVALS = ((0, 1), (1, 1), (0, 2), (1, 3))


def _json(value):
    return json.loads(json.dumps(value, allow_nan=False))


def _inputs(*, helper=False, lag=0, interval=(1, 3), objective="strategy_specific", mixed=False):
    snapshot, contract, bounds = _joint_fixture(2, helper)
    bounds.update(strategy_certificate=True, max_states=200000, timeout_seconds=10)
    timing = bounds["containment_timing"]
    timing.update(recovery_containment=objective, observation_lag_ticks=lag, horizon_ticks=4)
    recovery = timing["recovery"]
    recovery.update(deadline_ticks=12, sessions_valid_through_tick=16)
    recovery["operation_delays"]["application:Validate"] = {
        "min_ticks": interval[0], "max_ticks": interval[1]}
    if mixed:
        snapshot["principals"][0]["identity_policies"] = [{"Statement": [
            {"Effect": "Allow", "Action": "kms:DisableKey", "Resource": "*"}]}]
        timing["operation_delays"]["iam:PutRolePolicy"] = {"min_ticks": 0, "max_ticks": 1}
        for operation in ("backup:StartRestoreJob", "backup:WaitForRestoreCompletion"):
            recovery["operation_delays"][operation] = {"min_ticks": 0, "max_ticks": 1}
    return {"snapshot": snapshot, "contract": contract, "bounds": bounds}


def generated_delayed_cases():
    for interval in INTERVALS:
        for lag in (0, 1, 2):
            for helper in (False, True):
                for objective in ("conservative", "strategy_specific"):
                    yield {
                        "id": f"validation-{interval[0]}-{interval[1]}-lag{lag}-helper{int(helper)}-{objective}",
                        "family": "delayed_validation_matrix", "cohort": "nonzero_validation",
                        "inputs": _inputs(helper=helper, lag=lag, interval=interval, objective=objective),
                        "hand_checked_reason": "The attacker has no executable destructive operation in this generated input. Optional helper acquisition, one start and every supplied validation delivery time fit the declared deadline, session and response-action budgets, including up to two stale observation ticks."}
    for helper, lag, objective in ((False, 0, "conservative"), (True, 0, "strategy_specific"),
                                   (False, 1, "strategy_specific"), (True, 1, "conservative")):
        yield {"id": f"mixed-deny-lag{lag}-helper{int(helper)}-{objective}",
               "family": "mixed_deny_restore_validation", "cohort": "nonzero_validation",
               "inputs": _inputs(helper=helper, lag=lag, objective=objective, mixed=True),
               "hand_checked_reason": "One delayed effective deny drains the only attacker's modeled authority. A remaining or repaired backup alternative, optional helper acquisition, delayed restore and validation intervals, and stale observations fit the supplied twelve-tick absolute deadline."}


def generated_negative_cases():
    specifications = (
        ("deadline-one", False, "no_winning_strategy", "deadline", 1,
         "Even immediate start and validation are separate requests and require two ticks."),
        ("helper-deadline-two", True, "no_winning_strategy", "deadline", 2,
         "Helper acquisition, start and validation require at least three serialized request ticks."),
        ("delayed-validation-deadline-two", False, "no_winning_strategy", "deadline", 2,
         "Start requires a tick and validation may finish three ticks after submission, exceeding tick two."),
        ("sessions-zero", False, "unknown", "sessions", 0,
         "The first recovery observation lies outside the declared credential window; this is unsupported evidence, not proof of impossibility."),
        ("sessions-two", False, "unknown", "sessions", 2,
         "A delayed validation completion can require an observation after credential validity ends; the model cannot establish the guarantee."),
        ("validation-failed", False, "no_winning_strategy", "validation", ["failed"],
         "Every allowed validation result fails the required application success criterion."),
        ("validation-passed-or-failed", True, "no_winning_strategy", "validation", ["passed", "failed"],
         "A universal policy cannot choose away the supplied failed application outcome."),
        ("restore-failed", False, "no_winning_strategy", "restore", ["FAILED"],
         "No successful restore outcome is supplied, independently of the validation timing."),
    )
    for identity, helper, expected, kind, value, reason in specifications:
        positive = _inputs(helper=helper)
        inputs = deepcopy(positive)
        recovery = inputs["bounds"]["containment_timing"]["recovery"]
        field = {"deadline": "deadline_ticks", "sessions": "sessions_valid_through_tick",
                 "validation": "validation_outcomes", "restore": "restore_outcomes"}[kind]
        recovery[field] = value
        yield {"id": identity, "family": "negative_" + kind, "inputs": inputs,
               "positive_counterpart": positive, "expected_model_status": expected,
               "hand_checked_reason": reason}


def _verify(certificate, inputs):
    return verify_strategy_certificate(certificate, **inputs, timeout_seconds=10, max_states=200000)


def _record_mutations(certificate, inputs):
    rows = []
    for mutation in certificate_mutations(certificate, inputs):
        checked = _verify(mutation["certificate"], mutation["inputs"])
        descriptor = {"id": mutation["id"], "expected_status": mutation["expected_status"],
                      "certificate_sha256": canonical_sha256(mutation["certificate"]),
                      "external_inputs_sha256": {name: canonical_sha256(value)
                                                   for name, value in mutation["inputs"].items()}}
        rows.append({**descriptor, "descriptor_sha256": canonical_sha256(descriptor),
                     "verification": checked,
                     "rejected_as_expected": checked["status"] == mutation["expected_status"]
                         and not any(checked[flag] for flag in POSITIVE_FLAGS)})
    return rows


def _positive_row(case):
    inputs = deepcopy(case["inputs"])
    before = canonical_sha256(inputs)
    timed = analyze_inventory(**inputs)["strategy"]["timed_model"]
    envelope = timed.get("strategy_certificate", {})
    certificate = _json(envelope.get("certificate"))
    row = {"id": case["id"], "family": case["family"], "cohort": case["cohort"],
           "input_kind": "generated_local_model", "hand_checked_reason": case["hand_checked_reason"],
           "inputs": inputs, "inputs_sha256": before,
           "model_status": timed["model_status"], "synthesis_complete": timed["synthesis_complete"],
           "capture": {key: value for key, value in envelope.items() if key != "certificate"},
           "certificate": certificate, "verification": None, "mutations": []}
    if isinstance(certificate, dict):
        row.update(certificate_sha256=canonical_sha256(certificate),
                   node_count=len(certificate["nodes"]),
                   edge_count=sum(len(node["branches"]) for node in certificate["nodes"]),
                   branching_node_count=sum(len(node["branches"]) > 1 for node in certificate["nodes"]),
                   certificate_bytes=len(json.dumps(certificate, sort_keys=True, separators=(",", ":"),
                                                    ensure_ascii=True, allow_nan=False).encode()),
                   verification=_verify(certificate, inputs), mutations=_record_mutations(certificate, inputs))
    row["inputs_unchanged"] = canonical_sha256(inputs) == before
    return row


def _negative_row(case):
    inputs = deepcopy(case["inputs"])
    before = canonical_sha256(inputs)
    timed = analyze_inventory(**inputs)["strategy"]["timed_model"]
    envelope = timed.get("strategy_certificate", {})
    positive = case["positive_counterpart"]
    counterpart_timed = analyze_inventory(**positive)["strategy"]["timed_model"]
    counterpart = counterpart_timed["strategy_certificate"]
    # The negative production run has no complete winning certificate. This
    # extra attack is explicitly an externally rebound successful policy,
    # never represented as a negative run's own production certificate.
    rebound = _json(counterpart.get("certificate"))
    checked = None
    if isinstance(rebound, dict):
        rebound["inputs_sha256"] = {name: canonical_sha256(value) for name, value in inputs.items()}
        checked = _verify(rebound, inputs)
    return {"id": case["id"], "family": case["family"], "input_kind": "generated_local_model",
            "inputs": inputs, "inputs_sha256": before,
            "inputs_unchanged": canonical_sha256(inputs) == before,
            "hand_checked_reason": case["hand_checked_reason"],
            "expected_model_status": case["expected_model_status"], "model_status": timed["model_status"],
            "capture": {key: value for key, value in envelope.items() if key != "certificate"},
            "model_status_as_expected": timed["model_status"] == case["expected_model_status"],
            "unavailable_capture_as_expected": envelope.get("status") == "unavailable" and "certificate" not in envelope,
            "positive_counterpart_inputs": positive,
            "positive_counterpart_model_status": counterpart_timed["model_status"],
            "rebound_selected_policy": rebound,
            "rebound_selected_policy_sha256": canonical_sha256(rebound) if isinstance(rebound, dict) else None,
            "rebound_verification": checked,
            "rebound_policy_not_verified": isinstance(checked, dict) and not any(checked[flag] for flag in POSITIVE_FLAGS)}


def build_report():
    sources = source_manifest(EXTRA_SOURCES)
    zero_cases = [{**case, "cohort": "zero_validation_baseline"} for case in generated_certificate_cases()]
    cases = [_positive_row(case) for case in [*zero_cases, *generated_delayed_cases()]]
    negatives = [_negative_row(case) for case in generated_negative_cases()]
    mutations = [mutation for case in cases for mutation in case["mutations"]]
    checks = [case["verification"] for case in cases if case["verification"] is not None]
    checks.extend(mutation["verification"] for mutation in mutations)
    checks.extend(case["rebound_verification"] for case in negatives if case["rebound_verification"] is not None)
    cohorts = {}
    for cohort in ("zero_validation_baseline", "nonzero_validation"):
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
        "mutation_checks": len(mutations), "mutation_families": len({mutation["id"] for mutation in mutations}),
        "mutations_rejected_as_expected": sum(mutation["rejected_as_expected"] for mutation in mutations),
        "accepted_mutations": sum(mutation["verification"]["verified"] for mutation in mutations),
        "negative_cases": len(negatives),
        "negative_model_statuses": dict(Counter(case["model_status"] for case in negatives)),
        "negative_model_statuses_as_expected": sum(case["model_status_as_expected"] for case in negatives),
        "negative_capture_refusals": sum(case["unavailable_capture_as_expected"] for case in negatives),
        "negative_rebound_policies_not_verified": sum(case["rebound_policy_not_verified"] for case in negatives),
        "all_inputs_unchanged": all(case["inputs_unchanged"] for case in [*cases, *negatives]),
        "provider_and_authenticity_flags_remain_false": all(not any(check[flag] for flag in PROVIDER_FLAGS) for check in checks)}
    return {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
        "engine_version": VERSION, "verifier_version": CERTIFICATE_VERIFIER_VERSION,
        "evidence_kind": "generated_local_delayed_validation_selected_policy_replay",
        "aws_calls": 0, "application_database_writes": 0,
        "environment": {"python": platform.python_version(), "platform": platform.platform()},
        "sources": sources, "sources_unchanged_during_run": source_manifest(EXTRA_SOURCES) == sources,
        "summary": summary, "cases": cases, "negative_cases": negatives,
        "selection": "All 48 declared delayed matrix combinations plus four mixed deny/restore cases and all 25 existing generated zero-delay baseline cases are attempted and retained. Failed synthesis, missing or exhausted capture and replay failures are never filtered. Eight separately specified deadline/session/outcome negatives are retained.",
        "independence": "The certificate-specific numeric reference independently adapts only validation submission: validation remains not_started until its outcome arrives. Pending events still serialize operations; inherited delay choices, outcomes, safety, action budgets, histories, observations and deadline checks remain. It never calls production transition helpers or solves for a replacement policy during replay. It reuses the preceding independent numeric graph and does not constitute a second independent oracle.",
        "mutation_reproduction": "For each retained certificate/inputs, certificate_mutations() from the source-hashed existing driver reproduces each mutation in order. Each descriptor binds its mutation family, changed graph hash, externally pinned input hashes and expected status; descriptor_sha256 is its canonical content hash.",
        "claim_scope": "Conditional finite-model selected-policy replay for the documented closed fragment, including nonzero application validation delays. Generated declarations are not measured AWS timings. Content hashes do not authenticate producers or observations. No cloud conformance, actual restore/application success, general proof, originality or live deadline guarantee is established. Historical reports are unchanged."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/validation/delayed-validation-20261017.json")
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
              and summary["accepted_mutations"] == 0
              and summary["negative_model_statuses_as_expected"] == summary["negative_cases"]
              and summary["negative_capture_refusals"] == summary["negative_cases"]
              and summary["negative_rebound_policies_not_verified"] == summary["negative_cases"]
              and summary["all_inputs_unchanged"]
              and summary["provider_and_authenticity_flags_remain_false"]
              and report["sources_unchanged_during_run"])
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
