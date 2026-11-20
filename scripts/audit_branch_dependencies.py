"""Audit cached branch obligations by replaying them on revised finite models."""
from __future__ import annotations

import argparse
from collections import defaultdict
from copy import deepcopy
import json
from pathlib import Path
import sys
from time import monotonic

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.validation.branch_recheck_cases import branch_recheck_case_manifest, generated_branch_recheck_cases
from backend.validation.certificates import InvalidCertificate, _prove_node, _verify_strategy_certificate, canonical_sha256
from backend.validation.joint_recovery import VALIDATE
from backend.validation.reference import UnsupportedFragment
from backend.validation.reporting import source_manifest
from backend.validation.requalification import ModelRequalificationSession, _CACHES


_LIMITS = {"timeout_seconds": 10.0, "max_states": 200000}


def _construct_for_audit(certificate, inputs):
    models = []
    rebound = {**certificate, "inputs_sha256": {key: canonical_sha256(value) for key, value in inputs.items()}}
    result = _verify_strategy_certificate(rebound, **inputs, **_LIMITS, _model_ready=models.append)
    # Even when a node later fails, the constructor has already checked the
    # revised inputs and its model is available for detached local replay.
    return (models[0] if models else None), result


def _compare(model, node, token, proof):
    for cache in _CACHES:
        getattr(model, cache).clear()
    model.examined = 0
    model.time_limit = monotonic() + _LIMITS["timeout_seconds"]
    try:
        successors, terminal = _prove_node(model, node, token)
    except (InvalidCertificate, UnsupportedFragment) as error:
        return False, f"{type(error).__name__}: {error}"
    # Iteration order of opposing branches is immaterial. The mapping to
    # target IDs and complete incoming tokens must be exact.
    same = terminal == proof.terminal and frozenset(successors) == frozenset(proof.successors)
    return same, None if same else "Fresh successor or terminal differs"


def _check_update(case, certificate, capture, nodes):
    updated = case["updated_inputs"]
    if case["certificate_mutation"]:
        if case["certificate_mutation"] != "remove_first_branch":
            raise ValueError("Unrecognized frozen certificate mutation")
        damaged = deepcopy(certificate)
        next(node for node in damaged["nodes"] if node["branches"])["branches"].pop()
        session = ModelRequalificationSession(damaged, **case["original_inputs"], **_LIMITS,
                                              dependency_mode="branch_dependencies")
        status = session.baseline_result["status"]
        return {"id": case["id"], "baseline_status": status, "checked": 0,
                "failures": [] if status == "invalid" else ["Damaged baseline did not fail as invalid"]}, None

    model, full = _construct_for_audit(certificate, updated)
    row = {"id": case["id"], "full_replay_status": full["status"], "checked": 0, "failures": []}
    if full["status"] == "unknown":
        row["failures"].append(full.get("reason", "Complete replay exhausted its work limit"))
    if model is None:
        return row, None
    changed = capture.changed_facts(model)
    row["changed_compiled_attributes"] = sorted(changed) if changed is not None else None
    if changed is None:
        return row, None
    for identity, proof in capture.proofs.items():
        if not proof.dependencies.isdisjoint(changed):
            continue
        row["checked"] += 1
        try:
            same, reason = _compare(model, nodes[identity], proof.token, proof)
        except TimeoutError as error:
            same, reason = False, f"Local audit work limit: {error}"
        if not same:
            row["failures"].append({"node": identity, "reason": reason})
    return row, model


def _missing_dependency_control(model, capture, nodes):
    """A stale accepted wait would hide a newly possible delayed failure."""
    changed = capture.changed_facts(model)
    if changed != {"validation_outcomes"}:
        return None
    for identity, proof in sorted(capture.proofs.items()):
        if nodes[identity]["action"] != {"action": "wait"} or not any(
            event.kind == VALIDATE for world in proof.token[3] for event in world.pending
        ):
            continue
        weakened = proof.dependencies - {"validation_outcomes"}
        if proof.dependencies.isdisjoint(changed) or not weakened.isdisjoint(changed):
            continue
        same, reason = _compare(model, nodes[identity], proof.token, proof)
        if not same:
            return {"node": identity, "discarded_dependency": "validation_outcomes", "detected": True, "reason": reason}
    return None


def _visible_only_control(model, capture, nodes):
    """An observation-only match can conflate two actual incoming beliefs."""
    by_visible = defaultdict(list)
    for identity, proof in sorted(capture.proofs.items()):
        token = proof.token
        visible = (*token[:3], token[4])
        for alternate_identity, alternate_token in by_visible[visible]:
            if token == alternate_token:
                continue
            same, reason = _compare(model, nodes[identity], alternate_token, proof)
            if not same:
                return {"node": identity, "other_node": alternate_identity, "detected": True, "reason": reason}
        by_visible[visible].append((identity, token))
    return None


def _outcome_cases(base_id, original):
    for field, outcome in (("validation_outcomes", "failed"), ("restore_outcomes", "FAILED")):
        revised = deepcopy(original)
        revised["bounds"]["containment_timing"]["recovery"][field].append(outcome)
        yield {"id": f"{base_id}__added_{field}_failure", "certificate_mutation": None,
               "updated_inputs": revised}
    revised = deepcopy(original)
    revised["bounds"]["containment_timing"]["recovery"]["operation_delays"].pop("backup:WaitForRestoreCompletion")
    yield {"id": f"{base_id}__deleted_completion_delay", "certificate_mutation": None,
           "updated_inputs": revised}


def run(frozen_manifest, baseline_report):
    cases = list(generated_branch_recheck_cases())
    if branch_recheck_case_manifest(cases) != frozen_manifest:
        raise ValueError("Generated cases differ from the frozen manifest")
    case_digest = frozen_manifest["case_manifest_sha256"]
    if baseline_report["frozen_case_manifest_sha256"] != case_digest:
        raise ValueError("Baseline report belongs to a different frozen manifest")
    tracked = ["scripts/audit_branch_dependencies.py", *(str(path.relative_to(ROOT)) for path in
               (ROOT / "backend/validation").glob("*.py"))]
    sources = source_manifest(tracked)
    groups = defaultdict(list)
    for case in cases:
        groups[case["base_id"]].append(case)
    rows, bases, errors, controls = [], [], [], {}
    for base_id, group in groups.items():
        original = group[0]["original_inputs"]
        certificate = baseline_report["bases"][base_id]["certificate"]
        session = ModelRequalificationSession(certificate, **original, **_LIMITS, dependency_mode="branch_dependencies")
        # Test-only inspection of the real session's private retained evidence.
        capture = session._ModelRequalificationSession__branches
        bases.append({"id": base_id, "certificate_sha256": canonical_sha256(certificate),
                      "baseline_status": session.baseline_result["status"],
                      "retained_obligations": len(capture.proofs) if capture else 0})
        if capture is None or not capture.proofs:
            errors.append(f"{base_id}: no verified baseline obligations")
            continue
        nodes = {node["id"]: node for node in certificate["nodes"]}
        for case in (*group, *_outcome_cases(base_id, original)):
            row, model = _check_update(case, certificate, capture, nodes)
            row["updated_inputs_sha256"] = canonical_sha256(case["updated_inputs"])
            rows.append(row)
            if model is None:
                continue
            control, key = None, None
            if case["id"].endswith("__added_validation_outcomes_failure") and "missing_dependency" not in controls:
                key = "missing_dependency"
                control = _missing_dependency_control(model, capture, nodes)
            if case.get("change") == "unchanged" and "visible_only_match" not in controls:
                key = "visible_only_match"
                control = _visible_only_control(model, capture, nodes)
            if control:
                controls[key] = {"case": case["id"], **control}
    if source_manifest(tracked) != sources:
        errors.append("Sources changed during the audit")
    if set(controls) != {"missing_dependency", "visible_only_match"}:
        errors.append("A negative control did not expose a mismatch")
    if any(row["failures"] for row in rows):
        errors.append("One or more locally eligible proofs disagreed with fresh computation")
    return {"scope": "Finite local-proof comparison within the existing numeric reference transition semantics",
            "frozen_case_manifest_sha256": case_digest, "sources": sources, "limits_per_local_obligation": _LIMITS,
            "bases": bases, "rows": rows, "negative_controls": controls, "errors": errors,
            "checked_obligations": sum(row["checked"] for row in rows), "status": "failed" if errors else "passed"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--baseline-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = run(json.loads(args.manifest.read_text()), json.loads(args.baseline_report.read_text()))
    with args.output.open("x") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    print(json.dumps({key: report[key] for key in ("status", "checked_obligations", "negative_controls", "errors")}))
    return report["status"] != "passed"


if __name__ == "__main__":
    raise SystemExit(main())
