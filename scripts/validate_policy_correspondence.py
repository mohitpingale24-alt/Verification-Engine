"""Freeze and audit strict source mapping and selected-policy hidden states."""
import argparse
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.validation.policy_source import decode, UnsupportedSource
from backend.validation.policy_correspondence import capture, compare_states, concretize
from backend.validation.certificates import canonical_sha256
from backend.validation.reporting import source_manifest
from scripts.validate_policy_refinement import configurations, inputs, omission_cases


def source_mutations():
    source, _ = inputs({"shared": False, "child_held": True, "delayed": True})
    # Each leaf/structure change represents a semantic assumption or an
    # unrecognized extension; the strict decoder must refuse every one.
    paths = [
        ("snapshot", "gaps"), ("snapshot", "resources", 1, "properties", "state"),
        ("snapshot", "resources", 1, "properties", "grants"),
        ("snapshot", "resources", 1, "properties", "key_policy_complete"),
        ("snapshot", "resources", 2, "properties", "locked"),
        ("snapshot", "resources", 3, "properties", "created_at"),
        ("snapshot", "principals", 0, "coverage", "identity_policies_complete"),
        ("snapshot", "principals", 0, "session_policies"),
        ("snapshot", "principals", 0, "identity_policies", 0, "Statement", 0, "Action"),
        ("snapshot", "principals", 1, "identity_policies", 0, "Statement", 0, "Resource"),
        ("snapshot", "principals", 2, "trust_policy", "Statement", 0, "Principal"),
        ("snapshot", "principals", 3, "trust_policy", "Statement", 0, "Principal"),
        ("snapshot", "relationships", 1, "target"),
        ("contract", "rpo_minutes"), ("contract", "required_key_ids"),
        ("contract", "destination", "network_available"),
        ("contract", "validation", "required_actions"),
        ("bounds", "attack_depth"), ("bounds", "recovery_depth"),
        ("bounds", "containment_timing", "sessions_complete"),
        ("bounds", "containment_timing", "observation_fields"),
        ("bounds", "containment_timing", "recovery_containment"),
        ("bounds", "containment_timing", "recovery", "sessions_valid_through_tick"),
        ("bounds", "containment_timing", "recovery", "operation_delays", "backup:StartRestoreJob", "max_ticks"),
        ("bounds", "containment_timing", "recovery", "validation_outcomes"),
    ]
    replacements = [ ["uncollected evidence"], "Unknown", [{"GranteePrincipal": "unknown"}], False, False,
        "2026-09-01T00:00:00+00:00", False, [{"Statement": []}], "kms:*", "*",
        {"Service": "ec2.amazonaws.com"}, {"AWS": source["contract"]["recovery_principal_arn"]}, "missing-key",
        1, ["extra-key"], False, [], 2, 2, False, ["keys"], "conservative", 0, 2, ["passed", "failed"] ]
    for path, value in zip(paths, replacements, strict=True):
        changed = deepcopy(source)
        owner = changed
        for field in path[:-1]:
            owner = owner[field]
        owner[path[-1]] = value
        yield "/".join(map(str, path)), changed
    for name, field, value in (
        ("extra_state", "request_context", {"aws:SourceIp": "127.0.0.1"}),
        ("permissions_boundary", "permissions_boundary", {"Statement": []})):
        changed = deepcopy(source)
        changed["snapshot"]["principals"][0][field] = value
        yield name, changed


def faulty_mapper(kind):
    def mapped(source, spec, phase, token):
        tick, budget, actual_phase, worlds, obs = concretize(source, spec, phase, token)
        if kind == "reset_budget":
            budget = spec.response_budget
        elif kind == "erase_retained_session":
            worlds = frozenset(replace(w, frame=replace(w.frame, held=w.frame.held & 1)) for w in worlds)
        elif kind == "forget_history":
            worlds = frozenset(replace(w, history=w.history[-1:]) for w in worlds)
        elif kind == "drop_pending_delivery":
            worlds = frozenset(replace(w, pending=()) for w in worlds)
        elif kind == "optimistic_keys":
            worlds = frozenset(replace(w, frame=replace(w.frame, keys=(True,) * len(spec.keys))) for w in worlds)
        else:
            raise ValueError(kind)
        return tick, budget, actual_phase, worlds, obs
    return mapped


FAULTS = ("reset_budget", "erase_retained_session", "forget_history", "drop_pending_delivery", "optimistic_keys")


def manifest():
    cases = [{"configuration": config, "source_sha256": canonical_sha256(inputs(config)[0])}
             for config in configurations()]
    mutations = [{"mutation": name, "source_sha256": canonical_sha256(source)} for name, source in source_mutations()]
    omissions = [{"omission": name, "source_sha256": canonical_sha256(source)}
                 for name, source, *_ in omission_cases()]
    rows = {"cases": cases, "source_mutations": mutations, "omissions": omissions, "mapping_faults": list(FAULTS)}
    return {"schema_version": 1, **rows, "case_sha256": canonical_sha256(rows)}


def run(frozen):
    if manifest() != frozen:
        raise ValueError("Cases differ from frozen inputs")
    cases, controls = [], []
    for config in configurations():
        source, declared = inputs(config)
        if decode(source) != declared:
            raise ValueError("Independent input decoder disagrees with fixture")
        certificate, captured = capture(source)
        result = compare_states(source, certificate, captured)
        result.update(configuration=config, certificate=certificate)
        cases.append(result)
        if config == {"shared": False, "child_held": True, "delayed": True}:
            for fault in FAULTS:
                bad = compare_states(source, certificate, captured, mapper=faulty_mapper(fault))
                mismatches = [row for row in bad["rows"] if not row["agreed"]]
                controls.append({"fault": fault, "detected": bool(mismatches), "mismatches": len(mismatches),
                                 "first_counterexample": mismatches[0] if mismatches else None})
    rejected = []
    for name, source in source_mutations():
        try:
            decode(source)
            rejected.append({"mutation": name, "rejected": False})
        except UnsupportedSource as error:
            rejected.append({"mutation": name, "rejected": True, "reason": str(error)})
    omissions = [{"omission": name, "actual_spec_matches": decode(source) == actual,
                  "weakened_spec_rejected": decode(source) != weak}
                 for name, source, actual, weak, _ in omission_cases()]
    passed = (all(case["status"] == "passed" for case in cases) and all(c["detected"] for c in controls)
              and all(c["rejected"] for c in rejected)
              and all(c["actual_spec_matches"] and c["weakened_spec_rejected"] for c in omissions))
    return {"schema_version": 1, "status": "passed" if passed else "failed", "case_sha256": frozen["case_sha256"],
            "nodes": sum(c["nodes"] for c in cases), "agreed": sum(c["agreed"] for c in cases),
            "cases": cases, "mapping_controls": controls, "source_controls": rejected, "omission_mappings": omissions,
            "source_manifest": source_manifest(["backend/validation/policy_source.py", "backend/validation/policy_correspondence.py",
                "backend/validation/policy_kernel.py", "scripts/validate_policy_correspondence.py",
                "scripts/validate_policy_refinement.py", "backend/validation/joint_recovery.py",
                "backend/validation/reference.py", "backend/validation/certificates.py", "backend/validation/reporting.py"])}


def write_new(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, allow_nan=False)
        stream.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--freeze-manifest", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.freeze_manifest and not args.manifest and not args.output:
        write_new(args.freeze_manifest, manifest())
        return 0
    if args.freeze_manifest or not args.manifest or not args.output:
        parser.error("Use --freeze-manifest alone, or --manifest with --output")
    result = run(json.loads(args.manifest.read_text()))
    write_new(args.output, result)
    print(f"{result['status']}: {result['agreed']}/{result['nodes']} selected hidden beliefs agree")
    return int(result["status"] != "passed")


if __name__ == "__main__":
    raise SystemExit(main())
