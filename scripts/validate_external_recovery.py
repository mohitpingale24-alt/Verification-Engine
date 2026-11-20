"""Compare a fixed finite recovery policy with the external PRISM CTL solver."""
from __future__ import annotations

import argparse
from copy import deepcopy
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.validation.certificates import canonical_sha256, verify_strategy_certificate
from backend.validation.external_recovery_model import (
    ENTER, START, SUCCESS, VALIDATE, WAIT, build_transition_system, generated_scenarios,
)
from backend.validation.joint_recovery import _joint_fixture
from backend.validation.requalification import ModelRequalificationSession
from backend.validation.reporting import source_manifest


PROPERTY = 'A [ "safe" U "goal" ]'
REPLAY_LIMITS = {"timeout_seconds": 10.0, "max_states": 200000}


def _cloud_inputs(scenario):
    snapshot, contract, bounds = _joint_fixture()
    # A single eligible backup is already usable and the attacker has no
    # modeled mutating operation. The fixed controller starts at handoff.
    snapshot["principals"][0]["identity_policies"] = [{"Statement": []}]
    bounds.update(attack_depth=0, recovery_depth=3)
    timing = bounds["containment_timing"]
    timing["recovery_containment"] = "strategy_specific"
    recovery = timing["recovery"]
    recovery.update(deadline_ticks=scenario.deadline, restore_outcomes=list(scenario.restore_outcomes),
                    validation_outcomes=list(scenario.validation_outcomes))
    for operation, interval in (
        ("backup:StartRestoreJob", scenario.start_delay),
        ("backup:WaitForRestoreCompletion", scenario.completion_delay),
        ("application:Validate", scenario.validation_delay),
    ):
        recovery["operation_delays"][operation] = dict(zip(("min_ticks", "max_ticks"), interval))
    return {"snapshot": snapshot, "contract": contract, "bounds": bounds}


def _certificate(graph, inputs):
    """Translate the prescribed policy's observations into the public schema."""
    contract = inputs["contract"]
    key = next(resource["id"] for resource in inputs["snapshot"]["resources"] if resource["type"] == "kms_key")
    backup = contract["backup_ids"][0]
    observations = []
    for state in graph.states:
        fields = {"keys": [[key, "Enabled"]], "deleted": [], "denied_roles": []}
        if state.restore is not None:
            fields["restore_jobs"] = ["" if state.restore == "NOT_STARTED" else backup, state.restore]
            fields["application_validation"] = [state.validation]
        observations.append({"observed_tick": state.tick, "fields": fields})
    actions = {
        ENTER: {"action": ENTER},
        WAIT: {"action": WAIT},
        SUCCESS: {"action": SUCCESS},
        START: {"actor": contract["recovery_principal_arn"], "action": START, "resource_id": backup},
        VALIDATE: {"actor": contract["recovery_principal_arn"], "action": VALIDATE,
                   "resource_id": contract["workload_id"]},
    }
    nodes = [{"id": f"external-{index}", "phase": state.phase, "elapsed_ticks": state.tick,
              "response_actions_remaining": state.remaining_actions, "observation": observations[index],
              "action": actions[state.action], "branches": [
                  {"target": f"external-{target}", "observation": observations[target]}
                  for target in graph.successors[index]]}
             for index, state in enumerate(graph.states)]
    return {"schema_version": 1, "kind": "cloudsentinel_joint_strategy", "engine_version": "external-fixed-policy-v1",
            "inputs_sha256": {name: canonical_sha256(value) for name, value in inputs.items()},
            "root_node_id": f"external-{graph.initial}", "nodes": nodes}


def _explicit_model(graph):
    """Each opponent successor is one deterministic MDP choice."""
    if graph.goal & graph.failure:
        raise ValueError("A state cannot be both successful and failed")
    terminal = graph.goal | graph.failure
    transitions = []
    for index, successors in enumerate(graph.successors):
        if (index in terminal) != (not successors):
            raise ValueError("Only explicit goal or failure states can stop")
        for choice, target in enumerate(successors or (index,)):
            transitions.append(f"{index} {choice} {target} 1")
    labels = ['0="init" 1="safe" 2="goal"']
    for index in range(len(graph.states)):
        values = [label for label, selected in enumerate(
            (index == graph.initial, index not in graph.failure, index in graph.goal)) if selected]
        if values:
            labels.append(f"{index}: " + " ".join(map(str, values)))
    return "\n".join(("# Transitions (MDP)", f"{len(graph.states)} {len(transitions)} {len(transitions)}",
                      *transitions, "# Labels", *labels, ""))


def _original_case(case_id):
    for suffix in ("_after", "_restore_failure", "_restore_abort", "_validation_failure", "_failure_only"):
        if case_id.endswith(suffix):
            return case_id[:-len(suffix)] + "_after"
    return None


def case_manifest():
    rows = [{"scenario": asdict(scenario), "expected": scenario.expected,
             "incremental_original": _original_case(scenario.id),
             "cloud_inputs_sha256": canonical_sha256(_cloud_inputs(scenario))}
            for scenario in generated_scenarios()]
    return {"schema_version": 1, "property": PROPERTY, "cases": rows, "case_sha256": canonical_sha256(rows)}


def _write_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, allow_nan=False)
        stream.write("\n")


def _check_prism(prism, directory, case_id, model):
    model_path = directory / f"{case_id}.pexp"
    model_path.write_text(model)
    command = [str(prism), model_path.name, "objective.pctl", "-explicit"]
    started = perf_counter()
    result = subprocess.run(command, cwd=directory, text=True, capture_output=True, timeout=30, check=False)
    elapsed = perf_counter() - started
    (directory / f"{case_id}.log").write_text(result.stdout + result.stderr)
    matches = re.findall(r"^Result: (true|false)\s*$", result.stdout, re.MULTILINE)
    if result.returncode or len(matches) != 1:
        raise ValueError(f"PRISM did not report one Boolean result for {case_id}")
    return {"verified": matches[0] == "true", "elapsed_seconds": elapsed,
            "model_file": model_path.name, "model_sha256": sha256(model.encode()).hexdigest(),
            "log_file": f"{case_id}.log"}


def _incremental_check(session, certificate, inputs, external_verdict):
    rebound = {**certificate, "inputs_sha256": {name: canonical_sha256(value) for name, value in inputs.items()}}
    complete = verify_strategy_certificate(rebound, **inputs, **REPLAY_LIMITS)
    selective = session.requalify(**inputs)
    return {"status": selective["status"], "reason": (selective.get("verification") or {}).get("reason"),
            "branch_replay": selective["branch_replay"], "complete_status": complete["status"],
            "agreed": (session.baseline_result["verified"] and selective["status"] == complete["status"]
                       == ("verified" if external_verdict else "invalid")
                       and (selective["candidate_certificate"] == rebound if external_verdict
                            else selective["candidate_certificate"] is None))}


def run(prism, output, manifest):
    # Normalize tuple/list representation before comparing with the frozen JSON.
    if json.loads(json.dumps(case_manifest())) != manifest:
        raise ValueError("Generated cases differ from the frozen manifest")
    prism = prism.resolve(strict=True)
    version = subprocess.run([str(prism), "-version"], text=True, capture_output=True, timeout=15, check=True)
    version_label = version.stdout.strip()
    if version_label != "PRISM version 4.11":
        raise ValueError(f"Expected PRISM 4.11, received {version_label!r}")
    output.mkdir(parents=True)
    (output / "objective.pctl").write_text(PROPERTY + "\n")
    report = {"schema_version": 1, "solver": version_label, "property": PROPERTY,
              "case_sha256": manifest["case_sha256"], "replay_limits": REPLAY_LIMITS, "cases": [],
              "integrity_controls": [],
              "source_manifest": source_manifest([
                  "scripts/validate_external_recovery.py",
                  *(str(path.relative_to(ROOT)) for path in (ROOT / "backend/validation").glob("*.py"))])}
    originals = {}
    for scenario in generated_scenarios():
        row = {"scenario": asdict(scenario), "expected": scenario.expected}
        try:
            graph = build_transition_system(scenario)
            row["graph"] = {"states": len(graph.states), "edges": sum(map(len, graph.successors)),
                            "goal_states": len(graph.goal), "failure_states": len(graph.failure),
                            "failure_reasons": sorted({graph.states[index].failure_reason for index in graph.failure})}
            inputs = _cloud_inputs(scenario)
            certificate = _certificate(graph, inputs)
            _write_json(output / f"{scenario.id}.json", {"expected_inputs": inputs, "certificate": certificate})
            row["cloud"] = verify_strategy_certificate(certificate, **inputs, **REPLAY_LIMITS)
            row["prism"] = _check_prism(prism, output, scenario.id, _explicit_model(graph))
            expected_status = "verified" if scenario.expected else "invalid"
            # A losing fixture must reach a semantic refusal, rather than
            # appear to agree because of an encoding or branch-schema error.
            loss_reasons = {"An opposing effect, attack or outcome defeats the selected action",
                            "Selected nonterminal action exceeds the external phase deadline"}
            row["agreed"] = (row["cloud"]["status"] == expected_status
                             and row["prism"]["verified"] == scenario.expected
                             and (scenario.expected or row["cloud"]["reason"] in loss_reasons))
            original = _original_case(scenario.id)
            if original == scenario.id:
                originals[original] = (ModelRequalificationSession(
                    certificate, **inputs, dependency_mode="branch_dependencies", **REPLAY_LIMITS), certificate)
            if original is not None:
                session, original_certificate = originals[original]
                row["incremental"] = _incremental_check(session, original_certificate, inputs, row["prism"]["verified"])
            if scenario.expected:
                branching = next((index for index, successors in enumerate(graph.successors) if len(successors) > 1), None)
                if branching is not None:
                    damaged = deepcopy(certificate)
                    damaged["nodes"][branching]["branches"].pop()
                    rejected = verify_strategy_certificate(damaged, **inputs, **REPLAY_LIMITS)
                    report["integrity_controls"].append({"case": scenario.id, "changed_node": f"external-{branching}",
                        "cloud": rejected, "original_prism_verified": row["prism"]["verified"],
                        "passed": rejected.get("reason") == "Selected graph omits or invents an opposing observation branch"})
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            row.update(agreed=False, error=f"{type(error).__name__}: {error}")
        report["cases"].append(row)
    report["agreed"] = sum(row["agreed"] for row in report["cases"])
    incremental = [row["incremental"] for row in report["cases"] if "incremental" in row]
    report["incremental_agreed"] = sum(row["agreed"] for row in incremental)
    report["incremental_attempts"] = len(incremental)
    expected_incremental = sum(case["incremental_original"] is not None for case in manifest["cases"])
    report["status"] = "passed" if (
        report["agreed"] == len(manifest["cases"]) and report["incremental_agreed"] == expected_incremental
        and report["integrity_controls"] and all(row["passed"] for row in report["integrity_controls"])) else "failed"
    _write_json(output / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--freeze-manifest", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--prism", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    if args.freeze_manifest and not any((args.manifest, args.prism, args.output_dir)):
        _write_json(args.freeze_manifest, case_manifest())
        return 0
    if args.freeze_manifest or not all((args.manifest, args.prism, args.output_dir)):
        parser.error("Use --freeze-manifest alone, or supply --manifest, --prism and --output-dir")
    result = run(args.prism, args.output_dir, json.loads(args.manifest.read_text()))
    print(f"{result['status']}: {result['agreed']}/{len(result['cases'])} cases agreed")
    return int(result["status"] != "passed")


if __name__ == "__main__":
    raise SystemExit(main())
