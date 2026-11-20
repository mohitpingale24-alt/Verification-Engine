"""Retain generated evidence-review rule checks with every replay input.

Expected labels below are hand-derived declaration rules, not a second oracle
or a novelty measurement. This experiment never opens an AWS client or the
application database. Its fixed review clocks are experiment declarations;
the running API supplies its own server clock instead.
"""
from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import platform
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app.engine import analyze_inventory
from backend.app.engine.analysis import VERSION
from backend.app.evidence_reviews import EVIDENCE_REVIEWER_VERSION, qualify_evidence
from backend.validation.certificates import CERTIFICATE_VERIFIER_VERSION, canonical_sha256
from backend.validation.joint_recovery import _joint_fixture
from backend.validation.reporting import source_manifest

EXTRA_SOURCES = (
    "backend/app/evidence_reviews.py", "backend/validation/certificates.py",
    "backend/validation/recovery_closure.py", "backend/validation/joint_recovery.py",
    "backend/validation/reference.py", "backend/validation/reporting.py",
    "backend/tests/test_evidence_reviews.py", "scripts/validate_evidence_reviews.py")
FALSE_FLAGS = ("execution_authorized", "live_cloud_verified", "provider_conformance_verified",
               "certificate_authenticity_verified")
STATUSES = ("evidence_matches", "reanalysis_required", "unknown")


def produce_inputs(*, session_ticks=64, validation_delay=0, nonempty_context=False):
    snapshot, contract, bounds = _joint_fixture(2, True)
    # Public Operation records retain this harmless schema default. Input
    # hashes include it; only the independent fragment matcher normalizes it.
    for operation in contract["validation"]["required_actions"]:
        operation["context"] = {"aws:RequestedRegion": contract["destination"]["region"]} if nonempty_context else {}
    bounds.update(strategy_certificate=True, max_states=20000, timeout_seconds=10)
    profile = bounds["containment_timing"]
    profile["recovery_containment"] = "strategy_specific"
    profile["recovery"]["sessions_valid_through_tick"] = session_ticks
    profile["recovery"]["operation_delays"]["application:Validate"]["max_ticks"] = validation_delay
    before = canonical_sha256({"snapshot": snapshot, "contract": contract, "bounds": bounds})
    timed = analyze_inventory(snapshot, contract, bounds)["strategy"]["timed_model"]
    envelope = timed.get("strategy_certificate", {})
    if timed["model_status"] != "winning_within_model" or envelope.get("status") != "available":
        raise RuntimeError("Generated experiment did not yield the required actual winning certificate")
    if canonical_sha256({"snapshot": snapshot, "contract": contract, "bounds": bounds}) != before:
        raise RuntimeError("Production analysis mutated experiment inputs")
    # Match durable JSON storage, including tuple-valued observations.
    certificate = json.loads(json.dumps(envelope["certificate"]))
    return {"certificate": certificate, "original_snapshot": snapshot, "frozen_contract": contract,
            "bounds": bounds, "comparison_snapshot": deepcopy(snapshot), "current_contract": deepcopy(contract),
            "saved_contract_version": 1, "current_contract_version": 1,
            "checked_at": (datetime.fromisoformat(snapshot["collected_at"]) + timedelta(seconds=1)).isoformat(),
            "max_snapshot_age_seconds": 60, "timeout_seconds": 2.0, "max_states": 20000, "max_changes": 100}


def generated_cases():
    base = produce_inputs()
    origin = datetime.fromisoformat(base["original_snapshot"]["collected_at"])

    def make(identity, family, expected, rule, mutate=None, *, seed=None):
        inputs = deepcopy(base if seed is None else seed)
        if mutate:
            mutate(inputs)
        return {"id": identity, "family": family, "expected_status": expected,
                "hand_derived_rule": rule, "inputs": inputs}

    def clock(seconds):
        return (origin + timedelta(seconds=seconds)).isoformat()

    yield make("exact-fresh-unexpired", "exact_evidence", "evidence_matches",
               "Identical full JSON and version, a collection one second old, and original eight-second deadline permit matching evidence only.")
    yield make("explicit-age-inclusive", "freshness", "evidence_matches",
               "Age equal to the explicit one-second maximum is accepted.",
               lambda i: i.update(max_snapshot_age_seconds=1))
    yield make("explicit-age-exceeded", "freshness", "reanalysis_required",
               "Age two seconds exceeds the explicit one-second maximum even though content is identical.",
               lambda i: i.update(checked_at=clock(2), max_snapshot_age_seconds=1))
    yield make("comparison-in-future", "freshness", "unknown",
               "A comparison collection later than the review clock is unknown even when it is a known timestamp change.",
               lambda i: i["comparison_snapshot"].update(collected_at=clock(1.000001)))
    yield make("original-and-comparison-in-future", "freshness", "unknown",
               "The unchanged original certificate remains valid in the model but both collection declarations are later than the supplied review clock.",
               lambda i: i.update(checked_at=clock(-1)))
    yield make("comparison-older-than-baseline", "freshness", "reanalysis_required",
               "An older comparison cannot replace the baseline and its different timestamp is full-input drift.",
               lambda i: i["comparison_snapshot"].update(collected_at=clock(-1)))
    yield make("timestamp-only-drift", "freshness", "reanalysis_required",
               "A newer timestamp changes full inventory content even when every modeled resource is unchanged.",
               lambda i: (i.update(checked_at=clock(2)), i["comparison_snapshot"].update(collected_at=clock(1))))
    yield make("fresh-timestamp-cannot-reset-deadline", "original_clock", "reanalysis_required",
               "The new collection is one second old but the original eight-second absolute deadline elapsed; a review never moves that origin.",
               lambda i: (i.update(checked_at=clock(10), max_snapshot_age_seconds=1),
                          i["comparison_snapshot"].update(collected_at=clock(9))))
    yield make("deadline-inclusive", "original_clock", "evidence_matches",
               "The exact original absolute deadline remains within the declared inclusive window.",
               lambda i: i.update(checked_at=clock(8)))
    yield make("deadline-elapsed", "original_clock", "reanalysis_required",
               "One microsecond beyond the original deadline requires reanalysis without shifting the clock.",
               lambda i: i.update(checked_at=clock(8.000001)))
    session_seed = produce_inputs(session_ticks=5)
    yield make("session-window-inclusive", "original_clock", "evidence_matches",
               "The selected policy fits the original five-tick session window; its exact inclusive validity endpoint remains accepted.",
               lambda i: i.update(checked_at=clock(5)), seed=session_seed)
    yield make("session-window-elapsed", "original_clock", "reanalysis_required",
               "One microsecond after credential validity expires requires reanalysis while the restore deadline is still in the future.",
               lambda i: i.update(checked_at=clock(5.000001)), seed=session_seed)

    for identity, group, mutate, rule in (
        ("key-policy", "resources", lambda s: next(r for r in s["resources"] if r["type"] == "kms_key")["properties"]["key_policy"]["Statement"][0].update(Action="kms:Decrypt"),
         "A changed key policy is input drift, independently of whether it would help or hurt recovery."),
        ("identity-policy", "principals", lambda s: s["principals"][0]["identity_policies"][0]["Statement"][0].update(Action="*"),
         "Changing any identity policy requires reanalysis; the certificate is replayed against the original policy."),
        ("permissions-boundary", "principals", lambda s: s["principals"][1].update(permissions_boundary={"Statement": []}),
         "Adding a permissions boundary changes captured authority evidence."),
        ("session-policy", "principals", lambda s: s["principals"][1]["session_policies"].append({"Statement": []}),
         "Changing a session policy changes captured authority evidence."),
        ("role-trust", "principals", lambda s: s["principals"][1]["trust_policy"]["Statement"].append({"Effect": "Deny", "Action": "*"}),
         "Trust-policy content is fully hash bound."),
        ("workload-mapping", "relationships", lambda s: s["relationships"][0].update(target=s["resources"][0]["id"]),
         "Changing the workload-to-backup mapping changes dependency evidence."),
        ("encryption-mapping", "relationships", lambda s: next(r for r in s["relationships"] if r["kind"] == "encrypted_by").update(target="changed-model-key-identifier"),
         "Changing an encryption dependency requires reanalysis."),
        ("coverage-gap", "gaps", lambda s: s["gaps"].append({"service": "inventory", "operation": "collection", "message": "Declared incomplete metadata"}),
         "An added coverage gap is retained drift and cannot be hidden behind previously verified evidence."),
        ("resource-deleted", "resources", lambda s: s["resources"].pop(),
         "Removing any inventory resource changes full certificate inputs."),
        ("principal-deleted", "principals", lambda s: s["principals"].pop(),
         "Removing any principal changes full certificate inputs."),
        ("relationship-removed", "relationships", lambda s: s["relationships"].pop(),
         "Removing one dependency relationship changes full certificate inputs."),
        ("relationship-duplicated", "relationships", lambda s: s["relationships"].extend([deepcopy(s["relationships"][0])] * 2),
         "Relationships are compared as canonical multisets; duplicate occurrences count as additions."),
        ("regions-metadata", "inventory_metadata", lambda s: s["regions"].append("declared-new-region"),
         "Region metadata participates in the full snapshot fingerprint."),
        ("source-metadata", "inventory_metadata", lambda s: s.update(source="different-declared-source"),
         "Collection-source metadata participates in the full snapshot fingerprint."),
        ("unknown-top-level-field", "inventory_metadata", lambda s: s.update(future_metadata={"revision": 2}),
         "Unknown fields are not silently projected away before comparison."),
        ("unknown-resource-field", "resources", lambda s: s["resources"][0].update(future_evidence={"revision": 2}),
         "Unknown nested fields are also included in full content binding."),
        ("resource-order", "ordering", lambda s: s["resources"].reverse(),
         "Order-only resource changes remain full JSON drift even when identifier summaries are equal."),
        ("principal-order", "ordering", lambda s: s["principals"].reverse(),
         "Order-only principal changes remain full JSON drift."),
        ("relationship-order", "ordering", lambda s: s["relationships"].reverse(),
         "Canonical multiset counts retain relationship identity while full JSON binding detects changed list order."),
    ):
        yield make(identity, "drift_" + group, "reanalysis_required", rule,
                   lambda inputs, mutation=mutate: mutation(inputs["comparison_snapshot"]))

    def add_resource(inputs):
        record = deepcopy(inputs["comparison_snapshot"]["resources"][0])
        record["id"] = "generated-added-resource"
        inputs["comparison_snapshot"]["resources"].append(record)

    def add_principal(inputs):
        principal = deepcopy(inputs["comparison_snapshot"]["principals"][0])
        principal["arn"] = "generated-added-principal"
        inputs["comparison_snapshot"]["principals"].append(principal)

    yield make("resource-added", "drift_resources", "reanalysis_required", "Added identifiers require reanalysis.", add_resource)
    yield make("principal-added", "drift_principals", "reanalysis_required", "Added principals require reanalysis.", add_principal)
    yield make("contract-version-only", "contract", "reanalysis_required",
               "An unchanged contract body with a new saved version still requires reanalysis.",
               lambda i: i.update(current_contract_version=2))
    yield make("contract-body-only", "contract", "reanalysis_required",
               "Contract body content is pinned separately from its version.",
               lambda i: i["current_contract"].update(rpo_minutes=59))
    yield make("contract-destination", "contract", "reanalysis_required",
               "A changed destination declaration must be assessed again.",
               lambda i: i["current_contract"]["destination"].update(network_available=False))
    yield make("contract-unknown-field", "contract", "reanalysis_required",
               "Unknown contract fields also remain hash bound.",
               lambda i: i["current_contract"].update(future_contract_field={"revision": 2}))
    yield make("invalid-selected-policy", "independent_replay", "reanalysis_required",
               "Deleting an opposing branch invalidates the original selected policy even though comparison evidence is identical.",
               lambda i: i["certificate"]["nodes"][0].update(branches=[]))
    yield make("state-limited-replay", "independent_replay", "unknown",
               "A one-state independent replay limit exhausts the deterministic reference state counter; it cannot establish matching evidence.",
               lambda i: i.update(max_states=1))
    yield make("state-limited-replay-with-drift", "independent_replay", "reanalysis_required",
               "Known full-input drift already requires reanalysis even when the separate replay cannot finish under a one-state cap.",
               lambda i: (i.update(max_states=1), i["comparison_snapshot"].update(source="different-declared-source")))
    unsupported = produce_inputs(nonempty_context=True)
    yield make("unsupported-request-context", "independent_replay", "unknown",
               "An actual production contract with a nonempty required-action request context remains outside the strict independent policy matcher.",
               seed=unsupported)
    yield make("unsupported-replay-with-drift", "independent_replay", "reanalysis_required",
               "Known content drift requires reanalysis even where independent semantics are explicitly unsupported.",
               lambda i: i["comparison_snapshot"].update(source="different-declared-source"), seed=unsupported)

    for identity, value in (("naive-collection-time", "2026-10-11T00:00:00"),
                            ("malformed-collection-time", "not-a-timestamp")):
        yield make(identity, "malformed", "unknown", "A collection timestamp without a valid timezone-aware instant is unknown.",
                   lambda i, stamp=value: i["comparison_snapshot"].update(collected_at=stamp))
    yield make("malformed-relationships", "malformed", "unknown",
               "Malformed inventory record structure returns unknown rather than crashing or claiming a match.",
               lambda i: i["comparison_snapshot"].update(relationships=[None]))
    yield make("duplicate-resource-identifier", "malformed", "unknown",
               "Duplicate resource identifiers are malformed evidence and cannot match.",
               lambda i: i["comparison_snapshot"]["resources"].append(deepcopy(i["comparison_snapshot"]["resources"][0])))
    yield make("explicit-age-must-be-positive", "malformed", "unknown",
               "A zero age policy is invalid review metadata, not an implicit unlimited-freshness allowance.",
               lambda i: i.update(max_snapshot_age_seconds=0))

    def bounded_summary(inputs):
        for index in range(40):
            item = deepcopy(inputs["comparison_snapshot"]["resources"][0])
            item["id"] = "generated-resource-" + str(index)
            inputs["comparison_snapshot"]["resources"].append(item)
        for index in range(30):
            item = deepcopy(inputs["comparison_snapshot"]["principals"][0])
            item["arn"] = "generated-principal-" + str(index)
            inputs["comparison_snapshot"]["principals"].append(item)
        inputs["comparison_snapshot"]["relationships"].extend([deepcopy(inputs["comparison_snapshot"]["relationships"][0])] * 20)
        inputs["max_changes"] = 7

    yield make("bounded-summary-full-counts", "summary_limits", "reanalysis_required",
               "All ninety changed record occurrences count, while only seven identifiers may be disclosed; truncation cannot change classification.",
               bounded_summary)


def run_case(case):
    inputs = case["inputs"]
    fingerprint = canonical_sha256(inputs)
    arguments = deepcopy(inputs)
    arguments["checked_at"] = datetime.fromisoformat(arguments["checked_at"])
    result = qualify_evidence(**arguments)
    independent = result["independent_verification"]
    false_flags = all(result.get(flag) is False for flag in FALSE_FLAGS)
    independent_false = isinstance(independent, dict) and all(independent.get(flag) is False for flag in FALSE_FLAGS[1:])
    return {**case, "input_kind": "generated_local_declaration_rule_case",
            "inputs_sha256": fingerprint,
            "input_component_sha256": {key: canonical_sha256(value) for key, value in inputs.items()},
            "inputs_unchanged": canonical_sha256(inputs) == fingerprint,
            "review": result,
            "agrees_with_predeclared_rule": result["status"] == case["expected_status"],
            "no_execution_provider_or_authenticity_claim": false_flags and independent_false}


def build_report():
    sources = source_manifest(EXTRA_SOURCES)
    rows = [run_case(case) for case in generated_cases()]
    denominators = {status: {"expected_cases": sum(row["expected_status"] == status for row in rows),
                             "actual_cases": sum(row["review"]["status"] == status for row in rows),
                             "agreements": sum(row["expected_status"] == status and row["agrees_with_predeclared_rule"] for row in rows)}
                    for status in STATUSES}
    replay_counts = Counter(row["review"]["independent_verification"]["status"] for row in rows)
    state_unknown = [row for row in rows if row["inputs"]["max_states"] == 1
                     and row["review"]["independent_verification"]["status"] == "unknown"]
    time_unknown = [row for row in rows if "review_budget_exhausted" in row["review"]["reason_codes"]]
    summary = {"total_cases": len(rows), "families": len({row["family"] for row in rows}),
               "rule_agreements": sum(row["agrees_with_predeclared_rule"] for row in rows),
               "rule_disagreements": sum(not row["agrees_with_predeclared_rule"] for row in rows),
               "status_denominators": denominators,
               "independent_check_statuses": {name: replay_counts[name] for name in ("verified", "invalid", "unsupported", "unknown")},
               "independent_state_limited_unknown_cases": len(state_unknown),
               "total_review_time_limited_unknown_cases": len(time_unknown),
               "all_inputs_unchanged": all(row["inputs_unchanged"] for row in rows),
               "no_execution_provider_or_authenticity_claim": all(row["no_execution_provider_or_authenticity_claim"] for row in rows)}
    return {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
            "engine_version": VERSION, "reviewer_version": EVIDENCE_REVIEWER_VERSION,
            "verifier_version": CERTIFICATE_VERIFIER_VERSION,
            "evidence_kind": "generated_local_evidence_qualification_declaration_rule_experiment",
            "aws_calls": 0, "application_database_writes": 0,
            "environment": {"python": platform.python_version(), "platform": platform.platform()},
            "sources": sources, "sources_unchanged_during_run": source_manifest(EXTRA_SOURCES) == sources,
            "resource_caps": {"review_timeout_seconds": 2.0, "independent_max_states": 20000,
                              "state_exhaustion_test_cap": 1, "default_summary_max_changes": 100,
                              "truncation_test_max_changes": 7,
                              "independent_default_max_nodes": 20000, "independent_default_max_edges": 100000,
                              "independent_default_max_certificate_bytes": 16777216,
                              "timing_note": "No wall-time exhaustion case is deliberately generated: wall-time failures remain separately counted and cause rule disagreement. State-limit unknown cases use a deterministic one-state reference cap."},
            "summary": summary, "cases": rows,
            "reproduction": "Run this source-hashed driver, or pass each retained inputs object to qualify_evidence after parsing only checked_at with datetime.fromisoformat. All certificate, original/comparison inventory, frozen/current contract, bounds, versions and review limits are retained. Runtime durations and report timestamps can vary; input fingerprints and expected classifications are deterministic.",
            "clock_scope": "Every checked_at is a timezone-aware declared experiment clock relative to the generated original collection. These are not current provider observations and are not the running API's trusted server clock. Absolute windows stay anchored to original_snapshot.collected_at.",
            "claim_scope": "Agreement with hand-derived evidence declaration rules, not a new independent oracle, novelty benchmark, authenticated provenance, live freshness measurement, executable schedule, production qualification, cloud restoration or AWS conformance. The certificate verifier reuses its documented closed numeric reference fragment. Even evidence_matches leaves execution_authorized, live_cloud_verified, provider_conformance_verified and certificate_authenticity_verified false."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/validation/evidence-reviews-v1.4-20261017.json")
    args = parser.parse_args()
    report = build_report()
    report["report_payload_sha256"] = canonical_sha256(report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
    summary = report["summary"]
    print(json.dumps({"report": str(args.output.resolve()), **summary,
                      "sources_unchanged_during_run": report["sources_unchanged_during_run"]}))
    return 0 if (summary["rule_disagreements"] == 0 and summary["all_inputs_unchanged"]
                 and summary["no_execution_provider_or_authenticity_claim"]
                 and report["sources_unchanged_during_run"]
                 and all(item["expected_cases"] > 0 for item in summary["status_denominators"].values())) else 1


if __name__ == "__main__":
    raise SystemExit(main())
