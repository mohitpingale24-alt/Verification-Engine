"""Compare the independent acquired-role joint reference with the application."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend.app.engine import analyze_inventory
from backend.app.engine.analysis import VERSION
from backend.validation.authority_recovery import (AUTHORITY_REFERENCE_VERSION,
    AUTHORITY_FRAGMENT, generated_authority_recovery_cases, authority_recovery_reference_analyze)
from backend.validation.reporting import source_manifest

EXTRA_SOURCES = ("backend/app/schemas.py", "backend/validation/authority_recovery.py",
    "backend/validation/joint_recovery.py", "backend/validation/reference.py",
    "backend/validation/reporting.py", "scripts/validate_authority_recovery.py",
    "backend/tests/test_authority_recovery_validation.py")


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def build_report():
    sources = source_manifest(EXTRA_SOURCES)
    rows = []
    for case in generated_authority_recovery_cases():
        inputs = {k: case[k] for k in ("snapshot", "contract", "bounds")}
        before = fingerprint(inputs)
        reference = authority_recovery_reference_analyze(**inputs)
        timed = analyze_inventory(**inputs)["strategy"]["timed_model"]
        rows.append({"id": case["id"], "family": case["family"], "input_kind": case["input_kind"],
            "inputs": inputs, "input_sha256": before, "inputs_unchanged": before == fingerprint(inputs),
            "hand_checked_model_status": case["hand_checked_model_status"], "hand_checked_reason": case["hand_checked_reason"],
            "hand_checked_agreement": reference["model_status"] == case["hand_checked_model_status"],
            "reference": reference, "application_timed_model": timed,
            "agreement": reference["model_status"] == timed["model_status"],
            "conditional_flags_agree": all(reference[k] == timed[k] for k in
                ("model_recovery_strategy_verified", "model_overall_restore_deadline_verified")),
            "provider_flags_remain_unverified": all(timed[k] is False for k in
                ("actual_aws_mode_b_verified", "recovery_strategy_verified", "overall_restore_deadline_verified"))})
    summary = {"cases": len(rows), "families": len({r["family"] for r in rows}),
        "agreements": sum(r["agreement"] for r in rows), "disagreements": sum(not r["agreement"] for r in rows),
        "hand_checked_agreements": sum(r["hand_checked_agreement"] for r in rows),
        "conditional_flag_agreements": sum(r["conditional_flags_agree"] for r in rows),
        "completed_reference_cases": sum(r["reference"]["complete"] for r in rows),
        "false_wins": sum(not r["agreement"] and r["application_timed_model"]["model_status"] == "winning_within_model" for r in rows),
        "uncertain_belief_cases": sum(r["reference"].get("maximum_belief_width", 1) > 1 for r in rows)}
    return {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
        "engine_version": VERSION, "reference_version": AUTHORITY_REFERENCE_VERSION,
        "fragment": AUTHORITY_FRAGMENT, "evidence_kind": "generated_local_model_tests", "aws_calls": 0,
        "application_database_writes": 0, "environment": {"python": platform.python_version(), "platform": platform.platform()},
        "sources": sources, "sources_unchanged_during_run": source_manifest(EXTRA_SOURCES) == sources,
        "summary": summary, "cases": rows,
        "independence": "New numeric held-role mask and original-document caller/trust evaluator. Inherits the earlier independent joint graph, event machinery, unconditional policy evaluator and per-alternative structural validator; not independent of that oracle. Neither reference nor its transitive dependencies import production engine/schema/transition helpers. Application imports exist only in this external comparison script.",
        "claim_scope": "Finite acquired-session joint containment/recovery, exact unconditional trust, up to three attacker roles, distinct keys, supplied delays/outcomes/lifetimes. Existing sessions survive parent denial; protected-role overlap unknown. No live session discovery, AWS conformance, physical deletion timers, policy/trust/boundary mutations, shared-key extension, recovery-only helper, retry, renewal or actual RTO guarantee."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/validation/authority-recovery-20261011.json")
    args = parser.parse_args()
    report = build_report(); report["report_payload_sha256"] = fingerprint(report)
    args.output.parent.mkdir(parents=True, exist_ok=True); args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"report": str(args.output.resolve()), **report["summary"],
        "sources_unchanged_during_run": report["sources_unchanged_during_run"],
        "disagreement_ids": [r["id"] for r in report["cases"] if not r["agreement"]],
        "hand_disagreement_ids": [r["id"] for r in report["cases"] if not r["hand_checked_agreement"]]}))
    return 0 if report["sources_unchanged_during_run"] and all(r["agreement"] and r["hand_checked_agreement"]
        and r["conditional_flags_agree"] and r["provider_flags_remain_unverified"] and r["inputs_unchanged"]
        and r["reference"]["complete"] for r in report["cases"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
