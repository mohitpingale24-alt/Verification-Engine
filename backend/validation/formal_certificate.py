"""Verification certificates for formal property checks.

A certificate records, per formula, everything a third party needs
to re-verify the verdict from the certificate alone: the formula,
the system hash, the full evaluation result, the replay result of
every witness/counterexample, the bounds applied, and the checker
file pins. It is a pure function of its inputs (no timestamps), so
the same check on the same system always yields the same
certificate.

The verifier does NOT trust the certificate's recorded verdict: it
recomputes the system hash, re-runs the evaluator from scratch on
the supplied system, compares verdict and evidence, and replays
both the recorded and the recomputed evidence. Agreement means the
recomputation reproduced the certificate; disagreement names the
failing check.

This is finite evidence, not a proof: a certificate shows the
checker returned this verdict on this system and the evidence
replays. It does not establish general correctness of the checker,
of the 2.0 engine, or of any correspondence with AWS.

New code for the Gate 17 takeover (task 5). It does not modify the
checker or any pinned file.
"""

import hashlib
import json
import os

from backend.validation import recovery_properties
from backend.validation.recovery_properties import bounded_failure_check
import formal_fragment
from formal_fragment import evaluate_formula, parse_formula, replay_evaluation

CERTIFICATE_VERSION = 1

STANDARD_FORMULAS = ("EF goal", "AF goal", "AG not failure", "EF deadlock")


def _canonical_system(transitions):
    """Canonical JSON encoding of a transition system."""
    return json.dumps(
        {
            "successors": [list(map(int, options)) for options in transitions.successors],
            "initial": int(transitions.initial),
            "goal": sorted(map(int, transitions.goal)),
            "failure": sorted(map(int, transitions.failure)),
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def system_sha256(transitions):
    """SHA-256 of the canonical system encoding."""
    return hashlib.sha256(_canonical_system(transitions).encode("utf-8")).hexdigest()


def _file_sha256(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def checker_pins():
    """SHA-256 pins of the checker files as loaded."""
    return {
        "recovery_properties_sha256": _file_sha256(recovery_properties.__file__),
        "formal_fragment_sha256": _file_sha256(formal_fragment.__file__),
        "max_states": recovery_properties.MAX_STATES,
        "max_transitions": recovery_properties.MAX_TRANSITIONS,
    }


def emit_certificate(formula, transitions, *, deadline, steps=None, model_id=None):
    """Emit a verification certificate for one formula on one system.

    Runs the evaluator, replays every witness/counterexample, and
    records the system hash, the checker pins, and the bounds. The
    returned dict is JSON-serializable.
    """
    parsed = parse_formula(formula)
    if parsed[0] == "EF<=":
        evaluation = evaluate_formula(formula, transitions, deadline=deadline)
    else:
        if steps is not None:
            raise ValueError("steps applies only to EF<=k failure")
        evaluation = evaluate_formula(formula, transitions, deadline=deadline)
    return {
        "version": CERTIFICATE_VERSION,
        "formula": evaluation["formula"],
        "model_id": model_id,
        "system_sha256": system_sha256(transitions),
        "system": {
            "states": len(transitions.successors),
            "transitions": sum(map(len, transitions.successors)),
            "initial": int(transitions.initial),
            "goal": sorted(map(int, transitions.goal)),
            "failure": sorted(map(int, transitions.failure)),
        },
        "checker": checker_pins(),
        "evaluation": evaluation,
        "replay_valid": replay_evaluation(transitions, evaluation),
        "bounds": {"steps": parsed[2] if parsed[0] == "EF<=" else None},
        "scope": "finite_reference_model",
        "fairness": "none",
        "note": "Finite evidence only: this certificate shows the checker "
                "returned this verdict on this system and the evidence "
                "replays. It does not establish general correctness.",
    }


def emit_standard_bundle(transitions, *, steps, deadline, model_id=None):
    """Emit one certificate per standard formula (the workbench bundle)."""
    formulas = list(STANDARD_FORMULAS) + ["EF<=%d failure" % steps]
    return [emit_certificate(f, transitions, deadline=deadline, model_id=model_id)
            for f in formulas]


def certificate_sha256(certificate):
    """SHA-256 of the canonical JSON encoding of a certificate."""
    return hashlib.sha256(
        json.dumps(certificate, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def verify_certificate(certificate, transitions, *, deadline):
    """Independently verify a certificate against a supplied system.

    Recomputes the system hash, re-runs the evaluator from scratch,
    compares verdict and evidence, and replays both the recorded and
    the recomputed evidence. Returns {"agree": bool, "reasons":
    [...], "checks": {...}}. The recorded verdict is never trusted:
    a certificate whose recorded verdict differs from the
    recomputation disagrees even if its evidence replays.
    """
    reasons = []
    checks = {}

    if not isinstance(certificate, dict):
        return {"agree": False, "reasons": ["certificate is not an object"], "checks": {}}
    if certificate.get("version") != CERTIFICATE_VERSION:
        reasons.append("unsupported certificate version: %r" % (certificate.get("version"),))
    formula = certificate.get("formula")
    try:
        parsed = parse_formula(formula)
    except Exception as exc:  # noqa: BLE001 - any parse failure is a disagree
        return {"agree": False, "reasons": ["formula does not parse: %s" % exc], "checks": {}}

    # 1. System hash: the certificate must describe the supplied system.
    try:
        actual_hash = system_sha256(transitions)
    except Exception as exc:  # noqa: BLE001 - unhashable system is a disagree
        return {"agree": False, "reasons": ["system cannot be hashed: %s" % exc], "checks": {}}
    checks["system_hash"] = certificate.get("system_sha256") == actual_hash
    if not checks["system_hash"]:
        reasons.append("system hash mismatch: certificate describes a different system")

    # 2. Checker pins: the certificate is stale if the checker moved.
    try:
        actual_pins = checker_pins()
    except Exception as exc:  # noqa: BLE001 - unreadable checker files
        return {"agree": False, "reasons": ["checker pins cannot be read: %s" % exc], "checks": checks}
    recorded_pins = certificate.get("checker") or {}
    pins_match = (
        recorded_pins.get("recovery_properties_sha256") == actual_pins["recovery_properties_sha256"]
        and recorded_pins.get("formal_fragment_sha256") == actual_pins["formal_fragment_sha256"]
    )
    checks["checker_pins"] = pins_match
    if not pins_match:
        reasons.append("checker pin mismatch: the checker changed since the certificate was issued")

    # 3. Recompute the verdict from scratch and compare.
    try:
        recomputed = evaluate_formula(formula, transitions, deadline=deadline)
    except ValueError as exc:
        checks["verdict"] = False
        reasons.append("recomputation raised ValueError: %s" % exc)
        return {"agree": False, "reasons": reasons, "checks": checks}
    recorded = certificate.get("evaluation") or {}
    verdict_match = (
        recorded.get("status") == recomputed.get("status")
        and recorded.get("reason") == recomputed.get("reason")
        and recorded.get("holds") == recomputed.get("holds")
    )
    # Evidence equality: the evaluator is deterministic (sorted BFS
    # order, greedy lasso), so the recomputed witness/counterexample
    # must equal the recorded one — except the bounded check, whose
    # z3 path is not canonical across runs: compare status only.
    if parsed[0] == "EF<=":
        evidence_match = recorded.get("status") == recomputed.get("status")
    else:
        evidence_match = (
            recorded.get("witness") == recomputed.get("witness")
            and recorded.get("counterexample") == recomputed.get("counterexample")
        )
    checks["verdict"] = verdict_match and evidence_match
    if not verdict_match:
        reasons.append("verdict mismatch: recorded %r vs recomputed %r"
                       % ({k: recorded.get(k) for k in ("status", "reason", "holds")},
                          {k: recomputed.get(k) for k in ("status", "reason", "holds")}))
    if not evidence_match:
        reasons.append("evidence mismatch: recorded witness/counterexample differs from the recomputation")

    # 4. Replay the recorded evidence and the recomputed evidence.
    checks["recorded_evidence_replay"] = replay_evaluation(transitions, recorded) if recorded else False
    if not checks["recorded_evidence_replay"]:
        reasons.append("recorded evidence does not replay")
    checks["recomputed_evidence_replay"] = replay_evaluation(transitions, recomputed)
    if not checks["recomputed_evidence_replay"]:
        reasons.append("recomputed evidence does not replay")
    # 5. The certificate's own replay flag must agree with a fresh replay.
    if certificate.get("replay_valid") != checks["recorded_evidence_replay"]:
        checks["verdict"] = False
        reasons.append("certificate replay_valid flag disagrees with a fresh replay")

    agree = not reasons
    return {"agree": agree, "reasons": reasons, "checks": checks}
