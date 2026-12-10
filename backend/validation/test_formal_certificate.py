"""Tests for formal verification certificates.

Run from the checkout root:

    python -m pytest backend/validation/test_formal_certificate.py -q

A certificate is a pure function of its inputs (no timestamps), so
the same check on the same system always yields the same
certificate. The verifier never trusts the recorded verdict: it
recomputes the system hash, re-runs the evaluator, compares verdict
and evidence, and replays both the recorded and the recomputed
evidence.
"""

import copy
import json
import re
import sys
from pathlib import Path
from time import monotonic

VALIDATION_DIR = Path(__file__).resolve().parent
sys.path[:0] = [str(VALIDATION_DIR), str(VALIDATION_DIR.parents[1])]

import pytest

from backend.validation.extended_recovery_models import ALL_CASES
from backend.validation.external_recovery_model import (
    build_transition_system, generated_scenarios,
)
from formal_certificate import (
    certificate_sha256, emit_certificate, emit_standard_bundle,
    verify_certificate,
)
from formal_fragment import evaluate_formula


class _System:
    def __init__(self, successors, initial=0, goal=frozenset(), failure=frozenset()):
        self.successors = tuple(tuple(s) for s in successors)
        self.initial = initial
        self.goal = frozenset(goal)
        self.failure = frozenset(failure)


def _good_deadline():
    return monotonic() + 30


def _all_systems():
    for scenario in generated_scenarios():
        yield scenario.id, build_transition_system(scenario)
    for case in ALL_CASES:
        # I1/I2/I3 are invalid systems: no verdict exists to certify,
        # so emit raises ValueError (tested separately below).
        if case.expected_error is None:
            yield case.id, case.transitions


# ---------------------------------------------------------------------------
# Emit + verify agree on every regression case, for every standard formula
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("case_id,system", list(_all_systems()))
@pytest.mark.parametrize("formula", ["EF goal", "AF goal", "AG not failure", "EF deadlock"])
def test_certificate_verifies_on_every_case(case_id, system, formula):
    cert = emit_certificate(formula, system, deadline=_good_deadline(), model_id=case_id)
    json.dumps(cert)  # must be JSON-serializable
    result = verify_certificate(cert, system, deadline=_good_deadline())
    assert result["agree"] is True, result["reasons"]
    assert cert["replay_valid"] is True
    assert cert["system"]["states"] == len(system.successors)


@pytest.mark.parametrize("case_id,system", list(_all_systems()))
def test_standard_bundle_verifies_on_every_case(case_id, system):
    bundle = emit_standard_bundle(system, steps=4, deadline=_good_deadline(), model_id=case_id)
    assert [c["formula"] for c in bundle] == [
        "EF goal", "AF goal", "AG not failure", "EF deadlock", "EF<=4 failure"]
    for cert in bundle:
        result = verify_certificate(cert, system, deadline=_good_deadline())
        assert result["agree"] is True, result["reasons"]


def test_certificate_is_deterministic():
    system = _System([(0, 1), (1,)], failure={1})
    first = emit_certificate("AF failure", system, deadline=_good_deadline())
    second = emit_certificate("AF failure", system, deadline=_good_deadline())
    assert first == second
    assert certificate_sha256(first) == certificate_sha256(second)


def test_unknown_certificate_verifies():
    big = _System([(i + 1,) if i < 4096 else () for i in range(4097)])
    cert = emit_certificate("EF goal", big, deadline=_good_deadline())
    assert cert["evaluation"]["status"] == "unknown"
    assert cert["evaluation"]["reason"] == "state limit"
    result = verify_certificate(cert, big, deadline=_good_deadline())
    assert result["agree"] is True, result["reasons"]


def test_invalid_system_has_no_certificate():
    for case in ALL_CASES:
        if case.expected_error is not None:
            with pytest.raises(ValueError, match=re.escape(case.expected_error)):
                emit_certificate("EF goal", case.transitions, deadline=_good_deadline())


# ---------------------------------------------------------------------------
# Tampering must disagree, and name the failing check
# ---------------------------------------------------------------------------

def _sample_cert():
    system = _System([(0, 1), (1,)], failure={1})
    cert = emit_certificate("AF failure", system, deadline=_good_deadline())
    return system, cert


def test_flipped_verdict_disagrees():
    system, cert = _sample_cert()
    tampered = copy.deepcopy(cert)
    tampered["evaluation"]["holds"] = not tampered["evaluation"]["holds"]
    result = verify_certificate(tampered, system, deadline=_good_deadline())
    assert result["agree"] is False
    assert any("verdict mismatch" in r for r in result["reasons"])


def test_corrupted_witness_disagrees():
    system = _System([(1,), (1,)], failure={1})
    cert = emit_certificate("EF failure", system, deadline=_good_deadline())
    assert cert["evaluation"]["witness"] == [0, 1]
    tampered = copy.deepcopy(cert)
    tampered["evaluation"]["witness"] = [0, 0]
    result = verify_certificate(tampered, system, deadline=_good_deadline())
    assert result["agree"] is False
    assert any("evidence mismatch" in r or "does not replay" in r for r in result["reasons"])


def test_wrong_system_disagrees():
    system, cert = _sample_cert()
    other = _System([(1,), (1,)], failure={1})
    result = verify_certificate(cert, other, deadline=_good_deadline())
    assert result["agree"] is False
    assert any("system hash mismatch" in r for r in result["reasons"])
    assert result["checks"]["system_hash"] is False


def test_stale_checker_pin_disagrees():
    system, cert = _sample_cert()
    tampered = copy.deepcopy(cert)
    tampered["checker"]["recovery_properties_sha256"] = "0" * 64
    result = verify_certificate(tampered, system, deadline=_good_deadline())
    assert result["agree"] is False
    assert any("checker pin mismatch" in r for r in result["reasons"])
    assert result["checks"]["checker_pins"] is False


def test_false_replay_flag_disagrees():
    system, cert = _sample_cert()
    tampered = copy.deepcopy(cert)
    tampered["replay_valid"] = not tampered["replay_valid"]
    result = verify_certificate(tampered, system, deadline=_good_deadline())
    assert result["agree"] is False
    assert any("replay_valid flag" in r for r in result["reasons"])


def test_wrong_version_disagrees():
    system, cert = _sample_cert()
    tampered = copy.deepcopy(cert)
    tampered["version"] = 99
    result = verify_certificate(tampered, system, deadline=_good_deadline())
    assert result["agree"] is False
    assert any("unsupported certificate version" in r for r in result["reasons"])


def test_verifier_recomputes_rather_than_trusting():
    # A certificate whose recorded verdict is false but whose evidence
    # is well-formed must still disagree: the verifier recomputes.
    system = _System([(1,), (1,)], failure={1})
    cert = emit_certificate("EF failure", system, deadline=_good_deadline())
    assert cert["evaluation"]["holds"] is True
    tampered = copy.deepcopy(cert)
    tampered["evaluation"]["holds"] = False
    tampered["evaluation"]["witness"] = None
    # The recorded evidence now "supports" the false verdict, but the
    # recomputation still disagrees on the verdict itself.
    result = verify_certificate(tampered, system, deadline=_good_deadline())
    assert result["agree"] is False
    assert any("verdict mismatch" in r for r in result["reasons"])
