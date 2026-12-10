"""Hard-bound Mechanism 5 tests: the ``hard_bound`` flag on
``_minimum_cost_killing_set`` (and threaded through
``verify_recoverability`` / ``harden_recoverability``).

THESE TESTS WILL FAIL UNTIL THE FLAG EXISTS -- that is expected.
They are written against the plan in
``hard-bound-implementation-plan.md`` section 1, not against the
current code. Do not "fix" them by weakening the assertions; implement
the flag.

Hard instance: the seeded family from ``o2p2_measure_timeout.py``
(seed 20261207; 100 atoms, 200 clauses of size 4-6, costs 1-10).
Control deadline +30 s -> ``z3_optimal``, cost 97, ~15.3 s.
The soft path on a 50 ms deadline usually trips in ~52 ms but
sometimes takes 9-15 s (once 300 s) -- the tail overshoot is inside
``check()``. The hard-bound call must be ~ms: the solver is never
invoked, so the return time is bounded by construction.

Run from the repo root with the backend on PYTHONPATH, e.g.:
    PYTHONPATH=. python -m pytest backend/tests/test_hard_bound_m5.py -v
Expected runtime ~25 s (the control run dominates).
"""

import random
import time

import pytest

from backend.app.engine import recoverability as rec
from backend.app.engine.recoverability import (
    _minimal_hitting_sets,
    _minimum_cost_killing_set,
    harden_recoverability,
    verify_recoverability,
)
from backend.tests.test_engine import BOUNDS, configuration


def hard_family(seed=20261207, n_atoms=100, n_clauses=200):
    rng = random.Random(seed)
    atoms = [f"a{i:03d}" for i in range(n_atoms)]
    costs = {a: rng.randint(1, 10) for a in atoms}
    family = []
    for _ in range(n_clauses):
        k = rng.randint(4, 6)
        family.append(set(rng.sample(atoms, k)))
    return family, costs


def hits_every_clause(hitting_set, family):
    return all(hitting_set & clause for clause in family)


def violation_configuration():
    """Attacker can delete the recovery point and the vault lock,
    and the lock is not yet in effect -- a real, replay-verified
    violation (test_engine.py:112-123)."""
    snapshot, contract = configuration(
        ["backup:DeleteRecoveryPoint",
         "backup:DeleteBackupVaultLockConfiguration"],
        lock_date="2026-10-20T00:00:00Z")
    return snapshot, contract


@pytest.fixture(scope="module")
def hard_instance():
    family, costs = hard_family()
    candidates = _minimal_hitting_sets(family, deadline=time.monotonic() + 30)
    assert candidates, "no candidates enumerated"
    assert all(hits_every_clause(c, family) for c in candidates)
    return family, costs, candidates


def test_hard_bound_returns_fallback_within_grace(hard_instance):
    """M5 core: hard_bound=True returns the existing fallback at once,
    inside the deadline plus a small grace -- on the instance where
    the soft path sometimes takes seconds."""
    family, costs, candidates = hard_instance
    t0 = time.monotonic()
    result, method = _minimum_cost_killing_set(
        family, costs, candidates,
        deadline=time.monotonic() + 0.05, hard_bound=True)
    dt = time.monotonic() - t0
    assert method == "bounded_enumeration", method
    assert hits_every_clause(result, family)
    assert sum(costs[a] for a in result) >= 97, "fallback cheaper than the optimum?!"
    assert dt < 0.5, f"hard-bound call took {dt:.3f}s -- the solver was invoked"


def test_hard_bound_never_invokes_the_solver(hard_instance, monkeypatch):
    """Proof the solver is skipped, not merely fast: with z3.Optimize
    rigged to raise, the hard-bound call must still return the
    fallback."""
    family, costs, candidates = hard_instance

    class _ExplodingOptimize:
        def __init__(self, *args, **kwargs):
            raise AssertionError("solver invoked under hard_bound=True")

    monkeypatch.setattr(rec.z3, "Optimize", _ExplodingOptimize)
    result, method = _minimum_cost_killing_set(
        family, costs, candidates,
        deadline=time.monotonic() + 0.05, hard_bound=True)
    assert method == "bounded_enumeration", method
    assert hits_every_clause(result, family)


def test_soft_path_unchanged(hard_instance):
    """Pin the behaviour M5 must not change: generous deadline proves
    the optimum; a 50 ms deadline trips the soft guard to the
    fallback. Wall time is NOT asserted for the forced run -- the
    soft tail overshoots (that is the defect M5 exists to route
    around). Slow (~20 s); the control run dominates. The control
    deadline is +120 s, not +30 s: the solver normally finishes in
    ~15 s, but under load it can exceed a 30 s deadline and return
    the fallback instead of z3_optimal -- a timing flake, not a
    behaviour change (Addendum 380a). The wider deadline is
    headroom only; the solver still returns when it finishes, so
    the passing runtime is unchanged."""
    family, costs, candidates = hard_instance
    best, method = _minimum_cost_killing_set(
        family, costs, candidates, deadline=time.monotonic() + 120)
    assert method == "z3_optimal", method
    assert sum(costs[a] for a in best) == 97
    assert hits_every_clause(best, family)
    result, method = _minimum_cost_killing_set(
        family, costs, candidates, deadline=time.monotonic() + 0.05)
    assert method == "bounded_enumeration", method
    assert hits_every_clause(result, family)
    assert sum(costs[a] for a in result) >= 97


def test_verdict_identical_with_hard_bound():
    """The flag can only change the advisory minimum_block, never the
    verdict: holds and violation fixtures must agree between
    hard_bound=True and False, and the violation fixture must still
    carry a composed witness. A holds fixture has no falsifiable
    atoms, so it has no killing sets at all (minimum_killing_set
    None under both settings -- verified on the stale and fresh
    trees alike); the flag then changes nothing, which is itself
    the identity property. The violation fixture exercises the
    flag: its block must be present with method
    bounded_enumeration."""
    snapshot, contract = configuration()
    for label, snap, cont in [
            ("holds fixture", snapshot, contract),
            ("violation fixture", *violation_configuration())]:
        forced = verify_recoverability(
            snap, cont, {**BOUNDS, "timeout_seconds": 10}, hard_bound=True)
        control = verify_recoverability(
            snap, cont, {**BOUNDS, "timeout_seconds": 10}, hard_bound=False)
        assert forced["verdict"] == control["verdict"], (
            f"{label}: hard_bound verdict {forced['verdict']} != "
            f"control {control['verdict']}")
        assert (forced["minimum_killing_set"] is None) == (
            control["minimum_killing_set"] is None), (
            f"{label}: hard_bound changed whether a killing set exists")
        if forced["minimum_killing_set"] is not None:
            assert forced["minimum_killing_set"]["method"] == "bounded_enumeration", (
                f"{label}: hard_bound minimum_block method "
                f"{forced['minimum_killing_set']['method']}")
        if label == "violation fixture":
            assert forced["minimum_killing_set"] is not None, (
                "violation fixture produced no killing sets -- "
                "it cannot exercise the flag")
            assert forced["witness"] is not None, "violation lost its witness"
            assert control["witness"] is not None


def test_harden_threads_hard_bound():
    """harden_recoverability(..., hard_bound=True) must pass the flag
    to both internal verify_recoverability calls (baseline + CEGIS
    re-verification): the baseline's minimum_block is the fallback,
    and the baseline verdict is still violation_found.

    The controls are restricted to the key-protection control, which
    cannot close this violation: with the default controls a
    vault-lock candidate verifies and harden returns the hardened
    result (verdict holds_within_bounds, no minimum block), so the
    baseline is only observable when no candidate verifies. The
    CEGIS loop still runs its re-verifications (both violation_found
    here), so the re-verify path executes under the flag too."""
    from backend.app.engine.hardening import candidate_controls

    snapshot, contract = violation_configuration()
    key_control = next(
        c["id"] for c in candidate_controls(snapshot, contract)
        if c["id"].startswith("protect-key:"))
    result = harden_recoverability(
        snapshot, contract, {**BOUNDS, "timeout_seconds": 10},
        controls=[key_control], hard_bound=True)
    assert result["verdict"] == "violation_found", result["verdict"]
    assert result["minimum_killing_set"] is not None, (
        "violation fixture produced no killing sets")
    assert result["minimum_killing_set"]["method"] == "bounded_enumeration", (
        result["minimum_killing_set"]["method"])
    assert result["hardening"]["status"] in {
        "verified_candidate", "no_feasible_candidate", "unknown",
        "not_applicable"}, result["hardening"]
    assert result["hardening"]["baseline_verdict"] == "violation_found"
    assert result["hardening"]["iterations"], "CEGIS loop never re-verified"
    assert all(entry["verification"] == "violation_found"
               for entry in result["hardening"]["iterations"]), (
        "a CEGIS re-verification did not run under the flag")


def test_past_deadline_with_hard_bound(hard_instance):
    """A past deadline plus hard_bound=True returns the fallback at
    once, as the past-deadline path does today."""
    family, costs, candidates = hard_instance
    t0 = time.monotonic()
    result, method = _minimum_cost_killing_set(
        family, costs, candidates,
        deadline=time.monotonic() - 1, hard_bound=True)
    dt = time.monotonic() - t0
    assert method == "bounded_enumeration"
    assert hits_every_clause(result, family)
    assert dt < 0.5, f"past-deadline hard-bound call took {dt:.3f}s"
