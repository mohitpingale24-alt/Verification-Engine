"""Extended reference models for the finite recovery checker.

Hand-built transition systems with hand-computed expected verdicts for
``backend/validation/recovery_properties.py`` (``check_recovery_properties``
and ``bounded_failure_check``). These models cover what the 42 generated
PRISM-style cases in ``property-crosscheck.json`` do not:

- boundary conditions (single-state systems, goal/failure at distance
  zero, exact-step symbolic bounds),
- cyclic transitions (self-loops, two-state cycles, cycles with a goal
  exit, cycles through a failure state),
- deadlocks (at the initial state, on several branches, goal vs
  non-goal deadlocks),
- alternative recovery plans (two independent plans, one plan blocked,
  two plans sharing one physical key),
- conflicting security/recovery requirements (a state that is both goal
  and failure, the only recovery path passing through a failure state,
  the only recovery action denied),
- incomplete evidence (transitions/labels outside the state space,
  an empty system, evidence that stops mid-graph),
- timeout / state-limit handling (past deadline, > MAX_STATES,
  > MAX_TRANSITIONS, symbolic transition limit, out-of-range bounds).

Every expected verdict below was computed by hand from the checker's
own rules (see ``p4-r2-r3-design.md`` section B for the semantics the
checker implements). The explicit checker is deterministic, so the
tests assert exact equality with ``expected``. The symbolic checker
is NOT deterministic in which witness it returns (the Z3 solver may
return any satisfying model -- the 42-case rerun produced 13 different
witness paths with identical statuses), so symbolic checks assert the
verdict status plus replay-validity of any returned path, never the
exact path.

No model here is a claim about AWS, the CloudSentinel engine, or any
real system. These are transition systems for the checker, nothing more.
"""

from dataclasses import dataclass, field
from types import SimpleNamespace


def system(successors, initial=0, goal=(), failure=()):
    """Build a transition-system namespace the checker accepts."""
    return SimpleNamespace(
        initial=initial,
        successors=tuple(tuple(s) for s in successors),
        goal=frozenset(goal),
        failure=frozenset(failure),
    )


def lasso(states, cycle_start):
    return {"states": list(states), "cycle_start": cycle_start}


def expect(reachable, possible, possible_witness, inevitable, inevitable_lasso,
           avoids, avoids_path, deadlocks):
    """Build the exact dict ``check_recovery_properties`` returns."""
    return {
        "status": "complete",
        "reachable_states": reachable,
        "possible_recovery": {"holds": possible, "witness": possible_witness},
        "inevitable_recovery": {"holds": inevitable, "counterexample": inevitable_lasso},
        "avoids_failure": {"holds": avoids, "counterexample": avoids_path},
        "non_goal_deadlocks": list(deadlocks),
    }


def unknown(reason):
    return {"status": "unknown", "reason": reason}


@dataclass(frozen=True)
class ExtendedCase:
    """One reference case.

    ``symbolic_checks`` is a tuple of dicts with keys ``steps``,
    ``expected_status`` (``counterexample`` / ``holds_within_bound`` /
    ``unknown``), ``expected_reason`` (only for ``unknown``), and
    ``deadline`` (``good`` or ``past``). ``expected_error`` is a
    substring of the ``ValueError`` the explicit checker must raise.
    ``explicit_deadline`` is ``good`` or ``past``.
    """
    id: str
    category: str
    description: str
    transitions: object
    expected: dict | None = None
    expected_error: str | None = None
    explicit_deadline: str = "good"
    symbolic_checks: tuple = field(default_factory=tuple)


def _sym(steps, status, reason=None, deadline="good"):
    return {"steps": steps, "expected_status": status,
            "expected_reason": reason, "deadline": deadline}


# ---------------------------------------------------------------------------
# Boundary conditions
# ---------------------------------------------------------------------------

BOUNDARY = (
    ExtendedCase(
        id="B1_single_state_goal",
        category="boundary",
        description="One state, which is the goal and has no successors.",
        transitions=system([() ], goal={0}),
        expected=expect(1, True, [0], True, None, True, None, []),
        symbolic_checks=(_sym(0, "holds_within_bound"),),
    ),
    ExtendedCase(
        id="B2_single_state_failure",
        category="boundary",
        description="One state, which is a failure and has no successors.",
        transitions=system([()], failure={0}),
        expected=expect(1, False, None, False, lasso([0], 0), False, [0], [0]),
        symbolic_checks=(_sym(0, "counterexample"),),
    ),
    ExtendedCase(
        id="B3_single_state_neither",
        category="boundary",
        description="One state, neither goal nor failure, no successors: a deadlock.",
        transitions=system([()]),
        expected=expect(1, False, None, False, lasso([0], 0), True, None, [0]),
        symbolic_checks=(_sym(3, "holds_within_bound"),),
    ),
    ExtendedCase(
        id="B4_goal_and_failure_one_step",
        category="boundary",
        description="Goal and failure are both one step from the initial state.",
        transitions=system([(1, 2), (), ()], goal={1}, failure={2}),
        expected=expect(3, True, [0, 1], False, lasso([0, 2], 1), False, [0, 2], [2]),
        symbolic_checks=(_sym(0, "holds_within_bound"), _sym(1, "counterexample")),
    ),
    ExtendedCase(
        id="B5_failure_at_distance_three",
        category="boundary",
        description="Linear chain 0->1->2->3 with the failure at distance three.",
        transitions=system([(1,), (2,), (3,), ()], failure={3}),
        expected=expect(4, False, None, False, lasso([0, 1, 2, 3], 3), False, [0, 1, 2, 3], [3]),
        symbolic_checks=(_sym(2, "holds_within_bound"), _sym(3, "counterexample")),
    ),
    ExtendedCase(
        id="B6a_zero_steps_initial_is_failure",
        category="boundary",
        description="Symbolic bound zero: the initial state itself is a failure.",
        transitions=system([(1,), ()], failure={0}),
        expected=expect(2, False, None, False, lasso([0, 1], 1), False, [0], [1]),
        symbolic_checks=(_sym(0, "counterexample"),),
    ),
    ExtendedCase(
        id="B6b_zero_steps_initial_is_not_failure",
        category="boundary",
        description="Symbolic bound zero: the initial state is not a failure.",
        transitions=system([(1,), ()], failure={1}),
        expected=expect(2, False, None, False, lasso([0, 1], 1), False, [0, 1], [1]),
        symbolic_checks=(_sym(0, "holds_within_bound"),),
    ),
    ExtendedCase(
        id="B7_chain_to_deadlock_no_labels",
        category="boundary",
        description="Linear chain to a deadlock with no goal and no failure anywhere.",
        transitions=system([(1,), (2,), ()]),
        expected=expect(3, False, None, False, lasso([0, 1, 2], 2), True, None, [2]),
        symbolic_checks=(_sym(5, "holds_within_bound"), _sym(32, "holds_within_bound")),
    ),
)

# ---------------------------------------------------------------------------
# Cyclic transitions
# ---------------------------------------------------------------------------

CYCLIC = (
    ExtendedCase(
        id="C1_self_loop_at_initial_with_goal_exit",
        category="cyclic",
        description="Initial state loops to itself and can also step to the goal.",
        transitions=system([(0, 1), ()], goal={1}),
        expected=expect(2, True, [0, 1], False, lasso([0], 0), True, None, []),
        symbolic_checks=(_sym(4, "holds_within_bound"),),
    ),
    ExtendedCase(
        id="C2_two_state_cycle_no_goal",
        category="cyclic",
        description="Two states ping-pong forever; no goal exists.",
        transitions=system([(1,), (0,)]),
        expected=expect(2, False, None, False, lasso([0, 1], 0), True, None, []),
        symbolic_checks=(_sym(4, "holds_within_bound"),),
    ),
    ExtendedCase(
        id="C3_cycle_with_goal_exit",
        category="cyclic",
        description="States 0 and 1 cycle; state 1 can exit to the goal.",
        transitions=system([(1,), (0, 2), (2,)], goal={2}),
        expected=expect(3, True, [0, 1, 2], False, lasso([0, 1], 0), True, None, []),
        symbolic_checks=(_sym(4, "holds_within_bound"),),
    ),
    ExtendedCase(
        id="C4_cycle_through_failure",
        category="cyclic",
        description="Cycle 1->2->1 where state 2 is a failure with successors.",
        transitions=system([(1,), (2,), (1,)], failure={2}),
        expected=expect(3, False, None, False, lasso([0, 1, 2], 1), False, [0, 1, 2], []),
        symbolic_checks=(_sym(1, "holds_within_bound"), _sym(2, "counterexample")),
    ),
    ExtendedCase(
        id="C5_goal_state_leads_to_failure",
        category="cyclic",
        description="Goal state 1 has an outgoing edge to failure state 2. "
                    "Goal is absorbing for AF but not for AG: inevitable holds "
                    "while avoids_failure does not.",
        transitions=system([(1,), (2,), ()], goal={1}, failure={2}),
        expected=expect(3, True, [0, 1], True, None, False, [0, 1, 2], [2]),
        symbolic_checks=(_sym(1, "holds_within_bound"), _sym(2, "counterexample")),
    ),
)

# ---------------------------------------------------------------------------
# Deadlocks
# ---------------------------------------------------------------------------

DEADLOCK = (
    ExtendedCase(
        id="D1_deadlock_at_initial_unreachable_rest",
        category="deadlock",
        description="Initial state is a deadlock; states 1 and 2 are unreachable.",
        transitions=system([(), (2,), (2,)]),
        expected=expect(1, False, None, False, lasso([0], 0), True, None, [0]),
        symbolic_checks=(_sym(4, "holds_within_bound"),),
    ),
    ExtendedCase(
        id="D2_two_deadlocks_on_two_branches",
        category="deadlock",
        description="Two branches each end in a different non-goal deadlock.",
        transitions=system([(1, 2), (3,), (4,), (), ()]),
        expected=expect(5, False, None, False, lasso([0, 1, 3], 2), True, None, [3, 4]),
        symbolic_checks=(_sym(4, "holds_within_bound"),),
    ),
    ExtendedCase(
        id="D3_goal_deadlock_vs_plain_deadlock",
        category="deadlock",
        description="One branch ends in a goal deadlock, the other in a plain deadlock. "
                    "Goal deadlocks are not reported as deadlocks.",
        transitions=system([(1, 2), (), ()], goal={1}),
        expected=expect(3, True, [0, 1], False, lasso([0, 2], 1), True, None, [2]),
        symbolic_checks=(_sym(4, "holds_within_bound"),),
    ),
)

# ---------------------------------------------------------------------------
# Alternative recovery plans
# ---------------------------------------------------------------------------

PLANS = (
    ExtendedCase(
        id="P1_two_independent_clean_plans",
        category="alternative-plans",
        description="Two disjoint paths, each reaching its own goal state.",
        transitions=system([(1, 2), (3,), (4,), (), ()], goal={3, 4}),
        expected=expect(5, True, [0, 1, 3], True, None, True, None, []),
        symbolic_checks=(_sym(4, "holds_within_bound"),),
    ),
    ExtendedCase(
        id="P2_one_plan_clean_one_dead_ends",
        category="alternative-plans",
        description="Plan A reaches the goal; plan B dead-ends at state 4.",
        transitions=system([(1, 2), (3,), (4,), (), ()], goal={3}),
        expected=expect(5, True, [0, 1, 3], False, lasso([0, 2, 4], 2), True, None, [4]),
        symbolic_checks=(_sym(4, "holds_within_bound"),),
    ),
    ExtendedCase(
        id="P3_shared_key_single_point_of_failure",
        category="alternative-plans",
        description="Two plans share one physical key. From either plan's "
                    "first step the attacker can disable the shared key "
                    "(state 5, a failure deadlock), defeating both plans.",
        transitions=system([(1, 2), (3, 5), (4, 5), (), (), ()], goal={3, 4}, failure={5}),
        expected=expect(6, True, [0, 1, 3], False, lasso([0, 1, 5], 2), False, [0, 1, 5], [5]),
        symbolic_checks=(_sym(1, "holds_within_bound"), _sym(2, "counterexample")),
    ),
)

# ---------------------------------------------------------------------------
# Conflicting security / recovery requirements
# ---------------------------------------------------------------------------

CONFLICT = (
    ExtendedCase(
        id="X1_state_is_both_goal_and_failure",
        category="conflicting-requirements",
        description="State 1 is labelled both goal and failure. The checker "
                    "does not enforce disjoint labels: goal wins the AF "
                    "computation, failure wins the AG computation. Model "
                    "discipline must keep the labels disjoint; see the design doc.",
        transitions=system([(1,), ()], goal={1}, failure={1}),
        expected=expect(2, True, [0, 1], True, None, False, [0, 1], []),
        symbolic_checks=(_sym(0, "holds_within_bound"), _sym(1, "counterexample")),
    ),
    ExtendedCase(
        id="X2_only_recovery_path_crosses_failure",
        category="conflicting-requirements",
        description="The only path to the goal passes through failure state 1 "
                    "(the recovery action the security constraint forbids). "
                    "Inevitable recovery holds AND failure is reachable: the "
                    "two verdicts must be read together, never alone.",
        transitions=system([(1,), (2,), (3,), ()], goal={3}, failure={1}),
        expected=expect(4, True, [0, 1, 2, 3], True, None, False, [0, 1], []),
        symbolic_checks=(_sym(0, "holds_within_bound"), _sym(1, "counterexample")),
    ),
    ExtendedCase(
        id="X3_only_recovery_action_denied",
        category="conflicting-requirements",
        description="The only recovery action is denied: the goal is "
                    "unreachable, the attempt itself is a failure, and the "
                    "system deadlocks at state 1.",
        transitions=system([(1,), (), ()], goal={2}, failure={1}),
        expected=expect(2, False, None, False, lasso([0, 1], 1), False, [0, 1], [1]),
        symbolic_checks=(_sym(0, "holds_within_bound"), _sym(1, "counterexample")),
    ),
)

# ---------------------------------------------------------------------------
# Incomplete evidence
# ---------------------------------------------------------------------------

INCOMPLETE = (
    ExtendedCase(
        id="I1_transition_outside_state_space",
        category="incomplete-evidence",
        description="A transition points at state 5 in a 2-state system.",
        transitions=system([(1,), (5,)]),
        expected=None,
        expected_error="Transition points outside the state space",
    ),
    ExtendedCase(
        id="I2_initial_state_outside_state_space",
        category="incomplete-evidence",
        description="The initial state identifier does not belong to the system.",
        transitions=system([(1,), ()], initial=3),
        expected=None,
        expected_error="Initial and labelled states must belong to the transition system",
    ),
    ExtendedCase(
        id="I3_goal_label_outside_state_space",
        category="incomplete-evidence",
        description="A goal label names a state that does not exist.",
        transitions=system([(1,), ()], goal={5}),
        expected=None,
        expected_error="Initial and labelled states must belong to the transition system",
    ),
    ExtendedCase(
        id="I4_empty_transition_system",
        category="incomplete-evidence",
        description="No states at all: the checker returns unknown, never a verdict.",
        transitions=system([]),
        expected=unknown("state limit"),
    ),
    ExtendedCase(
        id="I5_evidence_stops_mid_graph",
        category="incomplete-evidence",
        description="Collection stopped at states 2 and 3: no labels, no "
                    "successors. The checker has no unknown-state concept, "
                    "so a collection gap is represented as a non-goal "
                    "deadlock, which blocks inevitable recovery.",
        transitions=system([(1, 3), (2,), (), ()]),
        expected=expect(4, False, None, False, lasso([0, 1, 2], 2), True, None, [2, 3]),
        symbolic_checks=(_sym(4, "holds_within_bound"),),
    ),
    ExtendedCase(
        id="I6_symbolic_bound_out_of_range",
        category="incomplete-evidence",
        description="bounded_failure_check rejects steps outside 0..32.",
        transitions=system([(1,), (2,), ()]),
        expected=expect(3, False, None, False, lasso([0, 1, 2], 2), True, None, [2]),
        symbolic_checks=(_sym(32, "holds_within_bound"),),
    ),
)

# ---------------------------------------------------------------------------
# Timeout / state-limit handling
# ---------------------------------------------------------------------------

# A 4097-state chain: one more than MAX_STATES (4096).
_CHAIN_4097 = tuple((i + 1,) for i in range(4096)) + ((),)
# 200 states with 200 successors each: 40,000 transitions > MAX_TRANSITIONS (32768).
_DENSE_200 = tuple(tuple(range(200)) for _ in range(200))
# 50 states with 50 successors each: 2,500 pairs; 32 * 2,500 > 65,536 symbolic limit.
_DENSE_50 = tuple(tuple(range(50)) for _ in range(50))

LIMITS = (
    ExtendedCase(
        id="T1_deadline_already_passed_explicit",
        category="limits",
        description="The checker deadline is already past when the call starts.",
        transitions=system([(1,), (0, 2), (2,)], goal={2}),
        expected=unknown("deadline"),
        explicit_deadline="past",
        symbolic_checks=(_sym(4, "holds_within_bound"),),
    ),
    ExtendedCase(
        id="T2_more_states_than_max_states",
        category="limits",
        description="A 4,097-state chain exceeds MAX_STATES (4096).",
        transitions=system(_CHAIN_4097, goal={4096}),
        expected=unknown("state limit"),
        symbolic_checks=(_sym(2, "unknown", "state limit"),),
    ),
    ExtendedCase(
        id="T3_more_transitions_than_max_transitions",
        category="limits",
        description="200 states x 200 successors = 40,000 transitions exceeds "
                    "MAX_TRANSITIONS (32768).",
        transitions=system(_DENSE_200),
        expected=unknown("transition limit"),
        symbolic_checks=(_sym(2, "unknown", "symbolic transition limit"),),
    ),
    ExtendedCase(
        id="T4_symbolic_transition_limit_only",
        category="limits",
        description="50 states x 50 successors = 2,500 pairs: the explicit "
                    "checker completes (2,500 <= 32768) but 32 steps x 2,500 "
                    "pairs = 80,000 exceeds the symbolic limit of 65,536.",
        transitions=system(_DENSE_50),
        expected=expect(50, False, None, False, lasso([0], 0), True, None, []),
        symbolic_checks=(_sym(32, "unknown", "symbolic transition limit"),),
    ),
    ExtendedCase(
        id="T5_deadline_already_passed_symbolic",
        category="limits",
        description="The symbolic checker's deadline is already past.",
        transitions=system([(1,), (2,), (3,), ()], failure={3}),
        expected=expect(4, False, None, False, lasso([0, 1, 2, 3], 3), False, [0, 1, 2, 3], [3]),
        symbolic_checks=(_sym(2, "unknown", "deadline", deadline="past"),),
    ),
)

ALL_CASES = BOUNDARY + CYCLIC + DEADLOCK + PLANS + CONFLICT + INCOMPLETE + LIMITS


def cases_by_category():
    """Group cases by their category, preserving definition order."""
    grouped = {}
    for case in ALL_CASES:
        grouped.setdefault(case.category, []).append(case)
    return grouped
