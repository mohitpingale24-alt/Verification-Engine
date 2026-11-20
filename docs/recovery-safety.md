# Containment preserved by the selected recovery strategy

Implemented 17 October 2026 in engine **1.4.0**. This is an explicit finite-model
option. It does not execute cloud operations or establish provider correspondence.

## Behavior

An assessment with common recovery can choose either:

- `conservative` (default): handoff requires effective attacker-role denies or
  no supported attack both now and with every modeled repairable key Enabled,
  including keys for unused alternatives. The historical first qualifying
  handoff behavior remains unchanged.
- `strategy_specific`: handoff requires current containment. Every actual
  recovery state and effect prefix must preserve containment, including zero-delay
  effects, delayed arrivals, waits and terminal validation. The solver may use a
  safe backup while leaving a dangerous unused key disabled. If recovery from
  current quiescence fails, the solver can continue searching containment actions
  such as denying the attacker before attempting recovery again.

The same action is chosen for all worlds compatible with the observation. One
unsafe possible effect defeats that candidate; it cannot disappear while another
safe branch is retained. Unknown authority, unknown physical key state, missing
required timing or exhausted search cannot prove a win. Effective denial of all
held attacker roles can establish absence of their requests; trusted/restore
role compromise remains unknown even then. An acquired role is not erased by
denying the original role. The invariant is independent of attack budget.

Example: backup A uses an Enabled safe key. Backup B uses a Disabled key that
the attacker could disable again if enabled. With no response-deny permission,
the default rejects the all-key condition. The explicit alternative can restore
A without touching B's key. If A itself needs the dangerous key enabled, the
new mode rejects that repair unless further containment makes it safe. A
PendingDeletion-to-Disabled cancellation is checked separately: it can reopen
ScheduleKeyDeletion before any later enable.

## API and evidence

Set `bounds.containment_timing.recovery_containment` to `strategy_specific` and
supply `recovery`. An unsupported selector or `strategy_specific` without a recovery
workflow fails validation. Omission keeps the default and preserves existing
serialized profiles; explicitly supplied choices are frozen in jobs, saved
assessments and exports. The dashboard exposes the choice beside common recovery
and displays the returned criterion and scope.

Explicit selections export `handoff_durability.mode`,
`checks_all_repairable_keys`, `recovery_prefix_containment_checked` and the
recorded criterion/scope. `recovery_workflow.containment_safety` records the
rule and counts of checks, rejected unsafe effects and unknown checks. Counts
include explored rejected alternatives, not only the selected winning policy.
The prefix-checked flag is false if no such check ran; it alone does not prove
complete synthesis. The separate model result, completion flags and export
truncation metadata retain their meaning. Live AWS verification and automatic
execution flags stay false.

## Independent finite experiment

```sh
.venv/bin/python scripts/validate_recovery_closure.py
.venv/bin/python -m pytest backend/tests/test_recovery_closure_validation.py \
  backend/tests/test_recovery_closure_edges.py \
  backend/tests/test_recovery_closure_application.py -q
cd frontend
node --test tests/*.test.mjs
npm run build
```

[The retained report](../artifacts/validation/recovery-closure-20261017.json)
contains 78 inputs across eight families. Four are unsupported source refusals,
reported separately. The 74 supported inputs yield 148 production comparisons
across the two objectives: all labels and conditional flags agree. There are
234 matching hand-derived reference comparisons across three objective variants.
The third variant checks only current attacks at handoff and is an intentionally
unsafe reference ablation; it is unavailable in production.

Thirteen deliberately constructed cases admit a safe strategy rejected by the
conservative rule. All 13 win through an immediate tick-zero recovery handoff,
so these cases isolate the effect of avoiding hypothetical unused-key repair.
Eighteen unsafe positives from the current-only ablation are rejected. These
counts describe a generated distinguishing matrix, not prevalence in real cloud
accounts, population error rates or an originality proof. Identical physical,
policy, timing and budget inputs are used; only the explicit objective changes.
The conservative implementation commits to its first qualifying handoff while
the alternative can search further containment, so general comparisons also
include that operational difference. No general dominance theorem is claimed.

The numeric reference extends the earlier independent joint graph, policy
matcher and structural validator. Its new prefix invariant and recovery-entry
choice are independently encoded, but the inherited graph is shared. It is not
a wholly separate solver implementation. Source/input/report hashes, original
inputs, hand obligations, refusal reasons and complete application timed results
are retained. The fragment has distinct-key alternatives, one attacker and an
optional legitimate recovery helper; shared keys, acquired attacker roles and
policy/trust/boundary mutation are outside this reference extension. Separate
production regressions check additional authority and hidden-state edges.

## Scope and remaining work

The recovery fragment changes modeled key states, available legitimate
credentials, jobs and validation outcomes. It keeps role policies, trust,
boundaries, attacker sessions, backup/vault policy and request context fixed.
Time-dependent IAM request context is not advanced with ticks. There are no
initial in-flight attacker requests, external writers, unmodeled service timers,
credential renewal, retries or concurrent restore jobs. Complete held-session
coverage and supplied timing/outcome assumptions are required. New attacker
operations are omitted after handoff because the checked predicate excludes
every executable operation in the finite supported library at every admitted
prefix, not because the attacker is assumed cooperative.

The policy graph still has disclosed export limits. A complete independently
checkable strategy certificate, broader mutation/uncertainty coverage, formal
implementation refinement, actual provider/restore evidence and production
capacity qualification remain pending. See [composition obligations](joint-composition.md),
[research direction](research-gap.md) and [workflow](../workflow.md).
