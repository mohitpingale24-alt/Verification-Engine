import assert from 'node:assert/strict';
import { test } from 'node:test';
import { build } from 'esbuild';

const compiled = await build({
  entryPoints: ['src/PolicyProposals.tsx'],
  bundle: true,
  format: 'esm',
  write: false,
});
const { synthesisOutcome, synthesisCounts, rejectedByRequiredOperations, rejectionCause, witnessLabel, tieExplanation, firstAlternativeCutCount } = await import(
  `data:text/javascript;base64,${Buffer.from(compiled.outputFiles[0].text).toString('base64')}`
);

const rejectedRequired = {
  candidate: { cut_ids: ['remove-component:x@y'] },
  reason: 'stage2_rejected',
  witness: null,
  contract_verdicts: { 'contract-1': 'holds_within_bounds' },
};
const rejectedRecovery = {
  candidate: { cut_ids: ['remove-component:x@y'] },
  reason: 'stage2_rejected',
  witness: { realized_killing_set: ['key:key-x'] },
  contract_verdicts: { 'contract-1': 'violation_found' },
};

test('verified proposal names its rejected and unknown remainder', () => {
  const outcome = synthesisOutcome({
    status: 'verified', alternatives: [{}],
    rejected: [rejectedRecovery, rejectedRecovery, rejectedRecovery, rejectedRecovery],
    unknown_candidates: [], not_attempted: [],
  });
  assert.equal(outcome.label, 'Verified proposal');
  assert.equal(outcome.detail, '4 rejected');
  assert.deepEqual(synthesisCounts({
    status: 'verified', alternatives: [{}],
    rejected: [rejectedRecovery], unknown_candidates: [{}], not_attempted: [{}],
  }), { verified: 1, rejected: 1, unknown: 1, notAttempted: 1 });
});

test('clean verified proposal says every candidate held', () => {
  const outcome = synthesisOutcome({
    status: 'verified', alternatives: [{}, {}],
    rejected: [], unknown_candidates: [], not_attempted: [],
  });
  assert.equal(outcome.label, 'Verified proposal');
  assert.equal(outcome.detail, 'every re-verified candidate held');
});

test('stage 1 only is labelled not re-verified, never verified', () => {
  const outcome = synthesisOutcome({ status: 'stage1_only', alternatives: [{}] });
  assert.equal(outcome.label, 'Stage 1 only — not re-verified');
  assert.match(outcome.detail, /Stage 2 has not run/);
});

test('no verified proposal names the reason', () => {
  assert.deepEqual(
    synthesisOutcome({ status: 'no_verified_proposal', reason: 'stage2_rejected_all' }),
    { label: 'No verified proposal', detail: 'all candidates rejected in Stage 2' });
  assert.deepEqual(
    synthesisOutcome({ status: 'no_verified_proposal', reason: 'stage2_unknown_all' }),
    { label: 'No verified proposal', detail: 'Stage 2 unknown' });
  assert.deepEqual(
    synthesisOutcome({ status: 'no_verified_proposal', reason: 'unsat' }),
    { label: 'No verified proposal', detail: 'unsatisfiable' });
  assert.deepEqual(
    synthesisOutcome({ status: 'no_verified_proposal', reason: 'no_finding_closing_cut' }),
    { label: 'No verified proposal', detail: 'no finding-closing cut' });
});

test('unknown is labelled Unknown with its reason and stage', () => {
  const outcome = synthesisOutcome({
    status: 'unknown',
    reason: 'Worker time limit; no completed verification',
    stage: 'synthesis',
  });
  assert.equal(outcome.label, 'Unknown');
  assert.equal(outcome.detail, 'Worker time limit; no completed verification (stage: synthesis)');
  assert.equal(synthesisOutcome({ status: 'unknown' }).detail, 'no verdict was produced');
});

test('required-operations rejection is distinguished from recovery rejection', () => {
  assert.equal(rejectedByRequiredOperations({ rejected: [rejectedRequired] }), true);
  assert.equal(rejectedByRequiredOperations({ rejected: [rejectedRecovery] }), false);
  assert.equal(rejectedByRequiredOperations({
    rejected: [rejectedRequired, rejectedRecovery],
  }), false);
  assert.equal(rejectedByRequiredOperations({ rejected: [] }), false);
  assert.equal(rejectionCause(rejectedRequired), 'Required legitimate operations violated');
  assert.equal(rejectionCause(rejectedRecovery), 'Recovery violated');
  assert.equal(rejectionCause({ contract_verdicts: {} }), 'Rejection cause unknown');
});

test('missing witness is stated as unavailable, present witness as available', () => {
  assert.equal(witnessLabel(rejectedRequired), 'Witness unavailable');
  assert.equal(witnessLabel(rejectedRecovery), 'Witness available');
});

test('no result yet is labelled as such, never as verified', () => {
  assert.equal(synthesisOutcome(null).label, 'No result yet');
  assert.equal(synthesisOutcome(undefined).label, 'No result yet');
  assert.equal(synthesisOutcome({}).label, 'No result yet');
});

test('genuine kind-preference tie is explained in the approved wording', () => {
  const tie = {
    tied_alternative_count: 2,
    findings_closed_count: 4,
    advisories_closed_count: 4,
    cost: null,
    tie_broken_by: 'kind_preference',
  };
  assert.equal(
    tieExplanation(tie, 1),
    '2 verified alternatives tie on findings closed (4), advisories closed (4), control count (1), and unknown cost. The preferred alternative is selected by control-kind preference.'
  );
  assert.equal(
    tieExplanation(tie, 1, 'verified'),
    '2 verified alternatives tie on findings closed (4), advisories closed (4), control count (1), and unknown cost. The preferred alternative is selected by control-kind preference.'
  );
});

test('lexicographic tie names the lexicographic cut order', () => {
  const tie = {
    tied_alternative_count: 2,
    findings_closed_count: 4,
    advisories_closed_count: 4,
    cost: null,
    tie_broken_by: 'lexicographic',
  };
  assert.equal(
    tieExplanation(tie, 1),
    '2 verified alternatives tie on findings closed (4), advisories closed (4), control count (1), and unknown cost. The preferred alternative is selected by lexicographic cut order.'
  );
});

test('stage-1 tie is named as a stage-1 ranking tie, never as verified', () => {
  const tie = {
    tied_alternative_count: 2,
    findings_closed_count: 4,
    advisories_closed_count: 4,
    cost: null,
    tie_broken_by: 'kind_preference',
  };
  const text = tieExplanation(tie, 1, 'stage1');
  assert.equal(
    text,
    '2 Stage-1 ranked candidates tie on findings closed (4), advisories closed (4), control count (1), and unknown cost. The preferred candidate is selected by control-kind preference. This is a Stage-1 ranking tie; the preferred candidate is not verified and is not approved for implementation.'
  );
  assert.match(text, /Stage-1 ranking tie/);
  assert.match(text, /not verified/);
  assert.match(text, /not approved for implementation/);
  assert.doesNotMatch(text, /verified alternatives/);
});

test('known cost is shown as a lower bound, unknown cost is never zero, and absent tie shows nothing', () => {
  const tie = {
    tied_alternative_count: 3,
    findings_closed_count: 2,
    advisories_closed_count: 2,
    cost: 5,
    tie_broken_by: 'kind_preference',
  };
  assert.match(tieExplanation(tie, 1), /cost at least 5/);
  assert.doesNotMatch(tieExplanation(tie, 1), /cost 5\./);
  assert.equal(tieExplanation(null, 1), null);
  assert.equal(tieExplanation(undefined, 1), null);
  assert.equal(tieExplanation({
    tied_alternative_count: 1, findings_closed_count: 2,
    advisories_closed_count: 2, cost: null, tie_broken_by: 'kind_preference',
  }, 1), null);
});

test('first alternative cut count reads the top alternative', () => {
  assert.equal(firstAlternativeCutCount({
    alternatives: [{ cut_ids: ['a', 'b'] }, { cut_ids: ['c'] }],
  }), 2);
  assert.equal(firstAlternativeCutCount({ alternatives: [] }), 0);
  assert.equal(firstAlternativeCutCount({}), 0);
});

test('closest candidate supplies the control count when no verified alternative exists', () => {
  assert.equal(firstAlternativeCutCount({
    status: 'no_verified_proposal',
    alternatives: [],
    closest: { cut_ids: ['upgrade-component:x@y'] },
  }), 1);
  assert.equal(firstAlternativeCutCount({
    alternatives: [],
    closest: { cut_ids: ['a', 'b', 'c'] },
  }), 3);
  assert.equal(firstAlternativeCutCount({
    alternatives: [],
    closest: null,
  }), 0);
  assert.equal(firstAlternativeCutCount({
    alternatives: [{ cut_ids: ['a', 'b'] }],
    closest: { cut_ids: ['c'] },
  }), 2);
});

test('no-verified closest tie names the stage-1 population with a nonzero control count', () => {
  const tie = {
    tied_alternative_count: 3,
    findings_closed_count: 2,
    advisories_closed_count: 2,
    cost: null,
    tie_broken_by: 'kind_preference',
  };
  const result = {
    status: 'no_verified_proposal',
    alternatives: [],
    closest: { cut_ids: ['upgrade-component:x@y'] },
    tie_information: tie,
  };
  assert.equal(firstAlternativeCutCount(result), 1);
  const text = tieExplanation(tie, firstAlternativeCutCount(result), 'stage1');
  assert.match(text, /3 Stage-1 ranked candidates tie/);
  assert.match(text, /control count \(1\)/);
  assert.match(text, /unknown cost/);
  assert.match(text, /not verified and is not approved for implementation/);
});
