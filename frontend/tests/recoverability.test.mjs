import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

// Render the real components with their shared React runtime. No server, DOM,
// inventory, or cloud connection is used by these evidence presentation checks.
const compiled = await build({
  stdin: {
    contents: `
      import { createElement } from 'react';
      import { renderToStaticMarkup } from 'react-dom/server';
      import { RecoverabilityDetail } from './src/Recoverability';
      export const renderEvidence = result => renderToStaticMarkup(createElement(RecoverabilityDetail, { analysis: { result }, contracts: [], snapshots: [], onBack: () => {} }));
      export const renderDetail = (result, props = {}) => renderToStaticMarkup(createElement(RecoverabilityDetail, { analysis: { id: 'analysis-1', result }, contracts: [], snapshots: [], onBack: () => {}, ...props }));
    `,
    resolveDir: fileURLToPath(new URL('..', import.meta.url)),
    loader: 'tsx',
  },
  bundle: true,
  platform: 'node',
  format: 'cjs',
  write: false,
  define: { 'process.env.NODE_ENV': '"production"' },
});
const directory = await mkdtemp(join(tmpdir(), 'csx-recovery-safety-ui-'));
after(() => rm(directory, { recursive: true, force: true }));
const compiledPath = join(directory, 'components.cjs');
await writeFile(compiledPath, compiled.outputFiles[0].contents);
const { renderEvidence, renderDetail } = createRequire(import.meta.url)(compiledPath);


import { execFileSync } from 'node:child_process';
const result = JSON.parse(execFileSync('./.venv/bin/python', ['-c', `
import json
from backend.tests.test_recoverability import *
print(json.dumps(verify_recoverability(load('demo-inventory.json'), make_contract(['key-x', 'key-c'], [KEY_X, KEY_C]), BOUNDS)))
`], { cwd: '..', encoding: 'utf8' }).toString());
test('actual engine output renders requirements, state count and verified witness', () => {
  const html = renderEvidence(result);
  assert.match(html, /Attack states explored/);
  assert.ok(html.includes(`<strong>${result.exploration.attack_states}</strong>`));
  assert.match(html, /Replay verified: yes/);
  assert.match(html, /Estimated killing-set cost/);
  if (result.minimum_killing_set.method === 'bounded_enumeration') {
    assert.match(html, /Bounded candidate/);
  }
  assert.match(html, /Sum of individual falsification costs/);
  assert.match(html, /Composed witness replay-verified: yes/);
  assert.match(html, /Recovery point rp-a/);
});

test('incomplete timeout evidence renders without claiming a witness', () => {
  const html = renderEvidence({ ...result, verdict: 'unknown', plans: [],
    label: 'Unknown: the check did not complete', witness: null,
    exploration: { attack_states: 0, exhausted: false },
    hardening: { status: 'unknown' }, minimum_killing_set: null,
    unknown_reasons: ['Worker time limit; no completed verification'] });
  assert.match(html, /Worker time limit/);
  assert.doesNotMatch(html, /Replay verified: yes/);
});

// B1/B2 (wave-2 group 3): the 2.0 detail previously returned before any tab
// rendered, so ?tab=jobs / ?tab=reviews were silently ignored.
const relatedJob = { id: 'job-1', kind: 'recoverability', status: 'succeeded', progress: 100, message: 'Check complete', created_at: '2026-12-05T00:00:00Z', result_id: 'analysis-1' };
const unrelatedJob = { id: 'job-2', kind: 'harden', status: 'succeeded', progress: 100, message: '', created_at: '2026-12-05T00:00:00Z', analysis_id: 'other-analysis' };

test('2.0 detail renders a jobs tab with only this analysis jobs (B1)', () => {
  const html = renderDetail(result, { initialTab: 'jobs', jobs: [relatedJob, unrelatedJob] });
  assert.match(html, /Jobs/);
  assert.ok(html.includes('job-1'));
  assert.ok(html.includes('Check complete'));
  assert.ok(!html.includes('job-2'), 'a job for another analysis must not appear');
  assert.doesNotMatch(html, /Recovery point rp-a/, 'the plans content stays behind the results tab (the metrics row above the tabs still shows the attack-state count)');
});

test('2.0 detail renders a reviews tab (B2)', () => {
  const html = renderDetail(result, { initialTab: 'reviews' });
  assert.match(html, /Evidence reviews/);
  assert.match(html, /Saved evidence reviews/);
});

test('2.0 detail defaults to results and falls back for an unknown tab', () => {
  const html = renderDetail(result, {});
  assert.match(html, /Results/);
  assert.match(html, /Attack states explored/);
  const bogus = renderDetail(result, { initialTab: 'bogus' });
  assert.match(bogus, /Attack states explored/);
  assert.doesNotMatch(bogus, /Saved evidence reviews/);
});
