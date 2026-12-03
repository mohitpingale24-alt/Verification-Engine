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
const { renderEvidence } = createRequire(import.meta.url)(compiledPath);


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
  assert.match(html, /not a minimum executable attack cost/);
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
