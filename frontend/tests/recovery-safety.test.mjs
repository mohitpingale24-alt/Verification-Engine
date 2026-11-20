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
      import { RecoverySafetySelect, TimedContainmentEvidence } from './src/Assessments';
      export const renderSelect = value => renderToStaticMarkup(createElement(RecoverySafetySelect, { value, choices: ['conservative', 'strategy_specific'], onChange: () => {} }));
      export const renderEvidence = result => renderToStaticMarkup(createElement(TimedContainmentEvidence, { result, analysisId: 'presentation-check' }));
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
const { renderSelect, renderEvidence } = createRequire(import.meta.url)(compiledPath);

test('the safety choice explains the selected scope without supplying timing assumptions', () => {
  const conservative = renderSelect('conservative');
  assert.match(conservative, /value="conservative" selected=""/);
  assert.match(conservative, /including keys for unused backup alternatives/);
  const specific = renderSelect('strategy_specific');
  assert.match(specific, /value="strategy_specific" selected=""/);
  assert.match(specific, /Unused backup keys remain in their actual modeled state/);
  assert.doesNotMatch(specific, /Require containment to hold even if every modeled repairable key becomes enabled/);
});

test('strategy-specific evidence displays the returned safety criterion, scope, and counters', () => {
  const html = renderEvidence({
    status: 'conditional_on_profile',
    handoff_durability: {
      enabled: true, mode: 'strategy_specific',
      criterion: 'Criterion returned by this saved assessment',
      scope: 'Scope returned by this saved assessment',
      checks_all_repairable_keys: false,
      recovery_prefix_containment_checked: true,
    },
    profile: { recovery: { deadline_ticks: 9, sessions_valid_through_tick: 9 } },
    recovery_workflow: { containment_safety: {
      mode: 'strategy_specific', enabled: true, criterion: 'Recorded prefix rule',
      evaluated_checks: 17, rejected_effects: 3, unknown_checks: 2,
    } },
  });
  assert.match(html, /Criterion returned by this saved assessment/);
  assert.match(html, /Scope returned by this saved assessment/);
  assert.match(html, /Checks All Repairable Keys<\/dt><dd><span>No<\/span>/);
  assert.match(html, /Recovery Prefix Containment Checked<\/dt><dd><span>Yes<\/span>/);
  assert.match(html, /Evaluated Checks<\/dt><dd><span>17<\/span>/);
  assert.match(html, /Rejected Effects<\/dt><dd><span>3<\/span>/);
  assert.match(html, /Unknown Checks<\/dt><dd><span>2<\/span>/);
  assert.doesNotMatch(html, /Before recovery, the model checks that repairing any listed key/);
});

test('older saved evidence keeps its recorded criterion without inventing a new mode', () => {
  const html = renderEvidence({
    status: 'unknown',
    handoff_durability: { enabled: true, criterion: 'Legacy recorded criterion', scope: 'Legacy recorded scope' },
  });
  assert.match(html, /Legacy recorded criterion/);
  assert.match(html, /Legacy recorded scope/);
  assert.doesNotMatch(html, /Strategy Specific/);
});
