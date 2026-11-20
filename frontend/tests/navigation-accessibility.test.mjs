import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { build } from 'esbuild';

const compiled = await build({ stdin: { contents: `
  import { WorkspaceSkipLink } from './src/App';
  export const skipLink = WorkspaceSkipLink;
`, resolveDir: process.cwd(), loader: 'tsx' }, bundle: true, platform: 'node', format: 'cjs', write: false });
const directory = await mkdtemp(join(tmpdir(), 'csx-navigation-'));
after(() => rm(directory, { recursive: true, force: true }));
const compiledPath = join(directory, 'navigation.cjs');
await writeFile(compiledPath, compiled.outputFiles[0].contents);
const { skipLink } = createRequire(import.meta.url)(compiledPath);

test('skip navigation focuses the workspace and prevents hash-router navigation', () => {
  const previousDocument = globalThis.document;
  const focused = [];
  globalThis.document = { getElementById: id => id === 'workspace-content' ? { focus: () => focused.push(id) } : null };
  try {
    const link = skipLink();
    let prevented = false;
    let route = '#/assessments/saved-assessment';
    link.props.onClick({ preventDefault: () => { prevented = true; } });
    // A browser applies the anchor fragment only when its default was not cancelled.
    if (!prevented) route = link.props.href;
    assert.equal(route, '#/assessments/saved-assessment');
    assert.deepEqual(focused, ['workspace-content']);
  } finally { globalThis.document = previousDocument; }
});

test('skip navigation does not navigate away when its target is temporarily unavailable', () => {
  const previousDocument = globalThis.document;
  globalThis.document = { getElementById: () => null };
  try {
    let prevented = false;
    assert.doesNotThrow(() => skipLink().props.onClick({ preventDefault: () => { prevented = true; } }));
    assert.equal(prevented, true);
  } finally { globalThis.document = previousDocument; }
});
