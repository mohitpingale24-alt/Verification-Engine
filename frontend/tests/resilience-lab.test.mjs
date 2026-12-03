import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { build } from 'esbuild';
const compiled = await build({ stdin: { contents: `
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import Lab, { LabEvidence } from './src/ResilienceLab';
export const renderEvidence = bundle => renderToStaticMarkup(createElement(LabEvidence, { bundle }));
export const renderPage = readOnly => renderToStaticMarkup(createElement(Lab, { readOnly }));
`, resolveDir: fileURLToPath(new URL('..', import.meta.url)), loader:'tsx' }, bundle:true, platform:'node', format:'cjs', write:false, define:{'process.env.NODE_ENV':'"production"'} });
const directory = await mkdtemp(join(tmpdir(), 'csx-lab-ui-'));
after(() => rm(directory, {recursive:true, force:true}));
const modulePath = join(directory, 'components.cjs');
await writeFile(modulePath, compiled.outputFiles[0].contents);
const {renderEvidence, renderPage} = createRequire(import.meta.url)(modulePath);
const bundle = JSON.parse(execFileSync('./.venv/bin/python', ['-c', 'import json; from backend.app.lab.workflow import run_lab; print(json.dumps(run_lab(True)))'], {cwd:'..', encoding:'utf8'}));
test('real runtime evidence separates prediction, failure and recovered business data', () => {
 const html = renderEvidence(bundle);
 for (const text of ['Shared backup access baseline', 'Protected backup experiment', 'Observed recovery', 'Failed', 'Succeeded', 'Observed Agreement', 'backup.db', 'not authentication of execution', 'denied', 'not recovered']) assert.ok(html.includes(text), text);
});
test('launch is initially disabled with explicit unchecked disposable authorization', () => {
 const html = renderPage(false);
 assert.match(html, /disabled="">Launch exercise/);
 assert.doesNotMatch(html, /checked=""/);
 assert.match(html, /newly created disposable lab databases/);
});
test('reviewers cannot launch or upload evidence', () => {
 const html = renderPage(true);
 assert.match(html, /type="file"[^>]*disabled=""/);
 assert.match(html, /type="checkbox" disabled=""/);
});

test('interrupted run renders every missing requirement and retained events', () => {
 const partial = structuredClone(bundle);
 Object.assign(partial.report.runs[0], { outcome:'deadline_exceeded', discovery:null, prediction:null, containment:null, validation:null });
 const html = renderEvidence(partial);
 assert.match(html, /Partial exercise evidence/);
 assert.equal(html.match(/Missing evidence/g)?.length, 4);
});
