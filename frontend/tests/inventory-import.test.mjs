import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { build } from 'esbuild';

const compiled = await build({stdin: {contents: `
  export * from './src/InventoryImport';
  import { ImportValidationResult } from './src/InventoryImport';
  import { createElement } from 'react';
  import { renderToStaticMarkup } from 'react-dom/server';
  export const renderResult = report => renderToStaticMarkup(createElement(ImportValidationResult, {report}));
`, resolveDir: process.cwd(), loader: 'tsx'}, bundle: true, platform: 'node', format: 'cjs', write: false});
const directory = await mkdtemp(join(tmpdir(), 'csx-import-ui-'));
after(() => rm(directory, {recursive: true, force: true}));
const compiledPath = join(directory, 'import.cjs');
await writeFile(compiledPath, compiled.outputFiles[0].contents);
const { inventoryImportReducer: reduce, canImportDraft: canSave, initialImportDraft: empty,
  parseInventoryImport: parse, checkedImportValidation: checked, renderResult } = createRequire(import.meta.url)(compiledPath);
const good = {valid: true, errors: [], error_count: 0, summary: {resources: 0, principals: 0, relationships: 0, gaps: 0}, scope: 'Checks structure only.'};
function accepted() {
  const draft = reduce(empty, {type: 'edit', name: 'Input', source: '{}'});
  return reduce(draft, {type: 'checked', revision: draft.revision, report: checked(good)});
}

test('an edited or reverted draft requires a fresh check and rejects late results', () => {
  const original = accepted();
  assert.equal(canSave(original), true);
  const edited = reduce(original, {type: 'edit', source: '{"changed":true}'});
  assert.ok(!canSave(edited));
  const reverted = reduce(edited, {type: 'edit', source: '{}'});
  assert.ok(!canSave(reverted));
  for (const event of [{type: 'checked', report: good}, {type: 'error', message: 'old failure'}, {type: 'checking'}]) {
    assert.equal(reduce(reverted, {...event, revision: original.revision}), reverted);
  }
  assert.equal(canSave(reduce(reverted, {type: 'checked', revision: reverted.revision, report: good})), true);
});

test('name changes, new checks and request errors withdraw save permission', () => {
  const original = accepted();
  assert.ok(!canSave(reduce(original, {type: 'edit', name: 'Changed'})));
  assert.ok(!canSave(reduce(original, {type: 'checking', revision: original.revision})));
  assert.ok(!canSave(reduce(original, {type: 'error', revision: original.revision, message: 'Unavailable'})));
});

test('parser accepts a raw document or export wrapper without inventing evidence', () => {
  assert.deepEqual(parse(' Input ', '{"account_id":"declared"}'), {name: 'Input', payload: {account_id: 'declared'}});
  assert.deepEqual(parse('Input', '{"payload":{"resources":[]},"id":"saved"}'), {name:'Input',payload:{resources:[]}});
  for (const text of ['{', 'null', '[]', '7', '"text"']) assert.throws(() => parse('Input', text));
  assert.deepEqual(parse('Input', '{"payload":null}'), {name:'Input',payload:null});
});

test('malformed server reports cannot authorize saving', () => {
  for (const value of [null, {}, {...good, valid:'yes'}, {...good, scope:''}, {...good, errors:[{}]},
    {...good, error_count:1}, {...good, summary:null}, {...good, summary:{...good.summary,resources:-1}},
    {...good, summary:{...good.summary,gaps:0.5}}, {...good, valid:false},
    {valid:false,errors:[],error_count:0,summary:null,scope:'Shape'}]) assert.throws(() => checked(value));
  assert.deepEqual(checked(good), good);
});

test('diagnostics retain field paths and disclose truncation safely', () => {
  const invalid = checked({valid:false,errors:[{path:'payload.resources.0.type',message:'Unsupported <script>value</script>',code:'literal_error'}],error_count:103,summary:null,scope:'Structure only; no provider verification.'});
  const html = renderResult(invalid);
  assert.match(html, /payload.resources.0.type/);
  assert.match(html, /Showing 1 of 103 issues/);
  assert.match(html, /&lt;script&gt;/);
  assert.doesNotMatch(html, /<script>/);
  assert.match(html, /Structure only; no provider verification/);
});

test('valid empty structure does not imply recovery success and remains unsaved', () => {
  const html = renderResult(checked(good));
  assert.match(html, /Inventory structure accepted/);
  assert.match(html, /Nothing has been saved yet/);
  assert.match(html, /Checks structure only/);
  assert.doesNotMatch(html, /Recovery verified|AWS verified/);
});
