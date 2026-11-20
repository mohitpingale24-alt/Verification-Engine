import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
const source = await readFile(new URL('../src/api.ts', import.meta.url), 'utf8');
const compiled = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ES2022, target: ts.ScriptTarget.ES2022 } }).outputText;
const { collection } = await import(`data:text/javascript;base64,${Buffer.from(compiled).toString('base64')}`);

test('loads beyond a page, carries filters and deduplicates repeated records', async () => {
  const calls = [];
  globalThis.fetch = async url => {
    calls.push(String(url));
    const next = new URL(String(url), 'http://local').searchParams.has('cursor');
    return Response.json(next
      ? { items: [{ id: 'b' }, { id: 'c' }], has_more: false, next_cursor: null }
      : { items: [{ id: 'a' }, { id: 'b' }], has_more: true, next_cursor: 'next==' });
  };
  assert.deepEqual((await collection('/inventories?limit=2')).items.map(x => x.id), ['a', 'b', 'c']);
  assert.equal(calls.length, 2);
  assert.equal(new URL(calls[1], 'http://local').searchParams.get('cursor'), 'next==');
  assert.equal(new URL(calls[1], 'http://local').searchParams.get('limit'), '2');
});

test('a later page failure never publishes a partial successful list', async () => {
  let calls = 0;
  globalThis.fetch = async () => ++calls === 1
    ? Response.json({ items: [{ id: 'a' }], has_more: true, next_cursor: 'next' })
    : Response.json({ detail: 'Page failed' }, { status: 500 });
  await assert.rejects(collection('/jobs'), /Page failed/);
});

test('repeated cursors and missing pagination metadata fail explicitly', async () => {
  globalThis.fetch = async () => Response.json({ items: [], has_more: true, next_cursor: 'same' });
  await assert.rejects(collection('/contracts'), /pagination/);
  globalThis.fetch = async () => Response.json({ items: [] });
  await assert.rejects(collection('/analyses'), /pagination/);
});
