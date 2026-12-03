// Gate tests — Data Sources UI (security-gate qualification, Phase 2).
// Static-assertion style like the other frontend tests: esbuild SSR render
// plus source-text checks. Written against the current DataSources.tsx
// (post-freeze G1 hardening); see the gate report for the revision note.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const compiled = await build({ stdin: { contents: `
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import DataSources, { TestResultPanel, normalizeTestResult } from './src/DataSources';
export const renderPage = () => renderToStaticMarkup(createElement(DataSources, { notify: () => {} }));
export const renderTestResult = result => renderToStaticMarkup(createElement(TestResultPanel, { result: normalizeTestResult(result), subtitle: 'gate' }));
`, resolveDir: fileURLToPath(new URL('..', import.meta.url)), loader: 'tsx' }, bundle: true, platform: 'node', format: 'cjs', write: false, define: { 'process.env.NODE_ENV': '"production"' } });
const directory = await mkdtemp(join(tmpdir(), 'csx-data-sources-gate-'));
const modulePath = join(directory, 'components.cjs');
await writeFile(modulePath, compiled.outputFiles[0].contents);
const { renderPage, renderTestResult } = createRequire(import.meta.url)(modulePath);
const source = await readFile(new URL('../src/DataSources.tsx', import.meta.url), 'utf8');

test('gate: Configure dialog fetches the fresh source on open, never the stale list copy', () => {
  assert.ok(source.includes('api<DataSource>(`/data-sources/${source.id}`'), 'fresh fetch by id on open');
  assert.ok(source.includes('}, [source.id]);'), 'fetch effect re-runs when the opened source changes');
  assert.ok(source.includes('setName(fresh.name); setSchedule(String(fresh.schedule_seconds)); setEnabled(fresh.enabled);'), 'form seeded from the fresh record');
  assert.ok(source.includes('setLoadError((e as Error).message); setLoading(false);'), 'a failed fresh fetch surfaces instead of stale values');
  assert.ok(source.includes('Loading data source'), 'loading state while fetching');
});

test('gate: detail reloads after a Configure save', () => {
  assert.ok(source.includes("onSaved={() => { closeConfigure(); setDetailVersion(v => v + 1); page.refresh(); notify('Data source updated.'); }}"), 'save bumps the detail version and refreshes the page');
});

test('gate: detail refetches its source while mounted (Observation 1 stale-render fix)', () => {
  // Triggers: window focus + hashchange + the same 5 s visible-tab
  // interval App.tsx uses for the overview refresh.
  assert.ok(source.includes("window.setInterval(refresh, 5000)"), 'detail polls on a 5 s interval while mounted');
  assert.ok(source.includes("window.addEventListener('focus', refresh)"), 'detail refetches on window focus');
  assert.ok(source.includes("window.addEventListener('hashchange', refresh)"), 'detail refetches on hash-only navigation');
  assert.ok(source.includes("if (document.visibilityState === 'visible') void loadSource(undefined, { silent: true })"), 'interval/focus/hashchange refetches are silent and skipped while the tab is hidden');
  // Silent refetches must not set `loading` (that unmounts the detail
  // into the spinner and resets tab/scroll); only the initial load does.
  assert.ok(source.includes("if (!silent) { setLoading(true); setError(''); }"), 'silent refetch leaves loading untouched');
  assert.ok(source.includes("finally { refreshingRef.current = false; if (!silent) setLoading(false); }"), 'silent refetch leaves loading untouched on completion');
  assert.ok(source.includes('const refreshingRef = useRef(false);'), 'overlapping refetches are guarded so a stale response cannot overwrite a newer one');
});

test('gate: collection-roots panel is owner-only for management', () => {
  assert.ok(source.includes('const canManage = !readOnly && isOwner;'), 'management gated on owner + writable');
  assert.ok(source.includes('Only the workspace owner can add or remove approved collection roots.'), 'non-owners see the owner-only note instead of the form');
  assert.ok(source.includes('{canManage && <button className="button small-button danger-quiet"'), 'root removal gated on canManage');
  assert.ok(source.includes("api<{ items: CollectionRoot[]; defaults: { path: string; label: string }[] }>('/collection-roots'"), 'roots still listed read-only for everyone');
});

test('gate: remove flow deletes, refreshes, notifies, and states the retention contract', () => {
  assert.ok(source.includes("await send(`/data-sources/${source.id}`, 'DELETE'); setRemoveTarget(null); page.refresh(); notify('Data source removed.');"), 'delete -> close modal -> refresh -> notify');
  assert.ok(source.includes('Removing this source deletes its collection runs, collected resources, observations, telemetry, and SBOM scans. Inventories already promoted from it and the audit trail are kept.'), 'modal states exactly what is deleted and what is kept');
});

test('gate: boundary and create errors surface in the dialog, not silently', () => {
  assert.ok(source.includes("<form onSubmit={submit} className=\"modal-body\"><ErrorBanner message={error} />"), 'add dialog renders the error banner');
  assert.ok(source.includes("catch (err) { setError((err as Error).message); } finally { setBusy(false); }"), 'failed create sets the visible error');
  assert.ok(source.includes("if (kind === 'postgres_db' && !dsn.trim()) { setError('Enter the database connection string for this source.'); return; }"), 'missing DSN is a visible form error');
});

test('gate: runs table renders a null discovered count instead of crashing (G1 surface)', () => {
  assert.ok(source.includes("render: r => formatNullableCount(r.discovered)"), 'runs Discovered column uses the null-safe formatter');
  const html = renderTestResult({ status: 'failed', latency_ms: 0, detail: 'PostgreSQL host 127.0.0.1 resolves only to non-public addresses; internal destinations are not allowed', discovered: null });
  assert.ok(html.includes('discovered: unknown'), 'null discovered renders as unknown');
  assert.ok(html.includes('Connection test') && html.includes('Failed'), 'failure status stays visible');
  assert.ok(html.includes('non-public addresses'), 'failure detail stays visible');
  assert.ok(renderPage().includes('Data Sources'), 'page still renders');
});
