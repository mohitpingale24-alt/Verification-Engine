import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { mkdtemp, rm, writeFile, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
const compiled = await build({ stdin: { contents: `
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import DataSources, { LiveEnvironmentCard, SbomScanDetail } from './src/DataSources';
export const renderPage = () => renderToStaticMarkup(createElement(DataSources, { notify: () => {} }));
export const renderLiveEnv = env => renderToStaticMarkup(createElement(LiveEnvironmentCard, { env, busy: false, onStart: () => {}, onStop: () => {} }));
export const renderScan = scan => renderToStaticMarkup(createElement(SbomScanDetail, { scan }));
`, resolveDir: fileURLToPath(new URL('..', import.meta.url)), loader:'tsx' }, bundle:true, platform:'node', format:'cjs', write:false, define:{'process.env.NODE_ENV':'"production"'} });
const directory = await mkdtemp(join(tmpdir(), 'csx-data-sources-ui-'));
after(() => rm(directory, {recursive:true, force:true}));
const modulePath = join(directory, 'components.cjs');
await writeFile(modulePath, compiled.outputFiles[0].contents);
const {renderPage, renderLiveEnv, renderScan} = createRequire(import.meta.url)(modulePath);
const source = await readFile(new URL('../src/DataSources.tsx', import.meta.url), 'utf8');
const appSource = await readFile(new URL('../src/App.tsx', import.meta.url), 'utf8');
const typesSource = await readFile(new URL('../src/types.ts', import.meta.url), 'utf8');

test('page renders with live environment, add action, and no metrics before any data loads', () => {
  const html = renderPage();
  for (const text of ['Data Sources', 'Add data source', 'Live environment', 'Loading live environment']) assert.ok(html.includes(text), text);
  assert.doesNotMatch(html, /ds-stat-value/);
});

test('live environment counts come from the fetched environment, never from literals', () => {
  const html = renderLiveEnv({ id: 'live-1', status: 'running', started_at: '2026-11-29T10:00:00Z', stopped_at: null, transaction_count: 3, order_count: 5, payment_count: 7, auth_event_count: 9, last_tick_at: '2026-11-29T10:05:00Z', health: { status: 'healthy', last_check: '2026-11-29T10:05:00Z' }, db_path: null, log_path: null });
  for (const [name, value] of [['Transactions', '3'], ['Orders', '5'], ['Payments', '7'], ['Auth events', '9']]) {
    assert.ok(html.includes(name), name);
    assert.match(html, new RegExp(`<strong class="ds-stat-value">${value}</strong>`), `${name} renders ${value}`);
  }
  assert.doesNotMatch(source, /transaction_count: [0-9]/);
  assert.doesNotMatch(source, /order_count: [0-9]/);
});

test('page defines the Add, Test, Sync, Configure and Remove actions against the real endpoints', () => {
  for (const text of ['Add data source', 'Test', 'Sync', 'Configure', 'Remove']) assert.ok(source.includes(text), text);
  for (const endpoint of ['/data-sources', '/live-environment', '/sbom-scans', '/telemetry']) assert.ok(source.includes(endpoint), endpoint);
  assert.ok(source.includes('`/live-environment/${action}`'), 'start/stop endpoint template');
  assert.ok(source.includes("setLive('start')") && source.includes("setLive('stop')"), 'start and stop actions');
  assert.ok(source.includes("`/data-sources/${"), 'per-source routes');
  assert.ok(source.includes('/test'), 'test endpoint');
  assert.ok(source.includes('/sync'), 'sync endpoint');
  assert.ok(source.includes("'/data-sources', 'POST'"), 'create posts to /data-sources');
  assert.ok(source.includes("'/sbom-scans', 'POST'"), 'scan posts to /sbom-scans');
  assert.ok(source.includes('Discovery is read-only. Credentials are stored encrypted and never displayed.'), 'read-only note');
});

test('empty lists render EmptyState with an action, and kinds carry their labels', () => {
  for (const text of ['No data sources yet', 'No collection runs yet', 'No resources collected', 'No telemetry for this source', 'No SBOM scans yet']) assert.ok(source.includes(text), text);
  assert.ok(source.includes('EmptyState'), 'EmptyState used');
  for (const label of ['Local directory', 'Git repository', 'SQLite database', 'PostgreSQL database', 'Container environment', 'Application logs', 'Release artifacts', 'Backup repository', 'SBOM import', 'Cloud inventory import', 'Vulnerability intelligence']) assert.ok(source.includes(label), label);
  assert.ok(source.includes('No data sources yet — Add a data source') || source.includes('No data sources yet'), 'empty sources copy');
});

test('stale or unknown SBOM scans warn explicitly and findings render from the scan', () => {
  const scan = { id: 'scan-1', source_id: 'src-1', target: '/app', tool: 'syft', tool_version: '1.0', status: 'unknown', component_count: 2, finding_count: 1, advisory_fetched_at: null, advisory_stale: true, sbom_sha256: null, created_at: '2026-11-29T10:00:00Z', findings: [{ advisory_id: 'GHSA-0000-0000', component_name: 'lodash', component_version: '4.17.20', severity: 'high', fixed_version: '4.17.21', summary: 'Prototype pollution in lodash.' }] };
  const html = renderScan(scan);
  assert.ok(html.includes('Advisory data unavailable or stale — findings are not reported as clean.'), 'stale banner');
  for (const text of ['GHSA-0000-0000', 'lodash', '4.17.20', '4.17.21', 'Prototype pollution']) assert.ok(html.includes(text), text);
});

test('App wires the data-sources route, nav item, and overview counts', () => {
  assert.ok(appSource.includes("key: 'data-sources', name: 'Data Sources'"), 'nav item');
  assert.ok(appSource.includes("route.page === 'data-sources'"), 'route render');
  assert.ok(appSource.includes('<DataSources'), 'DataSources rendered');
  assert.ok(appSource.includes("readOnly={user?.role === 'reviewer'}"), 'reviewer read-only');
  for (const count of ['data_sources', 'telemetry_events', 'sbom_findings', 'live_transactions']) assert.ok(appSource.includes(`counts.${count}`), count);
});

test('types match the frozen contract', () => {
  for (const name of ['DataSource', 'CollectionRun', 'CollectedResource', 'TelemetryEvent', 'SbomScan', 'SbomFinding', 'LiveEnvironment']) assert.ok(typesSource.includes(`interface ${name}`), name);
  assert.ok(typesSource.includes("status: 'ok' | 'error' | 'unsupported' | 'never_synced' | 'paused'"), 'source status union');
  assert.ok(typesSource.includes("last_change: 'new' | 'changed' | 'unchanged' | 'removed'"), 'resource change union');
});

test('configure dialog loads fresh state on open, never the stale prop', () => {
  assert.ok(source.includes('`/data-sources/${source.id}`'), 'dialog re-fetches the source on mount');
  assert.ok(source.includes('Loading data source'), 'spinner until the fresh state arrives');
  assert.ok(source.includes('loadError'), 'fetch failure is shown instead of a stale form');
  for (const stale of ['useState(source.name)', 'useState(source.enabled)', 'useState(String(source.schedule_seconds))']) assert.ok(!source.includes(stale), `no stale init ${stale}`);
  assert.ok(source.includes("'/data-sources/${source.id}', 'PUT'") || source.includes('`/data-sources/${source.id}`, \'PUT\''), 'save still PUTs name/schedule/enabled');
});

test('detail view remounts after a configure save', () => {
  assert.ok(source.includes('detailVersion'), 'detail version state');
  assert.ok(source.includes('key={`${id}-${detailVersion}`}'), 'detail remounts on save');
  assert.ok(source.includes('setDetailVersion(v => v + 1)'), 'save bumps the detail version');
});

test('remove modal states the transactional delete honestly', () => {
  assert.ok(source.includes('Removing this source deletes its collection runs, collected resources, observations, telemetry, and SBOM scans. Inventories already promoted from it and the audit trail are kept.'), 'new remove copy');
  assert.doesNotMatch(source, /only the source configuration is removed/);
});

test('approved collection roots panel uses the contracted endpoints and owner gating', () => {
  assert.ok(typesSource.includes('interface CollectionRoot'), 'CollectionRoot type');
  assert.ok(typesSource.includes('id: string; path: string; created_by?: string; created_at?: string'), 'CollectionRoot fields');
  const html = renderPage();
  assert.ok(html.includes('Approved collection roots'), 'roots panel on the list page');
  assert.ok(html.includes('Filesystem sources must live under an approved root.'), 'roots subtitle');
  assert.ok(source.includes("'/collection-roots'"), 'roots list endpoint');
  assert.ok(source.includes("'/collection-roots', 'POST'"), 'roots add endpoint');
  assert.ok(source.includes('`/collection-roots/${root.id}`'), 'roots delete endpoint');
  assert.ok(source.includes('Only the workspace owner can add or remove approved collection roots.'), 'non-owner notice');
  assert.ok(source.includes('Path must be under an approved collection root (see Approved collection roots below).'), 'add dialog path hint');
  assert.ok(source.includes("api<{ can_manage_team: boolean }>('/team/access')"), 'owner status comes from /team/access (roles are only collaborator/reviewer; ownership is Workspace.admin_id)');
});
