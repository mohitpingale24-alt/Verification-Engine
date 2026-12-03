import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { mkdtemp, rm, writeFile, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

// G1: a null `discovered` in a connection-test result used to throw
// `Cannot read properties of null (reading 'toLocaleString')` inside render
// and unmount the whole React tree (blank white page). Reproduced 3x in
// browser acceptance: cloud_import malformed payload, postgres unreachable,
// vuln_intel success (discovered is null even on success). These tests render
// the exact payloads that crashed and assert an inspectable error state
// instead of a throw.
const compiled = await build({ stdin: { contents: `
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { LiveEnvironmentCard, SbomScanDetail, TestResultPanel, normalizeTestResult, formatNullableCount, formatCount, sortCount, discoveredText, safeText, safeLabel, testFailed } from './src/DataSources';
export const renderTestPanel = result => renderToStaticMarkup(createElement(TestResultPanel, { result: normalizeTestResult(result) }));
export const renderLiveEnv = env => renderToStaticMarkup(createElement(LiveEnvironmentCard, { env, busy: false, onStart: () => {}, onStop: () => {} }));
export const renderScan = scan => renderToStaticMarkup(createElement(SbomScanDetail, { scan }));
export const helpers = { normalizeTestResult, formatNullableCount, formatCount, sortCount, discoveredText, safeText, safeLabel, testFailed };
`, resolveDir: fileURLToPath(new URL('..', import.meta.url)), loader:'tsx' }, bundle:true, platform:'node', format:'cjs', write:false, define:{'process.env.NODE_ENV':'"production"'} });
const directory = await mkdtemp(join(tmpdir(), 'csx-g1-failure-states-'));
after(() => rm(directory, {recursive:true, force:true}));
const modulePath = join(directory, 'components.cjs');
await writeFile(modulePath, compiled.outputFiles[0].contents);
const {renderTestPanel, renderLiveEnv, renderScan, helpers} = createRequire(import.meta.url)(modulePath);
const source = await readFile(new URL('../src/DataSources.tsx', import.meta.url), 'utf8');

const { normalizeTestResult, formatNullableCount, formatCount, sortCount, discoveredText, safeText, safeLabel, testFailed } = helpers;

// The three exact G1 reproductions from the browser acceptance report.
const G1_CLOUD_IMPORT_FAILURE = { status: 'failed', latency_ms: 0, detail: 'Inventory payload did not validate: 7 validation errors for InventoryPayload', discovered: null };
const G1_POSTGRES_FAILURE = { status: 'failed', latency_ms: 0, detail: 'PostgreSQL host 127.0.0.1 resolves only to non-public addresses; internal destinations are not allowed', discovered: null };
const G1_VULN_INTEL_SUCCESS = { status: 'ok', latency_ms: 0, detail: 'OSV advisory service reachable', discovered: null };

test('G1 reproductions render instead of whitescreening: null discovered, status + error visible', () => {
  for (const [name, result] of [['cloud_import malformed payload', G1_CLOUD_IMPORT_FAILURE], ['postgres unreachable', G1_POSTGRES_FAILURE]]) {
    const html = renderTestPanel(result);
    assert.ok(html.includes('Latest connection test'), `${name}: panel renders`);
    assert.ok(html.includes('discovered: unknown'), `${name}: null count renders as "discovered: unknown"`);
    assert.ok(html.includes(result.detail), `${name}: failure detail is shown`);
    assert.ok(html.includes('error-banner'), `${name}: failed test shows a visible error banner`);
    assert.doesNotMatch(html, /NaN|undefined discovered/, `${name}: no leaked undefined/NaN`);
  }
});

test('vuln_intel success with discovered:null renders as a success with an unknown count', () => {
  const html = renderTestPanel(G1_VULN_INTEL_SUCCESS);
  assert.ok(html.includes('OSV advisory service reachable'), 'success detail shown');
  assert.ok(html.includes('discovered: unknown'), 'null count is unknown, not a crash');
  assert.doesNotMatch(html, /error-banner/, 'a successful test shows no error banner');
  assert.ok(testFailed(normalizeTestResult(G1_VULN_INTEL_SUCCESS)) === false, 'ok status is not failed');
  assert.ok(testFailed(normalizeTestResult(G1_POSTGRES_FAILURE)) === true, 'failed status is failed');
});

test('undefined discovered renders the same unknown state (the old `!== undefined` guard missed null)', () => {
  const html = renderTestPanel({ status: 'failed', latency_ms: 12, detail: 'boom' });
  assert.ok(html.includes('discovered: unknown'), 'missing discovered renders unknown');
  assert.ok(html.includes('12 ms'), 'latency still renders');
  assert.ok(html.includes('boom'), 'detail still renders');
  // The old crashing expression must be gone from the source entirely.
  assert.doesNotMatch(source, /discovered !== undefined \? .*toLocaleString\(\)/, 'no unguarded discovered.toLocaleString() remains');
});

test('malformed test result (missing fields, wrong types) normalizes to a renderable result', () => {
  const cases = [
    [null, { status: 'unknown', latency_ms: 0, detail: 'No detail returned by the server.', discovered: null }],
    [undefined, { status: 'unknown', latency_ms: 0, detail: 'No detail returned by the server.', discovered: null }],
    [{}, { status: 'unknown', latency_ms: 0, detail: 'No detail returned by the server.', discovered: null }],
    ['not an object', { status: 'unknown', latency_ms: 0, detail: 'No detail returned by the server.', discovered: null }],
    [{ status: 42, latency_ms: 'fast', detail: 7, discovered: 'fifty' }, { status: 'unknown', latency_ms: 0, detail: 'No detail returned by the server.', discovered: null }],
    [{ status: 'ok', latency_ms: 166, detail: 'Discovered 50 items', discovered: 50 }, { status: 'ok', latency_ms: 166, detail: 'Discovered 50 items', discovered: 50 }],
  ];
  for (const [input, expected] of cases) {
    assert.deepEqual(normalizeTestResult(input), expected, JSON.stringify(input));
    assert.doesNotThrow(() => renderTestPanel(input), `panel renders for ${JSON.stringify(input)}`);
  }
});

test('successful-path rendering is unchanged: "166 ms · 50 discovered", no banner', () => {
  const html = renderTestPanel({ status: 'ok', latency_ms: 166, detail: 'Discovered 50 items under /tmp', discovered: 50 });
  assert.ok(html.includes('166 ms · 50 discovered'), 'success line is byte-identical to the pre-fix rendering');
  assert.ok(html.includes('Discovered 50 items under /tmp'), 'detail shown');
  assert.doesNotMatch(html, /error-banner/, 'no error banner on success');
  assert.equal(discoveredText(50), '50 discovered');
  assert.equal(discoveredText(0), '0 discovered');
  assert.equal(discoveredText(null), 'discovered: unknown');
  assert.equal(discoveredText(undefined), 'discovered: unknown');
  assert.equal(discoveredText('50'), 'discovered: unknown');
  assert.equal(discoveredText(NaN), 'discovered: unknown');
});

test('partial run result: null/wrong-typed counts render "unknown" and sort below real counts', () => {
  for (const [value, expected] of [[null, 'unknown'], [undefined, 'unknown'], ['3', 'unknown'], [NaN, 'unknown'], [0, '0'], [257, '257'], [1250, '1,250']]) {
    assert.equal(formatNullableCount(value), expected, String(value));
  }
  assert.equal(formatCount(null), '0', 'coverage keeps its established 0 fallback when missing');
  assert.equal(formatCount(undefined), '0');
  assert.equal(formatCount(257), '257');
  assert.equal(sortCount(null), -1, 'unknown sorts below every real count');
  assert.equal(sortCount(0), 0);
  assert.equal(sortCount(257), 257);
  // The runs table must use the guarded helpers, never a bare .toLocaleString().
  for (const field of ['discovered', 'new_count', 'changed_count', 'removed_count']) {
    assert.ok(source.includes(`formatNullableCount(r.${field})`), `runs ${field} renders through formatNullableCount`);
    assert.ok(source.includes(`sortCount(r.${field})`), `runs ${field} sorts through sortCount`);
  }
  assert.doesNotMatch(source, /r\.(discovered|new_count|changed_count|removed_count)\.toLocaleString\(\)/, 'no bare run-count toLocaleString remains');
});

test('live environment with null counts and null health renders "unknown", never throws', () => {
  const html = renderLiveEnv({ id: 'live-1', status: 'running', started_at: null, stopped_at: null, transaction_count: null, order_count: undefined, payment_count: 'many', auth_event_count: NaN, last_tick_at: null, health: null, db_path: null, log_path: null });
  for (const name of ['Transactions', 'Orders', 'Payments', 'Auth events']) assert.ok(html.includes(name), name);
  assert.equal((html.match(/unknown/g) || []).length, 5, 'four null counts plus null health all render unknown');
  assert.doesNotMatch(html, /Cannot read properties/, 'no null dereference');
  const healthy = renderLiveEnv({ id: 'live-1', status: 'running', started_at: '2026-11-29T10:00:00Z', stopped_at: null, transaction_count: 3, order_count: 5, payment_count: 7, auth_event_count: 9, last_tick_at: '2026-11-29T10:05:00Z', health: { status: 'healthy', last_check: '2026-11-29T10:05:00Z' }, db_path: null, log_path: null });
  for (const value of ['3', '5', '7', '9']) assert.ok(healthy.includes(value), `healthy counts still render ${value}`);
});

test('SBOM scan with null counts and malformed findings renders instead of throwing', () => {
  const scan = { id: 'scan-1', source_id: 'src-1', target: null, tool: null, tool_version: null, status: 'unknown', component_count: null, finding_count: undefined, advisory_fetched_at: null, advisory_stale: true, sbom_sha256: null, created_at: '2026-11-29T10:00:00Z', findings: null };
  const html = renderScan(scan);
  assert.ok(html.includes('unknown components'), 'null component count renders unknown');
  assert.ok(html.includes('unknown findings'), 'null finding count renders unknown');
  assert.ok(html.includes('Advisory data unavailable or stale'), 'stale banner still shows');
  assert.ok(html.includes('No findings recorded'), 'null findings renders the empty state');
  const wrongType = renderScan({ ...scan, findings: 'not an array', component_count: 2, finding_count: 1 });
  assert.ok(wrongType.includes('No findings recorded'), 'non-array findings renders the empty state');
  const partialFinding = renderScan({ ...scan, component_count: 1, finding_count: 1, advisory_stale: false, status: 'completed', findings: [{ advisory_id: null, component_name: null, component_version: null, severity: null, fixed_version: null, summary: null }] });
  assert.ok(partialFinding.includes('—'), 'null finding fields render as dashes, never throw');
});

test('safe text helpers never throw on null/missing/wrong-typed fields', () => {
  assert.equal(safeText(null), '—');
  assert.equal(safeText(undefined), '—');
  assert.equal(safeText(42), '—');
  assert.equal(safeText('hello'), 'hello');
  assert.equal(safeText('', 'fallback'), 'fallback');
  assert.equal(safeLabel(null), 'Unknown');
  assert.equal(safeLabel('never_synced'), 'Never Synced');
  assert.equal(safeLabel(undefined), 'Unknown');
});

test('no unguarded toLocaleString on a nullable collection-result field remains in DataSources', () => {
  const unguarded = source.split('\n').filter(line => /\.toLocaleString\(\)/.test(line) && !line.trim().startsWith('*') && !/typeof .* === 'number'/.test(line) && !line.includes('formatNullableCount') && !line.includes('formatCount') && !line.includes('discoveredText'));
  // The only remaining direct call is the schedule stat, guarded inline by a
  // typeof/Number.isFinite check on the same line.
  for (const line of unguarded) assert.ok(/typeof source\.schedule_seconds === 'number'/.test(line), `unguarded toLocaleString: ${line.trim()}`);
});
