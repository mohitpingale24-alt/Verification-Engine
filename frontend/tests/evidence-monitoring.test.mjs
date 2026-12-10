import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const compiled = await build({
  stdin: {
    contents: `
      import { createElement } from 'react';
      import { renderToStaticMarkup } from 'react-dom/server';
      import { EvidenceMonitoring, EvidenceMonitorRunResult, EvidenceMonitorSummary, MonitorRecord } from './src/EvidenceMonitoring';
      export { evidenceSourceRequest, evidenceSubmissionRequest, evidenceMonitorRequest, evidenceMonitorUpdate } from './src/EvidenceMonitoring';
      export const renderWorkspace = analysisId => renderToStaticMarkup(createElement(EvidenceMonitoring, { analysisId }));
      export const renderWorkspaceReadOnly = analysisId => renderToStaticMarkup(createElement(EvidenceMonitoring, { analysisId, readOnly: true }));
      export const renderRun = (run, analysisId) => renderToStaticMarkup(createElement(EvidenceMonitorRunResult, { run, analysisId }));
      export const renderSummary = (monitor, source) => renderToStaticMarkup(createElement(EvidenceMonitorSummary, { monitor, source }));
      export const renderMonitorRecord = (monitor, source, readOnly) => renderToStaticMarkup(createElement(MonitorRecord, { monitor, source, onSaved: async () => {}, readOnly }));
    `,
    resolveDir: fileURLToPath(new URL('..', import.meta.url)), loader: 'tsx',
  },
  bundle: true, platform: 'node', format: 'cjs', write: false,
  define: { 'process.env.NODE_ENV': '"production"' },
});
const directory = await mkdtemp(join(tmpdir(), 'csx-evidence-monitor-ui-'));
after(() => rm(directory, { recursive: true, force: true }));
const compiledPath = join(directory, 'components.cjs');
await writeFile(compiledPath, compiled.outputFiles[0].contents);
const { renderWorkspace, renderWorkspaceReadOnly, renderRun, renderSummary, renderMonitorRecord, evidenceSourceRequest, evidenceSubmissionRequest, evidenceMonitorRequest, evidenceMonitorUpdate } = createRequire(import.meta.url)(compiledPath);

const inventory = { id: 'actual-inventory', name: 'Saved inventory', account_id: '123456789012', regions: ['eu-west-1', 'ap-south-1'], source: 'import', created_at: '2026-10-19T09:00:00Z', resource_count: 3, gap_count: 0 };
const source = { id: 'chosen-source', name: 'Declared source', account_id: inventory.account_id, regions: ['ap-south-1', 'eu-west-1'], latest_sequence: 7, created_at: '2026-10-19T09:00:00Z' };
const monitor = { id: 'saved-monitor', source_id: source.id, analysis_id: 'saved-analysis', revision: 4, interval_seconds: 80, max_snapshot_age_seconds: 190, enabled: false, next_due_at: null, active_job_id: null, created_at: '2026-10-19T09:00:00Z', updated_at: '2026-10-19T09:00:00Z' };

test('monitoring starts with explicit blank source, inventory and timing declarations and stays paused', () => {
  const html = renderWorkspace('an-assessment');
  for (const label of ['Choose a scope inventory', 'Choose a receiving source', 'Choose an inventory to submit', 'Choose a monitor source']) {
    assert.ok(html.includes(`<option value="" selected="">${label}</option>`), label);
  }
  assert.match(html, /type="number"[^>]*min="10"[^>]*max="31536000"[^>]*value=""/);
  assert.match(html, /type="number"[^>]*min="1"[^>]*max="31536000"[^>]*value=""/);
  assert.match(html, /No interval is assumed/);
  assert.match(html, /No age policy is assumed/);
  assert.match(html, /type="checkbox" disabled=""\/>/);
  assert.doesNotMatch(html, /checked=""|actual-inventory|chosen-source|saved-monitor/);
});

test('monitoring explains its saved-evidence scope, unchanged timestamps and paused-job behavior', () => {
  const html = renderWorkspace('saved-assessment');
  assert.match(html, /while this app or its separate worker is running/);
  assert.match(html, /makes no cloud requests and sends no email/);
  assert.match(html, /does not authenticate its cloud facts/);
  assert.match(html, /collection time stays unchanged/);
  assert.match(html, /preserves the original assessment deadline/);
  assert.match(html, /does not approve cloud execution or establish the current live state/);
  assert.match(html, /This declares scope; it does not submit evidence/);
  assert.match(html, /enabled monitor waits for evidence/);
});

test('source scope comes from the explicitly chosen actual inventory and cannot be created without selection', () => {
  assert.throws(() => evidenceSourceRequest('Source'), /Choose a saved inventory/);
  assert.throws(() => evidenceSourceRequest('  ', inventory), /Enter a name/);
  const request = evidenceSourceRequest('  A saved source  ', inventory);
  assert.deepEqual(request, { name: 'A saved source', account_id: inventory.account_id, regions: inventory.regions });
  assert.notEqual(request.regions, inventory.regions);
  request.regions.push('us-east-2');
  assert.deepEqual(inventory.regions, ['eu-west-1', 'ap-south-1']);
});

test('new monitors require strict explicit bounded intervals, age policies and enabled choices', () => {
  assert.throws(() => evidenceMonitorRequest('', '10', '1', false), /Choose the evidence source/);
  const invalid = ['', ' ', '0', '-1', '1.5', '10.0', '1e2', 'NaN', 'Infinity', '31536001', '9007199254740993'];
  for (const value of [...invalid, '1', '9']) assert.throws(() => evidenceMonitorRequest(source.id, value, '1', false), /Review interval needs a whole number between 10 and 31536000/);
  for (const value of invalid) assert.throws(() => evidenceMonitorRequest(source.id, '10', value, false), /Maximum inventory age needs a whole number between 1 and 31536000/);
  assert.throws(() => evidenceMonitorRequest(source.id, '10', '1', 'false'), /Choose whether/);
  assert.deepEqual(evidenceMonitorRequest(source.id, '10', '1', false), { source_id: source.id, interval_seconds: 10, max_snapshot_age_seconds: 1, enabled: false });
  assert.deepEqual(evidenceMonitorRequest(source.id, '31536000', '31536000', true), { source_id: source.id, interval_seconds: 31536000, max_snapshot_age_seconds: 31536000, enabled: true });
});

test('monitor updates carry the saved revision and do not change the selected source', () => {
  assert.deepEqual(evidenceMonitorUpdate(monitor, '90', '200', true), { body: { interval_seconds: 90, max_snapshot_age_seconds: 200, enabled: true }, headers: { 'If-Match': '4' } });
  assert.deepEqual(evidenceMonitorUpdate(monitor, '80', '190', false).body.enabled, false);
  for (const revision of [undefined, null, 0, -1, 1.5, '4', Number.NaN, Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => evidenceMonitorUpdate({ ...monitor, revision }, '90', '200', true), /saved monitor revision is unavailable/);
  }
  assert.throws(() => evidenceMonitorUpdate(monitor, '9', '200', true), /Review interval/);
});

test('submission accepts reordered complete scope and preserves one retry token across ambiguous responses', () => {
  const request = evidenceSubmissionRequest(source, inventory);
  assert.equal(request.body.inventory_id, inventory.id);
  assert.match(request.body.idempotency_key, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.deepEqual(Object.keys(request.body).sort(), ['idempotency_key', 'inventory_id']);
  const retry = evidenceSubmissionRequest(source, inventory, request.attempt);
  assert.equal(retry.body.idempotency_key, request.body.idempotency_key);
  const anotherInventory = evidenceSubmissionRequest(source, { ...inventory, id: 'other-saved-inventory' }, request.attempt);
  assert.notEqual(anotherInventory.body.idempotency_key, request.body.idempotency_key);
  const anotherSource = evidenceSubmissionRequest({ ...source, id: 'other-source' }, inventory, request.attempt);
  assert.notEqual(anotherSource.body.idempotency_key, request.body.idempotency_key);
  const deliberateNewSubmission = evidenceSubmissionRequest(source, inventory);
  assert.notEqual(deliberateNewSubmission.body.idempotency_key, request.body.idempotency_key);
});

test('submission rejects absent selections and partial or different account scopes', () => {
  assert.throws(() => evidenceSubmissionRequest(undefined, inventory), /Choose the source/);
  assert.throws(() => evidenceSubmissionRequest(source, undefined), /Choose the saved inventory/);
  for (const other of [
    { ...inventory, account_id: '210987654321' },
    { ...inventory, regions: ['eu-west-1'] },
    { ...inventory, regions: ['eu-west-1', 'ap-south-1', 'us-east-1'] },
  ]) assert.throws(() => evidenceSubmissionRequest(source, other), /account and complete region set must match/);
});

function savedRun(status = 'succeeded', reviewStatus = 'reanalysis_required') {
  return { id: 'run-record', monitor_id: monitor.id, submission_id: 'accepted-submission', job_id: 'review-job', review_id: 'review with /', status, monitor_revision: 2, created_at: '2026-10-19T09:05:00Z', finished_at: '2026-10-19T09:05:03Z', policy: { interval_seconds: 71, max_snapshot_age_seconds: 149, review_only: true, cloud_execution_approved: false }, job: { id: 'review-job', status, progress: status === 'queued' ? 0 : 100, message: 'Actual recorded worker message', created_at: '2026-10-19T09:05:00Z' }, review_status: reviewStatus };
}

test('run results display their frozen policy, actual job and persisted reassessment conclusion', () => {
  const html = renderRun(savedRun(), 'analysis/a');
  assert.match(html, /Reanalysis Required<\/span>/);
  assert.match(html, /accepted-submission/);
  assert.match(html, /Monitor Revision<\/dt><dd><span>2<\/span>/);
  assert.match(html, /Actual recorded worker message/);
  assert.match(html, /Frozen policy used by this job/);
  assert.match(html, /&quot;interval_seconds&quot;: 71/);
  assert.match(html, /&quot;max_snapshot_age_seconds&quot;: 149/);
  assert.match(html, /&quot;cloud_execution_approved&quot;: false/);
  assert.match(html, /href="\/api\/analyses\/analysis%2Fa\/evidence-reviews\/review%20with%20%2F\/export"/);
  assert.doesNotMatch(html, /Evidence Matches<\/span>/);
});

test('pending or failed jobs never manufacture a saved review conclusion or export', () => {
  const queued = renderRun({ ...savedRun('queued', null), review_id: null, finished_at: null }, 'analysis');
  assert.match(queued, /Queued<\/span>/);
  assert.doesNotMatch(queued, /Saved review conclusion|Download review with inputs|Evidence Matches<\/span>/);
  const failed = renderRun({ ...savedRun('failed', null), review_id: null, job: { ...savedRun().job, status: 'failed', error: 'Stored worker failure' } }, 'analysis');
  assert.match(failed, /Stored worker failure/);
  assert.doesNotMatch(failed, /Saved review conclusion|Download review with inputs/);
});

test('saved monitor summary shows actual source head and scheduling impediments without inventing progress', () => {
  const waiting = renderSummary({ ...monitor, enabled: true, last_error: 'Waiting for the first source submission.' }, { ...source, latest_sequence: 0 });
  assert.match(waiting, /Enabled<\/span>/);
  assert.match(waiting, /Latest Accepted Sequence<\/dt><dd><span>0<\/span>/);
  assert.match(waiting, /Last scheduling message: Waiting for the first source submission/);
  assert.doesNotMatch(waiting, /Evidence Matches<\/span>|Succeeded<\/span>/);
  const blocked = renderSummary({ ...monitor, last_error: 'The review job queue is full.' }, source);
  assert.match(blocked, /Paused<\/span>/);
  assert.match(blocked, /Latest Accepted Sequence<\/dt><dd><span>7<\/span>/);
  assert.match(blocked, /The review job queue is full/);
  assert.doesNotMatch(renderSummary(monitor, source), /Last scheduling message/);
});

test('read-only monitor settings disable the saved monitor form', () => {
  const html = renderMonitorRecord(monitor, source, true);
  assert.match(html, /<button class="button" disabled="">Save monitor settings<\/button>/);
  assert.match(html, /type="number"[^>]*disabled=""[^>]*value="80"/);
  assert.match(html, /type="number"[^>]*disabled=""[^>]*value="190"/);
  assert.match(html, /type="checkbox"[^>]*disabled=""/);
  assert.match(html, /Saved revision 4/);
});

test('owner monitor settings keep the saved monitor form enabled', () => {
  const html = renderMonitorRecord(monitor, source, false);
  assert.match(html, /<button class="button">Save monitor settings<\/button>/);
  assert.doesNotMatch(html, /<button class="button" disabled="">Save monitor settings<\/button>/);
  assert.match(html, /type="number"[^>]*value="80"/);
  assert.match(html, /type="number"[^>]*value="190"/);
  assert.doesNotMatch(html, /type="number"[^>]*disabled=""/);
  assert.doesNotMatch(html, /type="checkbox"[^>]*disabled=""/);
  assert.match(html, /Saved revision 4/);
});

test('read-only workspace accepts the read-only flag without changing its loading render', () => {
  const html = renderWorkspaceReadOnly('saved-assessment');
  assert.match(html, /Evidence monitoring/);
  assert.match(html, /Loading complete source, inventory and monitor lists/);
});
