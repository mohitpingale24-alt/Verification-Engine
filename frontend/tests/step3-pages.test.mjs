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
      import SoftwareReleases, { releaseRejectRequest } from './src/SoftwareReleases';
      import Dependencies from './src/Dependencies';
      import Vulnerabilities, { compareRescan, vulnerabilityReviewRequest, vulnerabilityIncidentRequest } from './src/Vulnerabilities';
      import Incidents, { INCIDENT_STATUSES, incidentReportRequest, incidentStatusRequest, incidentEvidenceRequest, incidentRecoveryDecisionRequest } from './src/Incidents';
      import RecoverySelection, { labAlternativeId, recoverySelectionRequest } from './src/RecoverySelection';
      import { NAV_GROUPS } from './src/App';
      export { releaseRejectRequest, compareRescan, vulnerabilityReviewRequest, vulnerabilityIncidentRequest, INCIDENT_STATUSES, incidentReportRequest, incidentStatusRequest, incidentEvidenceRequest, incidentRecoveryDecisionRequest, labAlternativeId, recoverySelectionRequest, NAV_GROUPS };
      export const renderReleases = () => renderToStaticMarkup(createElement(SoftwareReleases, {}));
      export const renderDependencies = () => renderToStaticMarkup(createElement(Dependencies, {}));
      export const renderVulnerabilities = () => renderToStaticMarkup(createElement(Vulnerabilities, {}));
      export const renderIncidents = () => renderToStaticMarkup(createElement(Incidents, {}));
      export const renderRecoverySelection = () => renderToStaticMarkup(createElement(RecoverySelection, {}));
    `,
    resolveDir: fileURLToPath(new URL('..', import.meta.url)), loader: 'tsx',
  },
  bundle: true, platform: 'node', format: 'cjs', write: false,
  define: { 'process.env.NODE_ENV': '"production"' },
});
const directory = await mkdtemp(join(tmpdir(), 'csx-step3-pages-'));
after(() => rm(directory, { recursive: true, force: true }));
const compiledPath = join(directory, 'step3-pages.cjs');
await writeFile(compiledPath, compiled.outputFiles[0].contents);
const pages = createRequire(import.meta.url)(compiledPath);

test('nav lists all five Step 3 pages with unique routes and icons', () => {
  const keys = pages.NAV_GROUPS.flatMap(g => g.items.map(i => i.key));
  assert.equal(new Set(keys).size, keys.length);
  for (const [key, name] of [['releases', 'Software Releases'], ['dependencies', 'Dependencies'], ['vulnerabilities', 'Vulnerabilities'], ['incidents', 'Incidents'], ['recovery', 'Recovery Selection']]) {
    const item = pages.NAV_GROUPS.flatMap(g => g.items).find(i => i.key === key);
    assert.ok(item, `missing nav item ${key}`);
    assert.equal(item.name, name);
    assert.ok(item.icon, `nav item ${key} has no icon`);
  }
});

test('software releases page renders heading, reject validation and rebuild action', () => {
  const html = pages.renderReleases();
  assert.match(html, /Software Releases/);
  assert.match(html, /Loading releases/);
  assert.equal(pages.releaseRejectRequest('  stale artifact  ').reason, 'stale artifact');
  assert.throws(() => pages.releaseRejectRequest('  '), /reason/);
});

test('dependencies page renders heading and stale-only filter', () => {
  const html = pages.renderDependencies();
  assert.match(html, /Dependencies/);
  assert.match(html, /Stale only/);
  assert.match(html, /Loading components/);
  assert.match(html, /Re-derive re-parses/);
});

test('vulnerabilities page renders heading and its filters', () => {
  const html = pages.renderVulnerabilities();
  assert.match(html, /Vulnerabilities/);
  assert.match(html, /Severity/);
  assert.match(html, /Review/);
  assert.match(html, /Loading findings/);
  assert.deepEqual(pages.vulnerabilityReviewRequest('  checked  '), { note: 'checked' });
  assert.deepEqual(pages.vulnerabilityIncidentRequest('', 'high', '  found  '), { title: '', severity: 'high', message: 'found' });
  assert.throws(() => pages.vulnerabilityIncidentRequest('t', '', 'm'), /severity/);
});

test('incidents page renders heading, lifecycle statuses and request builders', () => {
  const html = pages.renderIncidents();
  assert.match(html, /Incidents/);
  assert.match(html, /Report incident/);
  assert.match(html, /All statuses/);
  assert.match(html, /Loading incidents/);
  assert.deepEqual(pages.INCIDENT_STATUSES, ['open', 'investigating', 'contained', 'resolved']);
  assert.deepEqual(pages.incidentReportRequest('manual', 'high', '  outage  ', ''), { kind: 'manual', severity: 'high', title: 'outage', message: '' });
  assert.throws(() => pages.incidentReportRequest('manual', 'high', ' ', ''), /title/);
  assert.deepEqual(pages.incidentStatusRequest('contained'), { status: 'contained' });
  assert.throws(() => pages.incidentStatusRequest('bogus'), /Unknown incident status/);
  assert.deepEqual(pages.incidentEvidenceRequest('note', '', '  why  '), { kind: 'note', reference: '', note: 'why' });
  assert.throws(() => pages.incidentEvidenceRequest('analysis', '', ''), /id of the evidence record/);
  assert.deepEqual(pages.incidentRecoveryDecisionRequest('backup-a', '  chosen  ', 'analysis'), { alternative_id: 'backup-a', rationale: 'chosen', source: 'analysis' });
  assert.throws(() => pages.incidentRecoveryDecisionRequest('backup-a', ' ', 'analysis'), /rationale/);
});

test('recovery selection page renders heading, selection sources and request builders', () => {
  const html = pages.renderRecoverySelection();
  assert.match(html, /Recovery Selection/);
  assert.match(html, /Recorded selections/);
  assert.match(html, /From saved assessments/);
  assert.match(html, /From lab exercises/);
  assert.equal(pages.labAlternativeId('1.0', 'point-a'), '1.0@point-a');
  assert.throws(() => pages.labAlternativeId('', 'point-a'), /release/);
  assert.deepEqual(pages.recoverySelectionRequest('analysis', 'a1', '', 'backup-a', '  safest  '), { source: 'analysis', analysis_id: 'a1', alternative_id: 'backup-a', rationale: 'safest' });
  assert.deepEqual(pages.recoverySelectionRequest('lab', '', 'r1', '1.0@point-a', ''), { source: 'lab', lab_run_id: 'r1', alternative_id: '1.0@point-a', rationale: '' });
  assert.throws(() => pages.recoverySelectionRequest('analysis', '', '', 'backup-a', ''), /analysis/);
  assert.throws(() => pages.recoverySelectionRequest('bogus', '', '', 'x', ''), /analysis or a lab run/);
});


test('rescan comparison distinguishes observations from an incomplete scan', () => {
  const finding = (id, component, version) => ({ advisory_id: id, component_name: component, component_version: version });
  const scan = findings => ({ status: 'completed', target: 'same-release', advisory_stale: false,
    advisory_fetched_at: '2026-12-07T00:00:00Z', findings, finding_count: findings.length });
  const shared = finding('CVE-2026-10000', 'alpha', '1'),
    previous = finding('CVE-2026-20000', 'beta', '1'),
    latest = finding('CVE-2026-30000', 'gamma', '2');
  const before = scan([shared, previous]), after = scan([shared, latest]);
  assert.deepEqual(pages.compareRescan(before, after), { status: 'complete', rows: [
    { finding: shared, observation: 'Still observed' },
    { finding: previous, observation: 'Not observed in rescan' },
    { finding: latest, observation: 'New observation' },
  ] });
  for (const invalid of [{ advisory_stale: true }, { status: 'failed' }, { finding_count: 3 }, { target: 'different-release' }]) {
    assert.deepEqual(pages.compareRescan(before, { ...after, ...invalid }), { status: 'unknown', rows: [] });
  }
  assert.deepEqual(pages.compareRescan(before, { ...after, status: 'running' }), { status: 'waiting', rows: [] });
});
