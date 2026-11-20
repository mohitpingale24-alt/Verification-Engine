import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const compiled = await build({ stdin: {
  contents: `import {createElement} from 'react'; import {renderToStaticMarkup} from 'react-dom/server'; import ContractReadiness from './src/ContractReadiness'; export {getContractReadiness} from './src/ContractReadiness'; export const render = props => renderToStaticMarkup(createElement(ContractReadiness, props));`,
  resolveDir: fileURLToPath(new URL('..', import.meta.url)), loader: 'tsx',
}, bundle: true, platform: 'node', format: 'cjs', write: false, define: { 'process.env.NODE_ENV': '"production"' } });
const directory = await mkdtemp(join(tmpdir(), 'csx-contract-readiness-'));
after(() => rm(directory, { recursive: true, force: true }));
const compiledPath = join(directory, 'component.cjs');
await writeFile(compiledPath, compiled.outputFiles[0].contents);
const { getContractReadiness, render } = createRequire(import.meta.url)(compiledPath);

function fixture() {
  return {
    contract: { name: 'Recovery contract', snapshot_id: 'selected-full-inventory', workload_id: 'volume', backup_ids: ['backup'], required_key_ids: ['key'], compromised_principal_arn: 'attacker', recovery_principal_arn: 'recovery', incident_at: '2026-10-25T08:00:00+00:00', rpo_minutes: 60, destination: { account_id: 'account', region: 'region' }, validation: { description: 'Check restored data', evidence_status: 'declared' }, required_operations: [] },
    snapshot: { id: 'selected-full-inventory', name: 'Full evidence', account_id: 'account', regions: ['region'], source: 'import', created_at: '2026-10-25T08:00:00+00:00', resource_count: 3, gap_count: 0, payload: {
      account_id: 'account', regions: ['region'], collected_at: '2026-10-25T07:00:00+00:00', source: 'import', resources: [{ id: 'volume', type: 'ebs_volume' }, { id: 'backup', type: 'recovery_point' }, { id: 'key', type: 'kms_key' }], principals: [{ arn: 'attacker' }, { arn: 'recovery' }], relationships: [], gaps: [],
    } },
  };
}

test('ready means selected reference presence only, with optional independent role unselected', () => {
  const props = fixture(), before = structuredClone(props), result = getContractReadiness(props);
  assert.equal(result.status, 'ready');
  assert.equal(result.references.filter(item => item.status === 'present').length, 5);
  assert.equal(result.references.find(item => item.label.startsWith('Independent')).status, 'not_selected');
  assert.deepEqual(props, before);
  const html = render(props);
  assert.match(html, /Ready to assess/);
  assert.match(html, /input check only/);
  assert.match(html, /does not establish safe containment, recoverability/);
  assert.match(html, /does not block assessment/);
  assert.match(html, /No gaps are listed; this does not establish complete collection/);
  assert.doesNotMatch(html, /<button|<a /);
});

test('missing, loading, failed, mismatched and summary-only inventory cannot approve', () => {
  for (const mutation of [
    props => { props.snapshot = undefined; },
    props => { props.snapshotLoading = true; },
    props => { props.snapshotError = 'Connection interrupted'; },
    props => { props.snapshot.id = 'other-inventory'; },
    props => { delete props.snapshot.payload; },
    props => { props.snapshot.resource_count = 300; },
    props => { props.snapshot.gap_count = 1; },
    props => { props.snapshot.payload.principals = undefined; },
    props => { props.snapshot.payload.resources.push({ id: 'volume', type: 'ebs_volume' }); props.snapshot.resource_count++; },
  ]) {
    const props = fixture(); mutation(props);
    assert.notEqual(getContractReadiness(props).status, 'ready');
    assert.doesNotMatch(render(props), /Ready to assess/);
  }
});

test('all selected resources and required principals are checked against the full payload', () => {
  const props = fixture();
  props.contract.workload_id = 'missing-volume';
  props.contract.backup_ids.push('missing-backup');
  props.contract.required_key_ids.push('missing-key');
  props.contract.recovery_principal_arn = 'missing-role';
  const result = getContractReadiness(props);
  assert.equal(result.status, 'needs_attention');
  assert.deepEqual(result.references.filter(item => item.status === 'missing').map(item => item.id), ['missing-volume', 'missing-backup', 'missing-key', 'missing-role']);
  const html = render(props);
  assert.match(html, /import the missing resource evidence/);
  assert.match(html, /import its policy and authority evidence/);
  assert.match(html, /You can still assess partial evidence/);
});

test('independent and restore roles remain optional, but selected absent roles need attention', () => {
  const props = fixture();
  props.contract.independent_recovery_principal_arn = 'not-collected';
  props.contract.destination.restore_role_arn = 'restore-only-resource';
  props.snapshot.payload.resources.push({ id: 'restore-only-resource', type: 'iam_role' }); props.snapshot.resource_count++;
  let result = getContractReadiness(props);
  assert.equal(result.status, 'needs_attention');
  assert.equal(result.references.filter(item => item.status === 'missing').length, 2);
  props.snapshot.payload.principals.push({ arn: 'not-collected' }, { arn: 'restore-only-resource' });
  result = getContractReadiness(props);
  assert.equal(result.status, 'ready');
  assert.match(render(props), /Permissions, trust and independence are not established by presence/);
});

test('resource types are distinguished from ID presence and no empty backup list is approved', () => {
  const props = fixture();
  props.snapshot.payload.resources.find(item => item.id === 'key').type = 'ebs_volume';
  assert.equal(getContractReadiness(props).references.find(item => item.id === 'key').status, 'wrong_type');
  assert.match(render(props), /Unexpected resource type/);
  props.contract.backup_ids = [];
  assert.match(render(props), /Select at least one candidate backup/);
  props.contract.required_key_ids = [];
  assert.match(render(props), /does not establish that the backups are unencrypted/);
});

test('recorded gaps are disclosed without pretending they block a diagnostic assessment', () => {
  const props = fixture();
  props.snapshot.payload.gaps = Array.from({ length: 21 }, (_, index) => ({ service: 'backup', operation: 'ListRecoveryPoints', message: `Recorded missing evidence ${index}`, region: 'region' }));
  props.snapshot.gap_count = 21;
  const result = getContractReadiness(props);
  assert.equal(result.status, 'ready');
  assert.equal(result.gaps.length, 21);
  const html = render(props);
  assert.match(html, /21 recorded gaps/);
  assert.match(html, /1–10 of 21 gaps/);
  assert.match(html, /Next gaps/);
  assert.match(html, /assessment may return unknown diagnostics/);
  assert.doesNotMatch(html, /Recorded missing evidence 10/);
});

test('timestamps and declared validation are exposed without assumed freshness or restore success', () => {
  const props = fixture(), html = render(props);
  assert.match(html, /2026-10-25T08:00:00\+00:00/);
  assert.match(html, /2026-10-25T07:00:00\+00:00/);
  assert.match(html, /No freshness threshold/);
  assert.match(html, /not measured restore evidence/);
  props.contract.incident_at = '2026-10-25T08:00:00';
  props.snapshot.payload.collected_at = 'invalid';
  assert.equal(getContractReadiness(props).status, 'needs_attention');
  assert.match(render(props), /valid incident timestamp with a timezone/);
  assert.match(render(props), /collection timestamp is missing or invalid/);
});

test('measured labels require recorded duration and artifact but never authenticate that evidence', () => {
  const props = fixture();
  props.contract.validation.evidence_status = 'measured';
  assert.equal(getContractReadiness(props).status, 'needs_attention');
  assert.match(render(props), /positive recorded duration and an artifact reference/);
  props.contract.validation.measured_restore_minutes = 12;
  props.contract.validation.artifact_reference = 'local-run-report';
  assert.equal(getContractReadiness(props).status, 'ready');
  const html = render(props);
  assert.match(html, /local-run-report/);
  assert.match(html, /does not inspect the artifact or confirm a successful restore/);
  assert.match(html, /Measured<\/span>/);
});

test('identifiers and server errors are escaped as text', () => {
  const props = fixture();
  props.contract.workload_id = '<script>bad</script>';
  assert.match(render(props), /&lt;script&gt;bad&lt;\/script&gt;/);
  props.snapshotError = '<img src=x onerror=bad>';
  assert.doesNotMatch(render(props), /<img/);
});

test('required operation and validation-action principals must be recorded', () => {
  const props = fixture();
  props.contract.required_operations = [{ principal_arn: 'operation-role', action: 'service:Action', resource_arn: '*' }];
  props.contract.validation.required_actions = [{ principal_arn: 'validation-role', action: 'service:Validate', resource_arn: '*' }];
  let result = getContractReadiness(props);
  assert.equal(result.status, 'needs_attention');
  assert.deepEqual(result.references.filter(item => item.status === 'missing').map(item => item.id), ['operation-role', 'validation-role']);
  props.snapshot.payload.principals.push({ arn: 'operation-role' }, { arn: 'validation-role' });
  assert.equal(getContractReadiness(props).status, 'ready');
  assert.match(render(props), /target expressions, permissions and execution requirements are evaluated by the assessment engine/);
  props.contract.required_operations[0].action = '';
  assert.equal(getContractReadiness(props).status, 'needs_attention');
});
