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
      import PolicyExplorer from './src/PolicyExplorer';
      export { readPolicyGraph, followPolicyBranch, policyPage, searchPolicyNodes } from './src/PolicyExplorer';
      export const render = (certificate, verification) => renderToStaticMarkup(createElement(PolicyExplorer, { certificate, verification }));
    `,
    resolveDir: fileURLToPath(new URL('..', import.meta.url)), loader: 'tsx',
  },
  bundle: true, platform: 'node', format: 'cjs', write: false,
  define: { 'process.env.NODE_ENV': '"production"' },
});
const directory = await mkdtemp(join(tmpdir(), 'csx-policy-explorer-'));
after(() => rm(directory, { recursive: true, force: true }));
const compiledPath = join(directory, 'components.cjs');
await writeFile(compiledPath, compiled.outputFiles[0].contents);
const { render, readPolicyGraph, followPolicyBranch, policyPage, searchPolicyNodes } = createRequire(import.meta.url)(compiledPath);

const observation = (tick, status = 'Enabled') => ({ observed_tick: tick, fields: { keys: [['key', status]], denied_roles: ['attacker'] } });
const node = (id, phase, tick, action, branches = []) => ({ id, phase, elapsed_ticks: tick, response_actions_remaining: 3, observation: observation(tick), action, branches });
function certificate() {
  const nodes = [
    node('root', 'containment', 0, { action: 'wait' }),
    node('handoff', 'containment', 1, { action: 'enter_recovery' }),
    node('restore', 'recovery', 1, { actor: 'recovery-role', action: 'backup:StartRestoreJob', resource_id: 'backup-1' }),
    node('done', 'recovery', 2, { action: 'validated_terminal' }),
  ];
  for (let i = 0; i + 1 < nodes.length; i++) nodes[i].branches = [{ target: nodes[i + 1].id, observation: structuredClone(nodes[i + 1].observation) }];
  return { schema_version: 1, kind: 'cloudsentinel_joint_strategy', engine_version: 'recorded-version', inputs_sha256: { snapshot: 'a'.repeat(64), contract: 'b'.repeat(64), bounds: 'c'.repeat(64) }, root_node_id: 'root', nodes };
}
function forkedCertificate(count) {
  const value = certificate();
  value.nodes = [value.nodes[0]];
  value.nodes[0].branches = [];
  for (let i = 0; i < count; i++) {
    const child = node(`terminal-${i}`, 'recovery', i + 1, { action: 'validated_terminal' });
    value.nodes.push(child);
    value.nodes[0].branches.push({ target: child.id, observation: structuredClone(child.observation) });
  }
  return value;
}

test('reader preserves the complete recorded graph without mutating it', () => {
  const value = certificate(), before = structuredClone(value), graph = readPolicyGraph(value);
  assert.equal(graph.root, 'root');
  assert.equal(graph.nodes.length, 4);
  assert.equal(graph.edgeCount, 3);
  assert.deepEqual(graph.nodes, value.nodes);
  assert.deepEqual(value, before);
});

test('branch traversal uses recorded targets across the containment/recovery handoff', () => {
  const graph = readPolicyGraph(certificate());
  let path = [graph.root];
  for (let i = 0; i < 3; i++) path = followPolicyBranch(graph, path, 0);
  assert.deepEqual(path, ['root', 'handoff', 'restore', 'done']);
  assert.deepEqual(path.slice(0, -1), ['root', 'handoff', 'restore']);
  assert.throws(() => followPolicyBranch(graph, path, 0), /unavailable/);
  assert.throws(() => followPolicyBranch(graph, [], 0), /unavailable/);
  assert.throws(() => followPolicyBranch(graph, ['missing'], 0), /unavailable/);
  for (const index of [-1, 0.5, NaN, 1]) assert.throws(() => followPolicyBranch(graph, ['root'], index), /unavailable/);
});

test('navigation guards repeated nodes even if an external graph changes after reading', () => {
  const graph = readPolicyGraph(certificate());
  graph.byId.get('handoff').branches[0].target = 'root';
  assert.throws(() => followPolicyBranch(graph, ['root', 'handoff'], 0), /repeat a node/);
});

test('unknown schemas and malformed graph fields fail closed', () => {
  const mutations = [
    value => { value.schema_version = '1'; },
    value => { value.schema_version = 2; },
    value => { value.kind = 'other'; },
    value => { value.inputs_sha256 = 'unbound'; },
    value => { value.nodes = []; },
    value => { value.nodes[0].phase = 'invented'; },
    value => { value.nodes[0].elapsed_ticks = -1; },
    value => { value.nodes[0].action = { action: 'backup:StartRestoreJob' }; },
    value => { value.nodes[0].branches = []; },
    value => { value.nodes[0].observation.fields.keys = 'not-an-array'; },
    value => { value.nodes[0].extra_state = 'unrecognized'; },
  ];
  for (const mutate of mutations) {
    const value = certificate(); mutate(value);
    assert.throws(() => readPolicyGraph(value));
    const html = render(value);
    assert.match(html, /role="alert"/);
    assert.doesNotMatch(html, /Follow an observation branch|Selected policy node/);
  }
});

test('duplicate IDs, missing roots/targets, and ambiguous or mismatched observations are diagnosed', () => {
  let value = certificate(); value.nodes.push(structuredClone(value.nodes[0]));
  assert.throws(() => readPolicyGraph(value), /Duplicate node/);
  value = certificate(); value.root_node_id = 'absent';
  assert.throws(() => readPolicyGraph(value), /root node is missing/);
  value = certificate(); value.nodes[0].branches[0].target = 'absent';
  assert.throws(() => readPolicyGraph(value), /missing node absent/);
  value = certificate(); value.nodes[0].branches.push(structuredClone(value.nodes[0].branches[0]));
  assert.throws(() => readPolicyGraph(value), /repeats an observation/);
  value = certificate(); value.nodes[0].branches[0].observation = observation(8);
  assert.throws(() => readPolicyGraph(value), /disagrees/);
});

test('cycles and unreachable records are rejected instead of silently omitted', () => {
  const cycle = certificate();
  cycle.nodes[2].branches = [{ target: 'root', observation: structuredClone(cycle.nodes[0].observation) }];
  assert.throws(() => readPolicyGraph(cycle), /contains a cycle/);
  const unreachable = certificate();
  unreachable.nodes.push(node('unreachable', 'recovery', 9, { action: 'validated_terminal' }));
  assert.throws(() => readPolicyGraph(unreachable), /unreachable/);
});

test('paging retains every node and branch and search covers the whole graph', () => {
  const value = forkedCertificate(31), graph = readPolicyGraph(value);
  const allNodes = [], allBranches = [];
  for (let i = 0; i < policyPage(graph.nodes, 0).pages; i++) allNodes.push(...policyPage(graph.nodes, i).items);
  for (let i = 0; i < policyPage(graph.nodes[0].branches, 0).pages; i++) allBranches.push(...policyPage(graph.nodes[0].branches, i).items);
  assert.deepEqual(allNodes, value.nodes);
  assert.deepEqual(allBranches, value.nodes[0].branches);
  assert.deepEqual(searchPolicyNodes(graph, 'terminal-30').map(node => node.id), ['terminal-30']);
  assert.equal(policyPage(graph.nodes, 999).page, 2);
  assert.equal(policyPage(graph.nodes, NaN).page, 0);
  assert.deepEqual(policyPage([], 2), { items: [], page: 0, pages: 1, start: 0, end: 0, total: 0 });
  const html = render(value);
  assert.match(html, /32 retained nodes and 31 retained observation branches/);
  assert.match(html, /1–12 of 31 observation branches/);
  assert.match(html, /Search all policy nodes/);
  assert.equal((html.match(/aria-label="Follow branch /g) ?? []).length, 12);
});

test('viewer displays recorded evidence and separates its browsing scope from verification', () => {
  const html = render(certificate());
  assert.match(html, /Selected-policy explorer/);
  assert.match(html, /Viewing only/);
  assert.match(html, /does not run independent verification/);
  assert.match(html, /No recognized independent verification status/);
  assert.match(html, /Selected Action/);
  assert.match(html, /Recorded control-state details/);
  assert.match(html, /Visible observation/);
  assert.match(html, /Observed tick 0/);
  assert.match(html, /Keys · 1 recorded entry/);
  assert.match(html, /Hidden possible worlds are not included/);
  assert.match(html, /Return to root/);
  for (const status of ['verified', 'invalid', 'unsupported', 'unknown']) {
    const checked = render(certificate(), { status });
    assert.match(checked, /Recorded independent check/);
    assert.match(checked, new RegExp(`>${status[0].toUpperCase() + status.slice(1)}<`));
    assert.match(checked, /Viewing only/);
  }
  assert.doesNotMatch(render(certificate(), { status: 'successful-cloud-restore' }), /successful-cloud-restore/);
});

test('large graph limits produce an explicit error rather than a partial navigation view', () => {
  const value = certificate(); value.nodes = Array(20001).fill(value.nodes[0]);
  const html = render(value);
  assert.match(html, /20,000 nodes/);
  assert.match(html, /No partial graph is displayed/);
  assert.doesNotMatch(html, /Follow an observation branch/);
});

test('HTML-shaped identifiers and actions are rendered as text', () => {
  const value = certificate();
  value.nodes[2].action.actor = '<img src=x onerror=alert(1)>';
  value.nodes[0].id = '<script>alert(1)</script>';
  value.root_node_id = value.nodes[0].id;
  const html = render(value);
  assert.doesNotMatch(html, /<script>|<img src=x/);
  assert.match(html, /&lt;script&gt;/);
});
