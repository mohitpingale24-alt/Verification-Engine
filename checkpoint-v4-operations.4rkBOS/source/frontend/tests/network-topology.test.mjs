import assert from 'node:assert/strict';
import { test } from 'node:test';
import { build } from 'esbuild';

const compiled = await build({
  entryPoints: ['src/NetworkTopology.tsx'], bundle: true, format: 'esm', write: false,
});
const { networkEvidence } = await import(
  `data:text/javascript;base64,${Buffer.from(compiled.outputFiles[0].text).toString('base64')}`
);

test('network topology uses only typed evidence and observed attachment edges', () => {
  const network = { id: 'network', type: 'RESOURCE', attributes: { observation: 'internal_docker_network' } };
  const member = { id: 'member', type: 'RESOURCE', attributes: { observation: 'docker_attachment' } };
  const unrelated = { id: 'service', type: 'SERVICE_IDENTITY' };
  const observation = { type: 'CONTAINS', status: 'active', source: network, target: member, provenance: { classification: 'observed' } };
  const declared = { ...observation, provenance: { classification: 'imported_declaration' } };
  const source = { type: 'COLLECTED_FROM', status: 'active', provenance: { evidence_kind: 'collection_run' }, source: member, target: { id: 'source', type: 'DATA_SOURCE' } };
  const result = networkEvidence({ nodes: [unrelated, network, member], edges: [observation, declared, { ...observation, status: 'superseded' }, source] });
  assert.deepEqual(result.resources, [network, member]);
  assert.deepEqual(result.evidence, [observation]);
  assert.deepEqual([...result.sources], ['source']);
});
