import assert from 'node:assert/strict';
import { test } from 'node:test';
import { build } from 'esbuild';

const compiled = await build({
  entryPoints: ['src/IdentitySecurity.tsx'],
  bundle: true,
  format: 'esm',
  write: false,
});
const { serviceIdentityEvidence } = await import(
  `data:text/javascript;base64,${Buffer.from(compiled.outputFiles[0].text).toString('base64')}`
);

test('service evidence retains distinct sources and their freshness', () => {
  const service = { type: 'SERVICE_IDENTITY', id: 'service-a' };
  const graph = {
    nodes: [null, service, { type: 'RESOURCE', id: 'listener' },
      { type: 'DATA_SOURCE', id: 'one', label: 'First source' },
      { type: 'DATA_SOURCE', id: 'two', label: 'Second source' }],
    edges: [null, ...[['one', 'fresh'], ['two', 'superseded']].map(([id, freshness]) => ({
      type: 'COLLECTED_FROM', source: service, target: { type: 'DATA_SOURCE', id },
      freshness, provenance: { evidence_kind: 'collection_run' },
    })), {
      type: 'COLLECTED_FROM', source: service, target: { type: 'RESOURCE', id: 'one' },
      freshness: 'fresh', provenance: { evidence_kind: 'collection_run' },
    }],
  };
  const result = serviceIdentityEvidence(graph);
  assert.deepEqual(result.serviceNodes, [service]);
  assert.deepEqual(result.serviceSources.get(service.id), [
    'First source · Fresh', 'Second source · Superseded',
  ]);
});
