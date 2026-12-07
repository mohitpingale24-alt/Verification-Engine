import assert from 'node:assert/strict';
import { test } from 'node:test';
import { build } from 'esbuild';

const compiled = await build({
  entryPoints: ['src/ThreatIntelligence.tsx'],
  bundle: true,
  format: 'esm',
  write: false,
});
const { kevDisplay, epssDisplay, blockFreshness, enrichmentCounts } = await import(
  `data:text/javascript;base64,${Buffer.from(compiled.outputFiles[0].text).toString('base64')}`
);

test('missing KEV coverage keeps membership unknown', () => {
  assert.equal(kevDisplay({ kev_listed: null }).label, 'Membership unknown');
  assert.equal(kevDisplay({ kev_listed: false }).label, 'Not in the catalog');
  assert.equal(kevDisplay({ kev_listed: true }).label, 'Listed');
});

test('stale EPSS stays stale and missing scores are not zero', () => {
  const block = { status: 'known', freshness: 'stale', epss: 0.5, percentile: 0.99 };
  assert.equal(blockFreshness(block), 'stale');
  assert.ok(epssDisplay(block).percent?.includes('50'));
  assert.equal(epssDisplay({ status: 'unknown' }).percent, null);
});

test('known source values with unknown age cannot qualify as fresh', () => {
  const fresh = { status: 'known', freshness: 'fresh' };
  const result = enrichmentCounts({
    kev: fresh, epss: fresh, nvd: fresh, cve_org: fresh, attack: { status: 'known' },
  });
  assert.equal(result.known, 5);
  assert.equal(result.unknown, 1);
});
