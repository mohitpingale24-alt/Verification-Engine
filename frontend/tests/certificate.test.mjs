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
      import { createElement, isValidElement } from 'react';
      import { renderToStaticMarkup } from 'react-dom/server';
      import { StrategyCertificateOption, TimedContainmentEvidence } from './src/Assessments';
      export const renderOption = checked => renderToStaticMarkup(createElement(StrategyCertificateOption, { checked, onChange: () => {} }));
      export const renderEvidence = result => renderToStaticMarkup(createElement(TimedContainmentEvidence, { result, analysisId: 'certificate-presentation-check' }));
      function button(node) {
        if (Array.isArray(node)) return node.map(button).find(Boolean);
        if (!isValidElement(node)) return undefined;
        if (node.type === 'button' && Array.isArray(node.props.children) && node.props.children.includes('Download strategy certificate')) return node;
        return button(node.props.children);
      }
      export function clickCertificateDownload(result) {
        const download = button(TimedContainmentEvidence({ result, analysisId: 'certificate-presentation-check' }));
        if (!download) throw new Error('Certificate download button is absent');
        download.props.onClick();
      }
    `,
    resolveDir: fileURLToPath(new URL('..', import.meta.url)),
    loader: 'tsx',
  },
  bundle: true,
  platform: 'node',
  format: 'cjs',
  write: false,
  define: { 'process.env.NODE_ENV': '"production"' },
});
const directory = await mkdtemp(join(tmpdir(), 'csx-certificate-ui-'));
after(() => rm(directory, { recursive: true, force: true }));
const compiledPath = join(directory, 'components.cjs');
await writeFile(compiledPath, compiled.outputFiles[0].contents);
const { renderOption, renderEvidence, clickCertificateDownload } = createRequire(import.meta.url)(compiledPath);

const certificate = {
  schema_version: 'presentation-test-version', kind: 'presentation-test-policy',
  engine_version: 'recorded-engine-version', inputs_sha256: 'recorded-input-hash',
  root_node_id: 'recorded-root', nodes: [{ id: 'recorded-root', action: { operation: 'recorded-operation' } }],
};
function evidence(status, overrides = {}) {
  return {
    status: 'conditional_on_profile',
    profile: { recovery: { deadline_ticks: 9, sessions_valid_through_tick: 9 } },
    strategy_certificate: {
      status: 'available', node_count: 1, edge_count: 0,
      certificate_sha256: 'recorded-certificate-hash', certificate,
      verification: {
        status, verified: status === 'verified', model_policy_verified: status === 'verified',
        live_cloud_verified: false, provider_conformance_verified: false,
      },
      ...overrides,
    },
  };
}

test('certificate collection is an explicit unchecked choice with model scope', () => {
  const unchecked = renderOption(false);
  assert.match(unchecked, /Save the complete selected-policy certificate/);
  assert.doesNotMatch(unchecked, /checked=""/);
  assert.match(unchecked, /does not verify AWS behavior/);
  assert.match(renderOption(true), /checked=""/);
});

test('certificate evidence shows returned verification, completeness, counts, and hash', () => {
  const html = renderEvidence(evidence('verified'));
  assert.match(html, /Independent strategy check/);
  assert.match(html, /ds-badge ds-badge-neutral.*?Verified<\/span>/);
  assert.match(html, /Certificate Status<\/dt><dd><span>available<\/span>/);
  assert.match(html, /Selected Policy Nodes<\/dt><dd><span>1<\/span>/);
  assert.match(html, /recorded-certificate-hash/);
  assert.match(html, /Download strategy certificate/);
  assert.match(html, /Download verification bundle/);
  assert.match(html, /href="\/api\/analyses\/certificate-presentation-check\/certificate\/bundle"/);
  assert.match(html, /AWS behavior and real recovery remain unverified/);
});

test('unsupported and invalid independent checks keep their recorded conclusions', () => {
  for (const status of ['unsupported', 'invalid', 'unknown']) {
    const html = renderEvidence(evidence(status, {
      verification: {
        status, verified: false, model_policy_verified: false,
        live_cloud_verified: false, provider_conformance_verified: false,
        reason: `Recorded ${status} check reason`,
      },
    }));
    assert.match(html, new RegExp(`ds-badge ds-badge-[a-z]+.*?${status[0].toUpperCase() + status.slice(1)}<\\/span>`));
    assert.match(html, new RegExp(`Recorded ${status} check reason`));
    assert.doesNotMatch(html, /ds-badge ds-badge-[a-z]+.*?Verified<\/span>/);
  }
});

test('incomplete certificates explain the missing check and offer no certificate download', () => {
  const html = renderEvidence(evidence('unknown', {
    status: 'incomplete', reason: 'Recorded certificate capture limit',
    certificate: undefined, verification: undefined,
  }));
  assert.match(html, /Recorded certificate capture limit/);
  assert.match(html, /No independent check was recorded/);
  assert.doesNotMatch(html, /Download strategy certificate/);
  assert.doesNotMatch(html, /Download verification bundle/);
  assert.doesNotMatch(html, /ds-badge ds-badge-[a-z]+.*?Verified<\/span>/);
});

test('older evidence without a requested certificate does not invent a check', () => {
  const html = renderEvidence({ status: 'unknown' });
  assert.doesNotMatch(html, /Independent strategy check/);
  assert.doesNotMatch(html, /Download strategy certificate/);
  assert.doesNotMatch(html, /Download verification bundle/);
});

test('the download contains the complete certificate from the current saved result', async () => {
  const previousDocument = globalThis.document;
  const previousWindow = globalThis.window;
  const previousCreate = URL.createObjectURL;
  const previousRevoke = URL.revokeObjectURL;
  let downloaded, clicked = false, cleanup;
  const anchor = { href: '', download: '', click() { clicked = true; } };
  try {
    globalThis.document = { createElement: tag => { assert.equal(tag, 'a'); return anchor; } };
    globalThis.window = { setTimeout: callback => { cleanup = callback; } };
    URL.createObjectURL = blob => { downloaded = blob; return 'blob:recorded-certificate-download'; };
    URL.revokeObjectURL = value => assert.equal(value, 'blob:recorded-certificate-download');
    const result = evidence('unsupported');
    result.strategy_certificate.certificate = {
      ...certificate,
      nodes: [...certificate.nodes, { id: 'saved-second-node', outcomes: ['saved-outcome-one', 'saved-outcome-two'] }],
    };
    clickCertificateDownload(result);
    assert.equal(clicked, true);
    assert.equal(anchor.download, 'cloudsentinel-strategy-certificate-certificate-presentation-check.json');
    assert.equal(downloaded.type, 'application/json');
    assert.deepEqual(JSON.parse(await downloaded.text()), result.strategy_certificate.certificate);
    cleanup();
  } finally {
    if (previousDocument === undefined) delete globalThis.document; else globalThis.document = previousDocument;
    if (previousWindow === undefined) delete globalThis.window; else globalThis.window = previousWindow;
    URL.createObjectURL = previousCreate;
    URL.revokeObjectURL = previousRevoke;
  }
});
