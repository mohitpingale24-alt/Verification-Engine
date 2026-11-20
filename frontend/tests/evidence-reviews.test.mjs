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
      import { EvidenceReviews, EvidenceReviewResult, evidenceReviewRequest } from './src/EvidenceReviews';
      export const renderWorkspace = analysisId => renderToStaticMarkup(createElement(EvidenceReviews, { analysisId }));
      export const renderReview = review => renderToStaticMarkup(createElement(EvidenceReviewResult, { review }));
      export { evidenceReviewRequest };
      function button(node) {
        if (Array.isArray(node)) return node.map(button).find(Boolean);
        if (!isValidElement(node)) return undefined;
        if (node.type === 'button' && Array.isArray(node.props.children) && node.props.children.includes('Download evidence review')) return node;
        return button(node.props.children);
      }
      export function clickDownload(review) {
        const download = button(EvidenceReviewResult({ review }));
        if (!download) throw new Error('Review download button is absent');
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
const directory = await mkdtemp(join(tmpdir(), 'csx-evidence-review-ui-'));
after(() => rm(directory, { recursive: true, force: true }));
const compiledPath = join(directory, 'components.cjs');
await writeFile(compiledPath, compiled.outputFiles[0].contents);
const { renderWorkspace, renderReview, evidenceReviewRequest, clickDownload } = createRequire(import.meta.url)(compiledPath);

function savedReview(status = 'evidence_matches', report = {}) {
  return {
    id: 'saved-review-record', analysis_id: 'saved-assessment-record',
    comparison_snapshot_id: 'chosen-comparison-record', contract_version: 4,
    checked_at: '2026-10-17T10:00:00+00:00', status,
    report: {
      status, review_only: true, cloud_execution_approved: false,
      reasons: ['Recorded model inputs are equal under the selected comparison.'],
      reason_codes: ['recorded_inputs_equal'],
      max_snapshot_age_seconds: 73,
      freshness: {
        status: 'fresh', baseline_collected_at: '2026-10-17T09:59:00+00:00',
        comparison_collected_at: '2026-10-17T09:59:30+00:00',
        baseline_age_seconds: 60, comparison_age_seconds: 30,
      },
      original_timing: {
        origin: '2026-10-17T09:58:00+00:00',
        deadline_at: '2026-10-17T10:03:00+00:00',
        sessions_valid_through_at: '2026-10-17T10:02:00+00:00',
        original_window_elapsed: false,
      },
      input_fingerprints: {
        baseline_snapshot: 'original-saved-input-digest', comparison_snapshot: 'comparison-saved-input-digest',
        frozen_contract: 'frozen-contract-digest', current_contract: 'current-contract-digest',
        bounds: 'bounds-digest', certificate: 'saved-certificate-digest',
      },
      independent_verification: { status: 'verified', live_cloud_verified: false, certificate_authenticity_verified: false },
      drift: { resources: { changed: [], changed_count: 0, truncated: false } },
      comparison_snapshot: { resources: [{ id: 'saved-compared-resource', type: 'kms_key' }] },
      ...report,
    },
  };
}

test('review controls begin with blank inventory and age declarations', () => {
  const html = renderWorkspace('first-assessment');
  assert.match(html, /Saved evidence reviews/);
  assert.match(html, /<option value="" selected="">Select a comparison inventory<\/option>/);
  assert.match(html, /Maximum inventory age \(seconds\)/);
  assert.match(html, /type="number"[^>]*min="1"[^>]*max="31536000"[^>]*value=""/);
  assert.match(html, /No inventory is selected automatically/);
  assert.match(html, /No age policy is assumed/);
  assert.match(html, /Loading complete review history and inventories/);
  assert.doesNotMatch(html, /chosen-comparison-record|saved-review-record/);
});

test('review controls state their declared and review-only scope', () => {
  const html = renderWorkspace('another-assessment');
  assert.match(html, /comparison inventory and maximum age policy are your declarations/);
  assert.match(html, /preserves the original deadline/);
  assert.match(html, /does not reset the clock, approve cloud execution, or verify the current live state/);
  assert.match(html, /Save evidence review/);
});

test('request validation requires a chosen inventory and a strict bounded age', () => {
  assert.throws(() => evidenceReviewRequest('', '60'), /Select the inventory/);
  assert.throws(() => evidenceReviewRequest('  ', '60'), /Select the inventory/);
  for (const value of ['', ' ', '0', '-1', '1.5', '1.0', '1e2', 'NaN', 'Infinity', '31536001', '9007199254740993']) {
    assert.throws(() => evidenceReviewRequest('selected-inventory', value), /whole number between 1 and 31536000/);
  }
  assert.deepEqual(evidenceReviewRequest('selected-inventory', '1'), { comparison_snapshot_id: 'selected-inventory', max_snapshot_age_seconds: 1 });
  assert.deepEqual(evidenceReviewRequest('selected-inventory', '31536000'), { comparison_snapshot_id: 'selected-inventory', max_snapshot_age_seconds: 31536000 });
});

test('saved matching reviews show the actual comparison, hashes and original window', () => {
  const html = renderReview(savedReview());
  assert.match(html, /Evidence Matches<\/span>/);
  assert.match(html, /chosen-comparison-record/);
  assert.match(html, /Recorded Contract Version<\/dt><dd><span>4<\/span>/);
  assert.match(html, /Maximum Inventory Age Seconds<\/dt><dd><span>73<\/span>/);
  assert.match(html, /Inventory age at review time/);
  assert.match(html, /Comparison Age Seconds<\/dt><dd><span>30<\/span>/);
  assert.match(html, /Original assessment window/);
  assert.match(html, /2026-10-17T10:03:00\+00:00/);
  assert.match(html, /original-saved-input-digest/);
  assert.match(html, /saved-certificate-digest/);
  assert.match(html, /Download review with inputs/);
  assert.match(html, /href="\/api\/analyses\/saved-assessment-record\/evidence-reviews\/saved-review-record\/export"/);
  assert.match(html, /Recorded model inputs are equal under the selected comparison/);
  assert.match(html, /Independent model replay/);
  assert.match(html, /Verified<\/span>/);
  assert.match(html, /does not approve cloud execution or establish the current live state/);
  assert.match(html, /original deadline is not reset/);
});

test('stale or changed evidence keeps its persisted reassessment result and reason', () => {
  const html = renderReview(savedReview('reanalysis_required', {
    reasons: ['The selected inventory is older than the declared policy.', 'An authority resource changed after assessment.'],
    reason_codes: ['comparison_stale', 'resources_changed'],
    freshness: { status: 'stale', comparison_age_seconds: 904 },
    original_timing: { original_window_elapsed: true, deadline_at: 'recorded-deadline-time' },
    independent_verification: { status: 'verified', live_cloud_verified: false },
    drift: { resources: { changed: ['actual-changed-resource-id'], changed_count: 1, truncated: false } },
  }));
  assert.match(html, /Reanalysis Required<\/span>/);
  assert.match(html, /older than the declared policy/);
  assert.match(html, /authority resource changed/);
  assert.match(html, /comparison_stale/);
  assert.match(html, /stale<\/span>/);
  assert.match(html, /904<\/span>/);
  assert.match(html, /Original Window Elapsed<\/dt><dd><span>Yes<\/span>/);
  assert.match(html, /actual-changed-resource-id/);
  assert.doesNotMatch(html, /Evidence Matches<\/span>/);
});

test('missing replay or age evidence never creates a positive conclusion', () => {
  const html = renderReview(savedReview('unknown', {
    reasons: ['A comparison collection timestamp is unavailable.'], reason_codes: ['comparison_time_unknown'],
    freshness: { status: 'unknown', comparison_age_seconds: null },
    independent_verification: undefined, input_fingerprints: undefined,
  }));
  assert.match(html, /Unknown<\/span>/);
  assert.match(html, /comparison collection timestamp is unavailable/);
  assert.doesNotMatch(html, /Independent model replay|Verified<\/span>|Evidence Matches<\/span>/);
});

test('recorded future freshness and unsupported replay remain visible', () => {
  const html = renderReview(savedReview('unknown', {
    freshness: { status: 'future', comparison_age_seconds: -17 },
    independent_verification: { status: 'unsupported', reason: 'Recorded unsupported replay fragment', live_cloud_verified: false },
  }));
  assert.match(html, /future<\/span>/);
  assert.match(html, /-17<\/span>/);
  assert.match(html, /Unsupported<\/span>/);
  assert.match(html, /Recorded unsupported replay fragment/);
});

test('review download preserves the entire saved view record', async () => {
  const previousDocument = globalThis.document;
  const previousWindow = globalThis.window;
  const previousCreate = URL.createObjectURL;
  const previousRevoke = URL.revokeObjectURL;
  let downloaded, clicked = false, cleanup;
  const anchor = { href: '', download: '', click() { clicked = true; } };
  try {
    globalThis.document = { createElement: tag => { assert.equal(tag, 'a'); return anchor; } };
    globalThis.window = { setTimeout: callback => { cleanup = callback; } };
    URL.createObjectURL = blob => { downloaded = blob; return 'blob:persisted-evidence-review'; };
    URL.revokeObjectURL = value => assert.equal(value, 'blob:persisted-evidence-review');
    const review = savedReview('reanalysis_required');
    clickDownload(review);
    assert.equal(clicked, true);
    assert.equal(anchor.download, 'cloudsentinel-evidence-review-saved-review-record.json');
    assert.equal(downloaded.type, 'application/json');
    assert.deepEqual(JSON.parse(await downloaded.text()), review);
    cleanup();
  } finally {
    if (previousDocument === undefined) delete globalThis.document; else globalThis.document = previousDocument;
    if (previousWindow === undefined) delete globalThis.window; else globalThis.window = previousWindow;
    URL.createObjectURL = previousCreate;
    URL.revokeObjectURL = previousRevoke;
  }
});
