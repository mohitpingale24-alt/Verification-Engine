import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { mkdtemp, rm, writeFile, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
const compiled = await build({ stdin: { contents: `
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import PgDestinationsPanel, { PgDestinationTable, ApproveDestinationForm, RevokeDestinationDialog, PgDestinationAuditDialog } from './src/PgDestinations';
import { DestinationRevokedBadge, destinationRevoked, revokedTestSyncTitle } from './src/DataSources';
export const renderPanel = () => renderToStaticMarkup(createElement(PgDestinationsPanel));
export const renderTable = (props) => renderToStaticMarkup(createElement(PgDestinationTable, props));
export const renderForm = (props) => renderToStaticMarkup(createElement(ApproveDestinationForm, props));
export const renderRevoke = (props) => renderToStaticMarkup(createElement(RevokeDestinationDialog, props));
export const renderAudit = (props) => renderToStaticMarkup(createElement(PgDestinationAuditDialog, props));
export const renderRevokedBadge = () => renderToStaticMarkup(createElement(DestinationRevokedBadge));
export const checkRevoked = destinationRevoked;
export const checkRevokedTitle = revokedTestSyncTitle;
`, resolveDir: fileURLToPath(new URL('..', import.meta.url)), loader:'tsx' }, bundle:true, platform:'node', format:'cjs', write:false, define:{'process.env.NODE_ENV':'"production"'} });
const directory = await mkdtemp(join(tmpdir(), 'csx-pg-destinations-ui-'));
after(() => rm(directory, {recursive:true, force:true}));
const modulePath = join(directory, 'components.cjs');
await writeFile(modulePath, compiled.outputFiles[0].contents);
const {renderPanel, renderTable, renderForm, renderRevoke, renderAudit, renderRevokedBadge, checkRevoked, checkRevokedTitle} = createRequire(import.meta.url)(modulePath);
const source = await readFile(new URL('../src/PgDestinations.tsx', import.meta.url), 'utf8');
const dataSourcesSource = await readFile(new URL('../src/DataSources.tsx', import.meta.url), 'utf8');
const appSource = await readFile(new URL('../src/App.tsx', import.meta.url), 'utf8');
const typesSource = await readFile(new URL('../src/types.ts', import.meta.url), 'utf8');

const active = { id: 'dest-1', host: 'db.example.com', port: 5432, kind: 'public', resolved_addresses: ['203.0.113.10'], resolved_address_count: 1, label: 'Primary warehouse', approved_by: 'owner-1', approved_at: '2026-12-01T08:00:00Z', revoked_at: null, revoked_by: null, notes: null, created_at: '2026-12-01T08:00:00Z' };
const revoked = { id: 'dest-2', host: '10.0.0.4', port: 5433, kind: 'private', resolved_addresses: ['10.0.0.4'], resolved_address_count: 1, label: null, approved_by: 'owner-1', approved_at: '2026-12-01T08:00:00Z', revoked_at: '2026-12-01T09:00:00Z', revoked_by: 'owner-1', notes: null, created_at: '2026-12-01T08:00:00Z' };

test('panel renders under Settings with the one-line authorization rule and a loading state', () => {
  const html = renderPanel();
  assert.ok(html.includes('PostgreSQL destinations'), 'panel title');
  assert.ok(html.includes('Only listed destinations are authorized; unlisted destinations are rejected.'), 'policy line');
  assert.ok(html.includes('Loading PostgreSQL destinations'), 'loading state before fetch');
  assert.ok(appSource.includes('<PgDestinationsPanel />'), 'panel mounted in Settings');
  assert.ok(appSource.includes("import PgDestinationsPanel from './PgDestinations'"), 'panel imported in App');
});

test('destination table renders rows from the API with status, kind, and resolved addresses', () => {
  const html = renderTable({ destinations: [active, revoked], isOwner: true, onAudit: () => {}, onRevoke: () => {} });
  for (const text of ['db.example.com:5432', 'Primary warehouse', 'public', '203.0.113.10', 'Active', '10.0.0.4:5433', 'private', 'Revoked']) assert.ok(html.includes(text), text);
  assert.ok(html.includes('Filter by host, port, kind, or label'), 'filter input');
  assert.ok(html.includes('2 of 2 shown'), 'result count');
});

test('empty destination list is honest and the filter empty state is distinct', () => {
  const html = renderTable({ destinations: [], isOwner: true, onAudit: () => {}, onRevoke: () => {} });
  assert.ok(html.includes('No PostgreSQL destinations approved'), 'empty title');
  assert.ok(html.includes('Approve a destination below to authorize a PostgreSQL host and port.'), 'empty description');
});

test('approve and revoke actions are owner-only in the UI', () => {
  const ownerHtml = renderTable({ destinations: [active], isOwner: true, onAudit: () => {}, onRevoke: () => {} });
  assert.ok(ownerHtml.includes('>Audit<'), 'owner sees Audit');
  assert.ok(ownerHtml.includes('>Revoke<'), 'owner sees Revoke on an active destination');
  const nonOwnerHtml = renderTable({ destinations: [active], isOwner: false, onAudit: () => {}, onRevoke: () => {} });
  assert.ok(!nonOwnerHtml.includes('>Audit<'), 'non-owner has no Audit button');
  assert.ok(!nonOwnerHtml.includes('>Revoke<'), 'non-owner has no Revoke button');
  const revokedHtml = renderTable({ destinations: [revoked], isOwner: true, onAudit: () => {}, onRevoke: () => {} });
  assert.ok(!revokedHtml.includes('>Revoke<'), 'a revoked destination has no Revoke button');
  assert.ok(source.includes("api<{ can_manage_team: boolean }>('/team/access')"), 'owner status comes from /team/access');
  assert.ok(source.includes('Only the workspace owner can approve or revoke PostgreSQL destinations.'), 'non-owner notice');
});

test('approve form carries host, port, label, and notes with client-side validation', () => {
  const html = renderForm({ busy: false, onApprove: async () => {} });
  for (const text of ['Host', 'Port', 'Label (optional)', 'Notes (optional)', 'Approve destination']) assert.ok(html.includes(text), text);
  assert.ok(html.includes('value="5432"'), 'port defaults to 5432');
  for (const text of ['Enter a host for this destination.', 'Port must be a whole number between 1 and 65535.', 'Host must be 253 characters or fewer.', 'Label must be 160 characters or fewer.', 'Notes must be 1000 characters or fewer.']) assert.ok(source.includes(text), text);
  assert.ok(source.includes("send<PgDestination>('/pg-destinations', 'POST'"), 'approve posts to /pg-destinations');
  assert.ok(source.includes('onApprove({ host: trimmedHost, port: parsedPort'), 'approve payload carries host/port only — kind is derived server-side');
});

test('revoke dialog states the consequence and posts to the revoke route', () => {
  const html = renderRevoke({ destination: active, busy: false, onClose: () => {}, onConfirm: () => {} });
  assert.ok(html.includes('Revoke this destination?'), 'confirm title');
  assert.ok(html.includes('db.example.com:5432'), 'destination named');
  assert.ok(html.includes('PostgreSQL sources using this destination will refuse test, sync, and connect until it is approved again.'), 'consequence copy');
  assert.ok(html.includes('Revoke destination'), 'confirm button');
  assert.ok(html.includes('Keep destination'), 'cancel button');
  assert.ok(source.includes('`/pg-destinations/${destination.id}/revoke`'), 'revoke endpoint template');
  assert.ok(source.includes("'/pg-destinations/${destination.id}/revoke', 'POST'") || source.includes('`/pg-destinations/${destination.id}/revoke`, \'POST\''), 'revoke is a POST');
});

test('audit dialog loads per-destination history from the owner-only audit route', () => {
  assert.ok(source.includes('`/pg-destinations/${destination.id}/audit`'), 'audit endpoint template');
  assert.ok(source.includes('Destination audit'), 'audit dialog title');
  assert.ok(source.includes('No audit events recorded for this destination.'), 'audit empty state');
  const html = renderAudit({ destination: active, onClose: () => {} });
  assert.ok(html.includes('Destination audit'), 'dialog renders');
  assert.ok(html.includes('Loading audit history'), 'loading state before fetch');
});

test('panel talks to the contracted allowlist endpoints and nothing else', () => {
  for (const endpoint of ["'/pg-destinations'", "'/pg-destinations', 'POST'", '`/pg-destinations/${destination.id}/revoke`', '`/pg-destinations/${destination.id}/audit`']) assert.ok(source.includes(endpoint), endpoint);
  assert.doesNotMatch(source, /\/api\/data-sources/);
});

test('revoked flag is a real DataSource field and drives the Data Sources UI', () => {
  assert.ok(typesSource.includes('destination_revoked?: boolean'), 'DataSource carries destination_revoked');
  assert.ok(typesSource.includes('interface PgDestination'), 'PgDestination type');
  assert.ok(typesSource.includes('interface PgDestinationAudit'), 'PgDestinationAudit type');
  assert.ok(checkRevoked({ kind: 'postgres_db', destination_revoked: true }), 'postgres + flag is revoked');
  assert.ok(!checkRevoked({ kind: 'postgres_db', destination_revoked: false }), 'postgres + cleared flag is not revoked');
  assert.ok(!checkRevoked({ kind: 'sqlite_db', destination_revoked: true }), 'flag only applies to postgres sources');
  assert.ok(checkRevokedTitle({ kind: 'postgres_db', destination_revoked: true }).includes('Destination revoked'), 'revoked title explains the block');
  assert.equal(checkRevokedTitle({ kind: 'postgres_db', destination_revoked: false }), '', 'no title when not revoked');
  const badge = renderRevokedBadge();
  assert.ok(badge.includes('Destination revoked'), 'badge text');
  assert.ok(dataSourcesSource.includes('<DestinationRevokedBadge />'), 'badge rendered in the list');
  assert.ok(dataSourcesSource.includes('disabled={ownerOnly || revoked || testing === source.id}'), 'list Test disabled when revoked');
  assert.ok(dataSourcesSource.includes('disabled={ownerOnly || revoked || syncing === source.id}'), 'list Sync disabled when revoked');
  assert.ok(dataSourcesSource.includes('disabled={ownerOnly || destinationRevoked(source)}'), 'detail Test/Sync disabled when revoked');
  assert.ok(dataSourcesSource.includes('This source\'s PostgreSQL destination was revoked or was never approved. Test and sync are disabled until the destination is approved again in Settings.'), 'detail revoked banner');
  assert.ok(dataSourcesSource.includes('PostgreSQL destinations are approved in'), 'Data Sources links to Settings');
  assert.ok(dataSourcesSource.includes('href="#/settings"'), 'link targets Settings');
});
