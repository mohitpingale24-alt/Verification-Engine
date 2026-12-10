import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { ArrowLeft, Database, Play, Plus, RefreshCw, Settings2, Trash2 } from 'lucide-react';
import { api, collection, send } from './api';
import { useCollectionPage, PageControls } from './pagination';
import { DataTable, date, EmptyState, ErrorBanner, ErrorState, Field, JsonView, Modal, PageHeading, Panel, SelectFilter, Spinner, Stat, StatusBadge, Tabs, Toolbar, label, short } from './components';
import { JobTable } from './Assessments';
import type { CollectedResource, CollectionRoot, CollectionRun, DataSource, Job, LiveEnvironment, SbomScan, TelemetryEvent } from './types';

export const DATA_SOURCE_KIND_LABELS: Record<string, string> = {
  local_directory: 'Local directory', git_repo: 'Git repository', sqlite_db: 'SQLite database',
  postgres_db: 'PostgreSQL database', container_env: 'Container environment', app_logs: 'Application logs',
  release_artifacts: 'Release artifacts', backup_repo: 'Backup repository', sbom_import: 'SBOM import',
  cloud_import: 'Cloud inventory import', vuln_intel: 'Vulnerability intelligence',
  mac_listeners: 'Mac application listeners',
  mac_process_identity: 'Mac collector identity',
  mac_docker_network: 'Mac Docker network',
  mac_interfaces: 'Mac network interfaces',
  mac_local_directory: 'Mac local users and groups',
  mac_service_identity: 'Mac service identities',
};
const PATH_KINDS = new Set(['local_directory', 'git_repo', 'sqlite_db', 'app_logs', 'release_artifacts', 'backup_repo', 'sbom_import', 'cloud_import']);
const MAX_SCHEDULE_SECONDS = 31536000;
/**
 * G1 hardening: the backend legitimately returns `discovered: null` on every
 * test failure path (and for vuln_intel even on success), and run/scan/live
 * payloads can arrive partial or malformed. A bare `value.toLocaleString()`
 * (or `label()`/`short()`) on such a field throws inside render and unmounts
 * the whole React tree (blank white page). Every consumer below routes
 * nullable collection-result fields through these helpers so a missing,
 * null, or wrong-typed value renders an inspectable "unknown" instead of
 * crashing. Successful-path rendering is unchanged.
 */
export type TestResult = { status: string; latency_ms: number; detail: string; discovered?: number | null };
/** Finite number formatted with grouping, otherwise the honest "unknown". */
export function formatNullableCount(value: unknown): string {
  return typeof value === 'number' && Number.isFinite(value) ? value.toLocaleString() : 'unknown';
}
/** Count that defaults to `fallback` (0) when missing — the established rendering for coverage. */
export function formatCount(value: unknown, fallback = 0): string {
  return typeof value === 'number' && Number.isFinite(value) ? value.toLocaleString() : String(fallback);
}
/** Numeric sort key that never yields null/NaN; unknowns sort below every real count. */
export function sortCount(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : -1;
}
/** String field that may be missing/null/wrong-typed; never throws. */
export function safeText(value: unknown, fallback = '—'): string {
  return typeof value === 'string' && value ? value : fallback;
}
export function safeShort(value: unknown, length = 42): string {
  return typeof value === 'string' ? short(value, length) : '—';
}
export function safeLabel(value: unknown): string {
  return typeof value === 'string' && value ? label(value) : 'Unknown';
}
/** "50 discovered" on the success path (unchanged), "discovered: unknown" when the count is absent. */
export function discoveredText(value: unknown): string {
  return typeof value === 'number' && Number.isFinite(value) ? `${value.toLocaleString()} discovered` : 'discovered: unknown';
}
/** Coerce an untrusted test payload into a render-safe TestResult. */
export function normalizeTestResult(raw: unknown): TestResult {
  const r = (raw !== null && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  return {
    status: typeof r.status === 'string' && r.status ? r.status : 'unknown',
    latency_ms: typeof r.latency_ms === 'number' && Number.isFinite(r.latency_ms) ? r.latency_ms : 0,
    detail: typeof r.detail === 'string' && r.detail ? r.detail : 'No detail returned by the server.',
    discovered: typeof r.discovered === 'number' && Number.isFinite(r.discovered) ? r.discovered : null,
  };
}
export function testFailed(result: TestResult): boolean {
  return result.status !== 'ok' && result.status !== 'succeeded';
}
/** Shared latest-test panel (list + detail pages). A failed test renders a
 * visible error banner with status + message; a null discovered count renders
 * "discovered: unknown" instead of throwing. */
export function TestResultPanel({ result, subtitle }: { result: TestResult; subtitle?: string }) {
  return <Panel title="Latest connection test" subtitle={subtitle}><div className="panel-padding">
    {testFailed(result) && <div className="error-banner" role="alert">Connection test {safeLabel(result.status)} — {result.detail}</div>}
    <p><StatusBadge value={result.status} /> <span className="muted small">{result.latency_ms} ms · {discoveredText(result.discovered)}</span></p>
    <p>{result.detail}</p>
  </div></Panel>;
}
export function kindLabel(kind: unknown) { return typeof kind === 'string' && kind ? (DATA_SOURCE_KIND_LABELS[kind] ?? label(kind)) : 'Unknown'; }
function needsPath(kind: string) { return PATH_KINDS.has(kind); }
function parseSchedule(value: string): number | undefined {
  if (value.trim() === '') return undefined;
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || (parsed !== 0 && (parsed < 60 || parsed > MAX_SCHEDULE_SECONDS))) throw new Error('Schedule must be 0 for manual only, or between 60 and 31536000 seconds.');
  return parsed;
}

/** Visible flag for a postgres source whose destination is not allowlisted.
 *  Test/Sync are disabled while it shows — the API refuses them too. */
export function DestinationRevokedBadge() {
  return <StatusBadge value="denied" label="Destination revoked" />;
}
export function destinationRevoked(source: DataSource): boolean {
  return source.kind === 'postgres_db' && source.destination_revoked === true;
}
export function revokedTestSyncTitle(source: DataSource): string {
  return destinationRevoked(source) ? 'Destination revoked — approve the destination in Settings before testing or syncing.' : '';
}

export function LiveEnvironmentCard({ env, busy, readOnly, onStart, onStop }: { env: LiveEnvironment | null; busy: boolean; readOnly?: boolean; onStart: () => void; onStop: () => void }) {
  return <Panel title="Live environment" subtitle={env ? `Status ${safeLabel(env.status)}${env.started_at ? ` · started ${date(env.started_at)}` : ''}` : 'Checking the live environment.'} action={<>{env?.status === 'running'
    ? <button className="button" onClick={onStop} disabled={busy || readOnly}>{busy ? <Spinner text="Stopping" /> : 'Stop'}</button>
    : <button className="button primary" onClick={onStart} disabled={busy || readOnly}>{busy ? <Spinner text="Starting" /> : 'Start'}</button>}</>}>
    {!env ? <div className="panel-padding"><Spinner text="Loading live environment" /></div> : <>
      <div className="ds-stat-grid">
        <Stat name="Status" value={safeLabel(env.status)} />
        <Stat name="Transactions" value={formatNullableCount(env.transaction_count)} />
        <Stat name="Orders" value={formatNullableCount(env.order_count)} />
        <Stat name="Payments" value={formatNullableCount(env.payment_count)} />
        <Stat name="Auth events" value={formatNullableCount(env.auth_event_count)} />
      </div>
      <div className="panel-padding"><p className="muted small">Last tick {env.last_tick_at ? date(env.last_tick_at) : '—'} · Health {safeText(env.health?.status, 'unknown')}{env.health?.last_check ? ` · checked ${date(env.health.last_check)}` : ''}{env.db_path ? ` · Database ${env.db_path}` : ''}{env.log_path ? ` · Log ${env.log_path}` : ''}</p></div>
    </>}
  </Panel>;
}

export function SbomScanDetail({ scan }: { scan: SbomScan }) {
  const stale = scan.status === 'unknown' || scan.advisory_stale;
  const pending = scan.status === 'queued' || scan.status === 'running';
  const findings = Array.isArray(scan.findings) ? scan.findings : [];
  return <>
    {pending && <p role="status">Waiting for scan results</p>}
    {!pending && stale && <div className="error-banner" role="alert">Advisory data unavailable or stale — findings are not reported as clean.</div>}
    <div className="panel-padding"><p className="muted small">Target {safeText(scan.target)} · Tool {safeText(scan.tool)}{scan.tool_version ? ` ${scan.tool_version}` : ''} · {formatNullableCount(scan.component_count)} components · {formatNullableCount(scan.finding_count)} findings{scan.advisory_fetched_at ? ` · Advisory data fetched ${date(scan.advisory_fetched_at)}` : ' · Advisory data never fetched'}{scan.sbom_sha256 ? ` · SBOM ${safeShort(scan.sbom_sha256, 22)}` : ''}</p></div>
    {pending ? null : !findings.length ? <EmptyState title="No findings recorded" description="This scan recorded no advisory findings. A scan with unavailable or stale advisory data is not reported as clean." /> : <div className="table-scroll"><table><thead><tr><th>Advisory</th><th>Component</th><th>Severity</th><th>Fixed version</th><th>Summary</th></tr></thead><tbody>{findings.map((f, i) => <tr key={`${safeText(f.advisory_id, 'finding')}-${i}`}><td className="mono">{safeText(f.advisory_id)}</td><td>{safeText(f.component_name)}<small>{safeText(f.component_version, '')}</small></td><td><StatusBadge value={safeText(f.severity, 'unknown')} /></td><td>{safeText(f.fixed_version)}</td><td><span title={safeText(f.summary, '')}>{safeShort(f.summary, 80)}</span></td></tr>)}</tbody></table></div>}
  </>;
}

export default function DataSources({ id, notify, readOnly = false }: { id?: string; notify: (message: string) => void; readOnly?: boolean }) {
  const [env, setEnv] = useState<LiveEnvironment | null>(null);
  const [isOwner, setIsOwner] = useState(false);
  useEffect(() => { void api<{ can_manage_team: boolean }>('/team/access').then(a => setIsOwner(a.can_manage_team)).catch(() => undefined); }, []);
  const ownerOnly = readOnly || !isOwner;
  const [detailVersion, setDetailVersion] = useState(0);
  const [envBusy, setEnvBusy] = useState(false), [envError, setEnvError] = useState('');
  const loadEnv = useCallback(async () => { try { setEnv(await api<LiveEnvironment>('/live-environment')); } catch (e) { setEnvError((e as Error).message); } }, []);
  useEffect(() => { void loadEnv(); }, [loadEnv]);
  const page = useCollectionPage<DataSource>('/data-sources');
  const [addOpen, setAddOpen] = useState(false);
  const [configure, setConfigure] = useState<DataSource | null>(null);
  const [removeTarget, setRemoveTarget] = useState<DataSource | null>(null);
  const [removing, setRemoving] = useState(false);
  const [testing, setTesting] = useState(''), [syncing, setSyncing] = useState('');
  const [lastTest, setLastTest] = useState<{ sourceId: string; sourceName: string; result: TestResult } | null>(null);
  const [syncJob, setSyncJob] = useState<Job | null>(null);
  const [syncJobSourceId, setSyncJobSourceId] = useState('');
  const closeAdd = useCallback(() => setAddOpen(false), []);
  const closeConfigure = useCallback(() => setConfigure(null), []);
  const closeRemove = useCallback(() => setRemoveTarget(null), []);

  async function setLive(action: 'start' | 'stop') {
    setEnvBusy(true); setEnvError('');
    try { setEnv(await send<LiveEnvironment>(`/live-environment/${action}`, 'POST')); notify(action === 'start' ? 'Live environment started.' : 'Live environment stopped.'); }
    catch (e) { setEnvError((e as Error).message); notify((e as Error).message); }
    finally { setEnvBusy(false); }
  }
  async function testSource(source: DataSource) {
    setTesting(source.id);
    try {
      const result = normalizeTestResult(await send<unknown>(`/data-sources/${source.id}/test`, 'POST'));
      setLastTest({ sourceId: source.id, sourceName: source.name, result });
      notify(`Test ${result.status}: ${result.detail}`);
    } catch (e) { notify((e as Error).message); } finally { setTesting(''); }
  }
  async function syncSource(source: DataSource) {
    setSyncing(source.id);
    try {
      const job = await send<Job>(`/data-sources/${source.id}/sync`, 'POST');
      setSyncJob(job); setSyncJobSourceId(source.id); notify('Collection sync queued.');
    } catch (e) { notify((e as Error).message); } finally { setSyncing(''); }
  }
  async function cancelSyncJob(jobId: string) {
    try { await send(`/jobs/${jobId}/cancel`, 'POST'); page.refresh(); } catch (e) { notify((e as Error).message); }
  }
  async function removeSource(source: DataSource) {
    setRemoving(true);
    try { await send(`/data-sources/${source.id}`, 'DELETE'); setRemoveTarget(null); page.refresh(); notify('Data source removed.'); if (id) window.location.hash = '#/data-sources'; }
    catch (e) { notify((e as Error).message); } finally { setRemoving(false); }
  }
  function actionButtons(source: DataSource) {
    const revoked = destinationRevoked(source);
    const blockedTitle = revokedTestSyncTitle(source);
    return <span className="row-actions" onClick={e => e.stopPropagation()}>
      <button className="button small-button" disabled={ownerOnly || revoked || testing === source.id} title={blockedTitle || undefined} onClick={() => void testSource(source)}>{testing === source.id ? <Spinner text="Testing" /> : <><Play size={13} />Test</>}</button>
      <button className="button small-button" disabled={ownerOnly || revoked || syncing === source.id} title={blockedTitle || undefined} onClick={() => void syncSource(source)}>{syncing === source.id ? <Spinner text="Queuing" /> : <><RefreshCw size={13} />Sync</>}</button>
      <button className="button small-button" disabled={ownerOnly} onClick={() => setConfigure(source)}><Settings2 size={13} />Configure</button>
      {!ownerOnly && <button className="button small-button danger-quiet" onClick={() => setRemoveTarget(source)}><Trash2 size={13} />Remove</button>}
    </span>;
  }

  return <>
    <PageHeading title="Data Sources" action={<button className="button primary" onClick={() => setAddOpen(true)} disabled={ownerOnly}><Plus size={16} />Add data source</button>} />
    <ErrorBanner message={envError} />
    {!isOwner && <p className="muted small" role="note">Only the workspace owner can add, test, sync, or change data sources. Collaborators can inspect sources and their collected evidence.</p>}
    <LiveEnvironmentCard env={env} busy={envBusy} readOnly={ownerOnly} onStart={() => void setLive('start')} onStop={() => void setLive('stop')} />
    {id
      ? <DataSourceDetail key={`${id}-${detailVersion}`} id={id} notify={notify} readOnly={readOnly} isOwner={isOwner} testResult={lastTest?.sourceId === id ? lastTest.result : undefined} syncJob={syncJob} onTest={testSource} onSync={syncSource} onConfigure={setConfigure} onRemove={setRemoveTarget} onCancelJob={cancelSyncJob} />
      : <>
        <Panel>
          {page.loading ? <div className="panel-padding"><Spinner text="Loading data sources" /></div> : page.error && !page.items.length
            ? <ErrorState message={page.error} onRetry={page.refresh} />
            : !page.items.length
            ? <EmptyState title="No data sources yet" description="Add a data source to start collecting inventory, telemetry, and SBOM evidence." action={<button className="button primary" onClick={() => setAddOpen(true)} disabled={ownerOnly}><Plus size={16} />Add a data source</button>} icon={<Database size={26} />} />
            : <DataTable<DataSource> columns={[
              { key: 'name', header: 'Name', render: s => <><button className="table-link" onClick={() => { window.location.hash = `#/data-sources/${s.id}`; }}>{safeText(s.name, 'Unnamed source')}</button><small className="mono" title={safeText(s.id, '')}>{safeShort(s.id, 18)}</small></>, sortValue: s => safeText(s.name, '') },
              { key: 'kind', header: 'Kind', render: s => kindLabel(s.kind), sortValue: s => safeText(s.kind, '') },
              { key: 'status', header: 'Status', render: s => <><StatusBadge value={safeText(s.status, 'unknown')} label={safeLabel(s.status)} />{destinationRevoked(s) && <> <DestinationRevokedBadge /></>}</> },
              { key: 'last', header: 'Last success', render: s => date(s.last_success_at ?? undefined), sortValue: s => s.last_success_at ?? '' },
              { key: 'coverage', header: 'Coverage', render: s => formatCount(s.coverage?.resources), sortValue: s => sortCount(s.coverage?.resources) },
              { key: 'error', header: 'Error', render: s => typeof s.last_error === 'string' && s.last_error ? <span title={s.last_error}>{safeShort(s.last_error, 48)}</span> : '—' },
              { key: 'actions', header: 'Actions', render: s => actionButtons(s) },
            ]} rows={page.items} onRowClick={s => { window.location.hash = `#/data-sources/${s.id}`; }} emptyTitle="No data sources yet" emptyDescription="Add a data source to start collecting inventory, telemetry, and SBOM evidence." error={page.error} onRetry={page.refresh} />}
        </Panel>
        <PageControls page={page} />
        <p className="muted small">PostgreSQL destinations are approved in <a href="#/settings">Settings</a>.</p>
        <CollectionRootsPanel readOnly={readOnly} isOwner={isOwner} />
      </>}
    {lastTest && (!id || lastTest.sourceId === id) && <TestResultPanel result={lastTest.result} subtitle={lastTest.sourceName} />}
    {syncJob && <Panel title="Latest sync job"><div className="panel-padding"><JobTable jobs={[syncJob]} onCancel={cancelSyncJob} onResult={job => { if (job.result_id && syncJobSourceId) window.location.hash = `#/data-sources/${syncJobSourceId}`; }} /></div></Panel>}
    {addOpen && <AddSourceDialog onClose={closeAdd} onCreated={source => { closeAdd(); page.refresh(); notify('Data source added.'); if (source) window.location.hash = `#/data-sources/${source.id}`; }} />}
    {configure && <ConfigureDialog source={configure} onClose={closeConfigure} onSaved={() => { closeConfigure(); setDetailVersion(v => v + 1); page.refresh(); notify('Data source updated.'); }} notify={notify} />}
    {removeTarget && <Modal title="Remove this data source?" subtitle={removeTarget.name} onClose={closeRemove}><div className="modal-body"><p>Removing this source deletes its collection runs, collected resources, observations, telemetry, and SBOM scans. Inventories already promoted from it and the audit trail are kept.</p><div className="modal-actions"><button className="button" onClick={closeRemove}>Keep source</button><button className="button danger" onClick={() => void removeSource(removeTarget)} disabled={removing}>{removing ? <Spinner text="Removing" /> : 'Remove source'}</button></div></div></Modal>}
  </>;
}

function AddSourceDialog({ onClose, onCreated }: { onClose: () => void; onCreated: (source: DataSource | null) => void }) {
  const [kind, setKind] = useState('local_directory'), [name, setName] = useState('');
  const [path, setPath] = useState(''), [dsn, setDsn] = useState('');
  const [networkId, setNetworkId] = useState('');
  const [schedule, setSchedule] = useState(''), [enabled, setEnabled] = useState(true);
  const [busy, setBusy] = useState(false), [error, setError] = useState('');
  async function submit(e: FormEvent) {
    e.preventDefault(); setError('');
    if (!name.trim()) { setError('Enter a name for this data source.'); return; }
    if (needsPath(kind) && !path.trim()) { setError('Enter the path for this source kind.'); return; }
    if (kind === 'postgres_db' && !dsn.trim()) { setError('Enter the database connection string for this source.'); return; }
    let scheduleSeconds: number | undefined;
    try { scheduleSeconds = parseSchedule(schedule); } catch (err) { setError((err as Error).message); return; }
    setBusy(true);
    try {
      const created = await send<DataSource>('/data-sources', 'POST', {
        kind, name: name.trim(),
        ...(needsPath(kind) ? { path: path.trim() } : {}),
        ...(kind === 'postgres_db' ? { dsn: dsn.trim() } : {}),
        ...(kind === 'mac_docker_network' ? { docker_network_id: networkId.trim() } : {}),
        ...(scheduleSeconds !== undefined ? { schedule_seconds: scheduleSeconds } : {}),
        enabled,
      });
      onCreated(created);
    } catch (err) { setError((err as Error).message); } finally { setBusy(false); }
  }
  return <Modal title="Add data source" subtitle="Discovery is read-only. Credentials are stored encrypted and never displayed." onClose={onClose}>
    <form onSubmit={submit} className="modal-body"><ErrorBanner message={error} />
      <Field label="Kind"><select value={kind} onChange={e => { setKind(e.target.value); setPath(''); setDsn(''); setNetworkId(''); }}>{Object.entries(DATA_SOURCE_KIND_LABELS).map(([value, text]) => <option key={value} value={value}>{text}</option>)}</select></Field>
      <Field label="Name"><input value={name} required maxLength={200} placeholder="A name for this source" onChange={e => setName(e.target.value)} /></Field>
      {needsPath(kind) && <Field label="Path" hint="Path must be under an approved collection root (see Approved collection roots below)."><input value={path} required maxLength={1000} placeholder="/path/to/source" onChange={e => setPath(e.target.value)} /></Field>}
      {kind === 'postgres_db' && <Field label="Connection string" hint="PostgreSQL connection string. Credentials are stored encrypted and never displayed."><input value={dsn} required maxLength={1000} placeholder="postgresql://…" onChange={e => setDsn(e.target.value)} /></Field>}
      {kind === 'mac_docker_network' && <Field label="Docker network ID" hint="Full ID of an internal bridge network you own."><input value={networkId} required pattern="[0-9a-f]{64}" maxLength={64} onChange={e => setNetworkId(e.target.value)} /></Field>}
      {kind === 'mac_local_directory' && <p className="muted small">Reads local user and group records and direct memberships.</p>}
      {kind === 'mac_service_identity' && <p className="muted small">Reads launchd service records in the system domain: label, program, and the user and group each service runs as.</p>}
      {kind === 'mac_interfaces' && <p className="muted small">Reads local interface addresses and prefix lengths.</p>}
      {kind === 'mac_process_identity' && <p className="muted small">Observes the collection process’s user and group IDs.</p>}
      {kind === 'mac_listeners' && <p className="muted small">Observes TCP listening sockets in the collection process.</p>}
      {(kind === 'vuln_intel' || kind === 'container_env') && <p className="muted small">This kind needs no path or connection string.</p>}
      <Field label="Schedule (seconds)" hint="0 means manual only; otherwise 60 to 31536000 seconds."><input type="number" min={0} max={MAX_SCHEDULE_SECONDS} value={schedule} placeholder="0 for manual only" onChange={e => setSchedule(e.target.value)} /></Field>
      <label className="check-row"><input type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)} />Enabled</label>
      <p className="muted small">Discovery is read-only. Credentials are stored encrypted and never displayed.</p>
      <div className="modal-actions"><button type="button" className="button" onClick={onClose}>Cancel</button><button className="button primary" disabled={busy}>{busy ? <Spinner text="Adding source" /> : <><Plus size={16} />Add data source</>}</button></div>
    </form>
  </Modal>;
}

function ConfigureDialog({ source, onClose, onSaved, notify }: { source: DataSource; onClose: () => void; onSaved: () => void; notify: (message: string) => void }) {
  const [name, setName] = useState('');
  const [schedule, setSchedule] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [loading, setLoading] = useState(true), [loadError, setLoadError] = useState('');
  const [busy, setBusy] = useState(false), [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    api<DataSource>(`/data-sources/${source.id}`, { signal: controller.signal })
      .then(fresh => {
        if (controller.signal.aborted) return;
        setName(fresh.name); setSchedule(String(fresh.schedule_seconds)); setEnabled(fresh.enabled); setLoading(false);
      })
      .catch(e => { if (!controller.signal.aborted && (e as Error).name !== 'AbortError') { setLoadError((e as Error).message); setLoading(false); } });
    return () => controller.abort();
  }, [source.id]);
  async function submit(e: FormEvent) {
    e.preventDefault(); setError('');
    if (!name.trim()) { setError('Enter a name for this data source.'); return; }
    let scheduleSeconds: number;
    try { scheduleSeconds = parseSchedule(schedule) ?? 0; } catch (err) { setError((err as Error).message); return; }
    setBusy(true);
    try { await send<DataSource>(`/data-sources/${source.id}`, 'PUT', { name: name.trim(), schedule_seconds: scheduleSeconds, enabled }); onSaved(); }
    catch (err) { setError((err as Error).message); notify((err as Error).message); } finally { setBusy(false); }
  }
  if (loading) return <Modal title="Configure data source" subtitle={`${kindLabel(source.kind)} · ${source.id.slice(0, 12)}`} onClose={onClose}><div className="modal-body"><Spinner text="Loading data source" /></div></Modal>;
  if (loadError) return <Modal title="Configure data source" subtitle={`${kindLabel(source.kind)} · ${source.id.slice(0, 12)}`} onClose={onClose}><div className="modal-body"><ErrorBanner message={loadError} /><div className="modal-actions"><button type="button" className="button" onClick={onClose}>Close</button></div></div></Modal>;
  return <Modal title="Configure data source" subtitle={`${kindLabel(source.kind)} · ${source.id.slice(0, 12)}`} onClose={onClose}>
    <form onSubmit={submit} className="modal-body"><ErrorBanner message={error} />
      <Field label="Name"><input value={name} required maxLength={200} onChange={e => setName(e.target.value)} /></Field>
      <Field label="Schedule (seconds)" hint="0 means manual only; otherwise 60 to 31536000 seconds."><input type="number" min={0} max={MAX_SCHEDULE_SECONDS} value={schedule} onChange={e => setSchedule(e.target.value)} /></Field>
      <label className="check-row"><input type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)} />Enabled</label>
      <p className="muted small">Discovery is read-only. Credentials are stored encrypted and never displayed.</p>
      <div className="modal-actions"><button type="button" className="button" onClick={onClose}>Cancel</button><button className="button primary" disabled={busy}>{busy ? <Spinner text="Saving" /> : 'Save changes'}</button></div>
    </form>
  </Modal>;
}

function CollectionRootsPanel({ readOnly, isOwner }: { readOnly?: boolean; isOwner?: boolean }) {
  const [roots, setRoots] = useState<CollectionRoot[]>([]);
  const [defaults, setDefaults] = useState<{ path: string; label: string }[]>([]);
  const [loading, setLoading] = useState(true), [error, setError] = useState('');
  const [path, setPath] = useState(''), [busy, setBusy] = useState(false), [removing, setRemoving] = useState('');
  const [removeRootTarget, setRemoveRootTarget] = useState<CollectionRoot | null>(null);
  const canManage = !readOnly && isOwner;
  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true); setError('');
    try {
      const result = await api<{ items: CollectionRoot[]; defaults: { path: string; label: string }[] }>('/collection-roots', { signal });
      setRoots(result.items); setDefaults(result.defaults ?? []);
    } catch (e) { if ((e as Error).name !== 'AbortError') setError((e as Error).message); }
    finally { setLoading(false); }
  }, []);
  useEffect(() => { const controller = new AbortController(); void load(controller.signal); return () => controller.abort(); }, [load]);
  async function addRoot(e: FormEvent) {
    e.preventDefault(); setError('');
    if (!path.trim()) { setError('Enter a path for the approved root.'); return; }
    setBusy(true);
    try { await send('/collection-roots', 'POST', { path: path.trim() }); setPath(''); await load(); }
    catch (err) { setError((err as Error).message); } finally { setBusy(false); }
  }
  async function removeRoot(root: CollectionRoot) {
    setRemoving(root.id); setError('');
    try { await send(`/collection-roots/${root.id}`, 'DELETE'); setRemoveRootTarget(null); await load(); }
    catch (err) { setError((err as Error).message); } finally { setRemoving(''); }
  }
  return <Panel title="Approved collection roots" subtitle="Filesystem sources must live under an approved root.">
    <div className="panel-padding"><ErrorBanner message={error} />
      {loading ? <Spinner text="Loading approved roots" /> : <>
        {!roots.length && !defaults.length
          ? error
            ? <ErrorState message={error} onRetry={() => void load()} />
            : <p className="muted small">No approved collection roots yet.</p>
          : <>
            {defaults.map(d => <div key={d.path} className="settings-feature"><div><h3 className="mono break-word">{d.path}</h3><p>{d.label} · Default</p></div></div>)}
            {roots.map(r => <div key={r.id} className="settings-feature"><div><h3 className="mono break-word">{r.path}</h3><p>{r.created_by ? `Added by ${r.created_by}` : 'Added by the workspace owner'}{r.created_at ? ` · ${date(r.created_at)}` : ''}</p></div>{canManage && <button className="button small-button danger-quiet" onClick={() => setRemoveRootTarget(r)} disabled={removing === r.id}>{removing === r.id ? <Spinner text="Removing" /> : 'Remove'}</button>}</div>)}
          </>}
        {canManage
          ? <form onSubmit={addRoot}><div className="table-toolbar"><Field label="Path"><input value={path} required maxLength={1000} placeholder="/path/to/approved/root" onChange={e => setPath(e.target.value)} disabled={busy} /></Field><button className="button primary" disabled={busy}>{busy ? <Spinner text="Adding root" /> : 'Add root'}</button></div></form>
          : <p className="muted small">Only the workspace owner can add or remove approved collection roots.</p>}
        {removeRootTarget && <Modal title="Remove this approved root?" subtitle={removeRootTarget.path} onClose={() => setRemoveRootTarget(null)}><div className="modal-body"><p>Removing this root means filesystem sources can no longer be created or collected under it. Existing data sources are not deleted.</p><div className="modal-actions"><button className="button" onClick={() => setRemoveRootTarget(null)}>Keep root</button><button className="button danger" onClick={() => void removeRoot(removeRootTarget)} disabled={removing === removeRootTarget.id}>{removing === removeRootTarget.id ? <Spinner text="Removing" /> : 'Remove root'}</button></div></div></Modal>}
      </>}
    </div>
  </Panel>;
}

function DataSourceDetail({ id, notify, readOnly, isOwner, testResult, syncJob, onTest, onSync, onConfigure, onRemove, onCancelJob }: {
  id: string; notify: (message: string) => void; readOnly?: boolean; isOwner?: boolean; testResult?: TestResult; syncJob: Job | null;
  onTest: (source: DataSource) => Promise<void>; onSync: (source: DataSource) => Promise<void>;
  onConfigure: (source: DataSource) => void; onRemove: (source: DataSource) => void;
  onCancelJob: (jobId: string) => Promise<void>;
}) {
  const ownerOnly = readOnly || !isOwner;
  const [source, setSource] = useState<DataSource | null>(null);
  const [error, setError] = useState(''), [loading, setLoading] = useState(true);
  const [tab, setTab] = useState('runs');
  const [kindFilter, setKindFilter] = useState(''), [changeFilter, setChangeFilter] = useState('');
  const [telemetry, setTelemetry] = useState<TelemetryEvent[]>([]);
  const [telemetryError, setTelemetryError] = useState('');
  const [telemetryVersion, setTelemetryVersion] = useState(0);
  const [scans, setScans] = useState<SbomScan[]>([]);
  const [scanError, setScanError] = useState('');
  const [selectedScanId, setSelectedScanId] = useState('');
  const [selectedScan, setSelectedScan] = useState<SbomScan | null>(null);
  const [scanTarget, setScanTarget] = useState(''), [scanOffline, setScanOffline] = useState(false), [scanBusy, setScanBusy] = useState(false);
  const targetRef = useRef<HTMLInputElement>(null);
  const resourceParams = new URLSearchParams();
  if (kindFilter) resourceParams.set('kind', kindFilter);
  if (changeFilter) resourceParams.set('change', changeFilter);
  const runsPage = useCollectionPage<CollectionRun>(`/data-sources/${id}/runs`);
  const resourcesPage = useCollectionPage<CollectedResource>(`/data-sources/${id}/resources${resourceParams.toString() ? `?${resourceParams}` : ''}`);

  const refreshingRef = useRef(false);
  const loadSource = useCallback(async (signal?: AbortSignal, opts?: { silent?: boolean }) => {
    // Silent background refetches must not touch `loading`: setting it
    // unmounts the detail into the "Opening data source" spinner, which
    // would reset the active tab and scroll position on every poll.
    // A silent refetch only replaces `source` on success; on failure the
    // last good snapshot stays on screen and the error banner surfaces.
    const silent = opts?.silent === true;
    if (refreshingRef.current) return;
    refreshingRef.current = true;
    if (!silent) { setLoading(true); setError(''); }
    try { setSource(await api<DataSource>(`/data-sources/${id}`, { signal })); }
    catch (e) { if ((e as Error).name !== 'AbortError') setError((e as Error).message); }
    finally { refreshingRef.current = false; if (!silent) setLoading(false); }
  }, [id]);
  useEffect(() => { const controller = new AbortController(); void loadSource(controller.signal); return () => controller.abort(); }, [loadSource]);
  // Observation 1 (stale detail render): the detail loaded its source once
  // on mount and kept that snapshot across hash-only navigation, so an
  // API-side revoke (e.g. a PostgreSQL destination revoked in Settings)
  // left the banner/badge missing and Test/Sync enabled until a full
  // reload. Refetch the source — silently, so the tab, scroll position,
  // and any in-progress test/sync state (owned by the parent) are kept —
  // on window focus, on hash-only navigation, and on the same 5 s
  // visible-tab interval App.tsx uses for the overview refresh.
  useEffect(() => {
    const refresh = () => { if (document.visibilityState === 'visible') void loadSource(undefined, { silent: true }); };
    const timer = window.setInterval(refresh, 5000);
    window.addEventListener('focus', refresh);
    window.addEventListener('hashchange', refresh);
    return () => { window.clearInterval(timer); window.removeEventListener('focus', refresh); window.removeEventListener('hashchange', refresh); };
  }, [loadSource]);
  useEffect(() => {
    const controller = new AbortController();
    setTelemetryError('');
    // The server lists all telemetry with no source filter, so the source
    // filter is applied client-side over the fetched pages.
    collection<TelemetryEvent>('/telemetry', { signal: controller.signal })
      .then(r => { if (!controller.signal.aborted) setTelemetry(r.items.filter(t => t.source_id === id)); })
      .catch(e => { if (!controller.signal.aborted && (e as Error).name !== 'AbortError') setTelemetryError((e as Error).message); });
    return () => controller.abort();
  }, [id, telemetryVersion]);
  const loadScans = useCallback(async () => {
    setScanError('');
    try { setScans((await collection<SbomScan>('/sbom-scans')).items.filter(s => s.source_id === id)); }
    catch (e) { setScanError((e as Error).message); }
  }, [id]);
  useEffect(() => { void loadScans(); }, [loadScans]);
  useEffect(() => {
    setSelectedScan(null);
    if (!selectedScanId) return;
    const scanId = selectedScanId;
    const controller = new AbortController();
    let timer: number | undefined;
    async function refreshScan() {
      try {
        const scan = await api<SbomScan>(`/sbom-scans/${encodeURIComponent(scanId)}`, {
          signal: controller.signal,
        });
        if (controller.signal.aborted) return;
        setSelectedScan(scan);
        setScans(previous => previous.map(item => item.id === scan.id ? scan : item));
        if (scan.status === 'queued' || scan.status === 'running') {
          timer = window.setTimeout(() => void refreshScan(), 1000);
        }
      } catch (error) {
        if (!controller.signal.aborted) setScanError((error as Error).message);
      }
    }
    void refreshScan();
    return () => {
      controller.abort();
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [selectedScanId]);

  const resourceKinds = useMemo(() => [...new Set(resourcesPage.items.map(r => r.kind).filter((k): k is string => typeof k === 'string'))].sort(), [resourcesPage.items]);
  const resources = useMemo(() => resourcesPage.items.filter(r => (!kindFilter || r.kind === kindFilter) && (!changeFilter || r.last_change === changeFilter)), [resourcesPage.items, kindFilter, changeFilter]);
  async function startScan(e: FormEvent) {
    e.preventDefault();
    if (!scanTarget.trim()) { setScanError('Enter a directory or SBOM file path to scan.'); return; }
    setScanBusy(true); setScanError('');
    try {
      const created = await send<SbomScan>('/sbom-scans', 'POST', { source_id: id, target: scanTarget.trim(), offline: scanOffline });
      setScanTarget(''); await loadScans(); setSelectedScanId(created.id); notify('SBOM scan started.');
    } catch (err) { setScanError((err as Error).message); notify((err as Error).message); } finally { setScanBusy(false); }
  }
  function syncNow() { if (source) void onSync(source); }

  if (loading) return <div className="page-loading"><Spinner text="Opening data source" /></div>;
  if (!source) return <><button className="back-button" onClick={() => { window.location.hash = '#/data-sources'; }}><ArrowLeft size={16} />Data sources</button><ErrorBanner message={error || 'This data source could not be loaded.'} onRetry={() => void loadSource()} /></>;
  return <>
    <button className="back-button" onClick={() => { window.location.hash = '#/data-sources'; }}><ArrowLeft size={16} />Data sources</button>
    <PageHeading title={source.name} description={`${kindLabel(source.kind)} · ${safeLabel(source.status)} · created ${date(source.created_at)}`} action={<>
      <button className="button" disabled={ownerOnly || destinationRevoked(source)} title={revokedTestSyncTitle(source) || undefined} onClick={() => void onTest(source)}><Play size={16} />Test</button>
      <button className="button" disabled={ownerOnly || destinationRevoked(source)} title={revokedTestSyncTitle(source) || undefined} onClick={() => void onSync(source)}><RefreshCw size={16} />Sync</button>
      <button className="button" disabled={ownerOnly} onClick={() => onConfigure(source)}><Settings2 size={16} />Configure</button>
      {!ownerOnly && <button className="button danger-quiet" onClick={() => onRemove(source)}><Trash2 size={16} />Remove</button>}
    </>} />
    <ErrorBanner message={error} />
    {destinationRevoked(source) && <div className="error-banner" role="alert">This source's PostgreSQL destination was revoked or was never approved. Test and sync are disabled until the destination is approved again in Settings.</div>}
    <div className="metrics compact-metrics">
      <Stat name="Coverage resources" value={formatCount(source.coverage?.resources)} />
      <Stat name="Schedule" value={source.schedule_seconds === 0 ? 'Manual only' : typeof source.schedule_seconds === 'number' && Number.isFinite(source.schedule_seconds) ? `Every ${source.schedule_seconds.toLocaleString()} s` : 'Unknown'} />
      <Stat name="Enabled" value={source.enabled ? 'Yes' : 'No'} />
      <Stat name="Last success" value={source.last_success_at ? date(source.last_success_at) : 'Never'} />
    </div>
    {typeof source.last_error === 'string' && source.last_error && <div className="error-banner" role="alert"><span title={source.last_error}>{source.last_error}</span></div>}
    {testResult && <TestResultPanel result={normalizeTestResult(testResult)} />}
    {syncJob && <Panel title="Latest sync job"><div className="panel-padding"><JobTable jobs={[syncJob]} onCancel={onCancelJob} onResult={() => { setTab('runs'); runsPage.refresh(); }} /></div></Panel>}
    <Panel>
      <Tabs tabs={[
        { key: 'runs', name: 'Runs', count: runsPage.items.length },
        { key: 'resources', name: 'Resources', count: resources.length },
        { key: 'telemetry', name: 'Telemetry', count: telemetry.length },
        { key: 'sbom', name: 'SBOM', count: scans.length },
      ]} active={tab} onChange={setTab} />
      {tab === 'runs' && <>
        {runsPage.loading ? <div className="panel-padding"><Spinner text="Loading runs" /></div> : runsPage.error && !runsPage.items.length
          ? <ErrorState message={runsPage.error} onRetry={runsPage.refresh} />
          : !runsPage.items.length
          ? <EmptyState title="No collection runs yet" description="Sync this source to record its first collection run." action={<button className="button primary" onClick={syncNow} disabled={ownerOnly || destinationRevoked(source)} title={revokedTestSyncTitle(source) || undefined}><RefreshCw size={16} />Sync now</button>} />
          : <DataTable<CollectionRun> columns={[
            { key: 'started', header: 'Started', render: r => date(r.started_at), sortValue: r => r.started_at },
            { key: 'status', header: 'Status', render: r => <StatusBadge value={safeText(r.status, 'unknown')} /> },
            { key: 'discovered', header: 'Discovered', render: r => formatNullableCount(r.discovered), sortValue: r => sortCount(r.discovered) },
            { key: 'new', header: 'New', render: r => formatNullableCount(r.new_count), sortValue: r => sortCount(r.new_count) },
            { key: 'changed', header: 'Changed', render: r => formatNullableCount(r.changed_count), sortValue: r => sortCount(r.changed_count) },
            { key: 'removed', header: 'Removed', render: r => formatNullableCount(r.removed_count), sortValue: r => sortCount(r.removed_count) },
            { key: 'reassessment', header: 'Reassessment needed', render: r => r.summary?.reassessment_needed ? 'Yes' : 'No' },
            { key: 'inventory', header: 'Inventory', render: r => r.inventory_id ? <a href={`#/inventories/${r.inventory_id}`}>View inventory</a> : '—' },
            { key: 'error', header: 'Error', render: r => typeof r.error === 'string' && r.error ? <span title={r.error}>{safeShort(r.error, 48)}</span> : '—' },
          ]} rows={runsPage.items} emptyTitle="No collection runs yet" emptyDescription="Sync this source to record its first collection run." error={runsPage.error} onRetry={runsPage.refresh} />}
        <PageControls page={runsPage} />
      </>}
      {tab === 'resources' && <>
        <div className="panel-padding"><Toolbar filters={<>
          <SelectFilter label="Kind" value={kindFilter} onChange={setKindFilter} options={[{ value: '', label: 'All kinds' }, ...resourceKinds.map(k => ({ value: k, label: label(k) }))]} />
          <SelectFilter label="Change" value={changeFilter} onChange={setChangeFilter} options={[{ value: '', label: 'All changes' }, ...(['new', 'changed', 'unchanged', 'removed'] as const).map(v => ({ value: v, label: label(v) }))]} />
        </>} resultCount={`${resources.length} shown`} /></div>
        {resourcesPage.loading ? <div className="panel-padding"><Spinner text="Loading resources" /></div> : resourcesPage.error && !resourcesPage.items.length
          ? <ErrorState message={resourcesPage.error} onRetry={resourcesPage.refresh} />
          : !resources.length
          ? <EmptyState title="No resources collected" description="Sync this source to collect resources, or try different kind and change filters." action={<button className="button primary" onClick={syncNow} disabled={ownerOnly || destinationRevoked(source)} title={revokedTestSyncTitle(source) || undefined}><RefreshCw size={16} />Sync now</button>} />
          : <DataTable<CollectedResource> columns={[
            { key: 'name', header: 'Name', render: r => <>{safeText(r.name, 'Unnamed resource')}<small className="mono" title={safeText(r.external_id, '')}>{safeShort(r.external_id, 42)}</small></>, sortValue: r => safeText(r.name, '') },
            { key: 'kind', header: 'Kind', render: r => safeLabel(r.kind), sortValue: r => safeText(r.kind, '') },
            { key: 'change', header: 'Last change', render: r => <StatusBadge value={safeText(r.last_change, 'unknown')} /> },
            { key: 'first', header: 'First seen', render: r => date(r.first_seen_at), sortValue: r => r.first_seen_at },
            { key: 'last', header: 'Last seen', render: r => date(r.last_seen_at), sortValue: r => r.last_seen_at },
            { key: 'sha', header: 'Content SHA-256', render: r => <span className="mono" title={safeText(r.content_sha256, '')}>{safeShort(r.content_sha256, 18)}</span> },
          ]} rows={resources} emptyTitle="No resources collected" emptyDescription="Sync this source to collect resources, or try different kind and change filters." error={resourcesPage.error} onRetry={resourcesPage.refresh} />}
        <PageControls page={resourcesPage} />
      </>}
      {tab === 'telemetry' && <>
        <ErrorBanner message={telemetryError} />
        {telemetryError && !telemetry.length
          ? <ErrorState message={telemetryError} onRetry={() => setTelemetryVersion(v => v + 1)} />
          : !telemetry.length
          ? <EmptyState title="No telemetry for this source" description="Telemetry is collected by syncing this source. Events from other sources are not shown here." action={<button className="button primary" onClick={syncNow} disabled={ownerOnly || destinationRevoked(source)} title={revokedTestSyncTitle(source) || undefined}><RefreshCw size={16} />Sync now</button>} />
          : <DataTable<TelemetryEvent> columns={[
            { key: 'created', header: 'Recorded', render: t => date(t.created_at), sortValue: t => t.created_at },
            { key: 'kind', header: 'Kind', render: t => <StatusBadge value={safeText(t.kind, 'unknown')} /> },
            { key: 'message', header: 'Message', render: t => <span title={safeText(t.message, '')}>{safeShort(t.message, 100)}</span> },
            { key: 'resource', header: 'Resource', render: t => t.resource_id ? <span className="mono" title={t.resource_id}>{safeShort(t.resource_id, 22)}</span> : '—' },
            { key: 'details', header: 'Details', render: t => <JsonView value={t.details} title="Details" /> },
          ]} rows={telemetry} emptyTitle="No telemetry for this source" emptyDescription="Telemetry is collected by syncing this source." error={telemetryError} onRetry={() => setTelemetryVersion(v => v + 1)} />}
      </>}
      {tab === 'sbom' && <>
        <ErrorBanner message={scanError} />
        <form onSubmit={startScan} className="panel-padding"><div className="table-toolbar">
          <Field label="Scan target" hint="Directory path or SBOM file path."><input ref={targetRef} value={scanTarget} required maxLength={1000} placeholder="/path/to/app or sbom.json" onChange={e => setScanTarget(e.target.value)} /></Field>
          <label className="check-row"><input type="checkbox" checked={scanOffline} onChange={e => setScanOffline(e.target.checked)} />Offline (no advisory fetch)</label>
          <button className="button primary" disabled={scanBusy || readOnly}>{scanBusy ? <Spinner text="Starting scan" /> : 'Start scan'}</button>
        </div></form>
        {!scans.length
          ? scanError
            ? <ErrorState message={scanError} onRetry={loadScans} />
            : <EmptyState title="No SBOM scans yet" description="Start a scan of a directory or SBOM file to record components and advisory findings." action={<button className="button primary" onClick={() => targetRef.current?.focus()} disabled={readOnly}>Start a scan</button>} />
          : <DataTable<SbomScan> columns={[
            { key: 'target', header: 'Target', render: s => <span title={safeText(s.target, '')}>{safeShort(s.target, 48)}</span>, sortValue: s => safeText(s.target, '') },
            { key: 'tool', header: 'Tool', render: s => <>{safeText(s.tool)}<small>{safeText(s.tool_version, 'Unknown version')}</small></>, sortValue: s => safeText(s.tool, '') },
            { key: 'status', header: 'Status', render: s => <StatusBadge value={safeText(s.status, 'unknown')} /> },
            { key: 'components', header: 'Components', render: s => formatNullableCount(s.component_count), sortValue: s => sortCount(s.component_count) },
            { key: 'findings', header: 'Findings', render: s => formatNullableCount(s.finding_count), sortValue: s => sortCount(s.finding_count) },
            { key: 'created', header: 'Created', render: s => date(s.created_at), sortValue: s => s.created_at },
          ]} rows={scans} onRowClick={s => setSelectedScanId(s.id)} emptyTitle="No SBOM scans yet" emptyDescription="Start a scan of a directory or SBOM file to record components and advisory findings." error={scanError} onRetry={loadScans} />}
        {selectedScan && <div className="panel-padding"><SbomScanDetail scan={selectedScan} /></div>}
      </>}
    </Panel>
  </>;
}
