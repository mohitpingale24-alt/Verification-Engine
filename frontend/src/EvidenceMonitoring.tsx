import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Clock3, RefreshCw, ShieldAlert } from 'lucide-react';
import { api, collection } from './api';
import { Badge, date, Empty, ErrorBanner, Field, JsonView, Panel, Spinner, Success, Values } from './components';
import type { Job, Snapshot } from './types';

export interface EvidenceSource {
  id: string; name: string; account_id: string; regions: string[]; latest_sequence: number; created_at: string;
}
export interface EvidenceSubmission {
  id: string; source_id: string; sequence: number; inventory_id: string; idempotency_key: string;
  payload_sha256: string; created_at: string; replayed?: boolean;
}
export interface EvidenceMonitor {
  id: string; analysis_id: string; source_id: string; interval_seconds: number; max_snapshot_age_seconds: number;
  enabled: boolean; revision: number; next_due_at: string | null; active_job_id: string | null;
  created_at: string; updated_at: string; last_error?: string | null;
}
export interface EvidenceMonitorRun {
  id: string; monitor_id: string; job_id: string; submission_id: string; review_id: string | null;
  status: string; monitor_revision: number; policy: Record<string, unknown>; created_at: string;
  finished_at: string | null; job: Job; review_status: string | null;
}

function wholeSeconds(value: string, minimum: number, label: string) {
  if (!/^[1-9]\d*$/.test(value.trim()) || !Number.isSafeInteger(Number(value)) || Number(value) < minimum || Number(value) > 31536000) {
    throw new Error(`${label} needs a whole number between ${minimum} and 31536000 seconds.`);
  }
  return Number(value);
}

export function evidenceMonitorRequest(sourceId: string, interval: string, age: string, enabled: boolean) {
  if (!sourceId.trim()) throw new Error('Choose the evidence source for this monitor.');
  if (typeof enabled !== 'boolean') throw new Error('Choose whether the monitor is enabled.');
  return { source_id: sourceId, interval_seconds: wholeSeconds(interval, 10, 'Review interval'), max_snapshot_age_seconds: wholeSeconds(age, 1, 'Maximum inventory age'), enabled };
}

export function evidenceMonitorUpdate(monitor: EvidenceMonitor, interval: string, age: string, enabled: boolean) {
  if (!Number.isSafeInteger(monitor.revision) || monitor.revision < 1) throw new Error('The saved monitor revision is unavailable. Refresh monitoring before saving.');
  const { source_id: _source, ...body } = evidenceMonitorRequest(monitor.source_id, interval, age, enabled);
  return { body, headers: { 'If-Match': String(monitor.revision) } };
}

export function evidenceSourceRequest(name: string, inventory?: Snapshot) {
  if (!name.trim()) throw new Error('Enter a name for this evidence source.');
  if (!inventory) throw new Error('Choose a saved inventory to declare the source account and regions.');
  return { name: name.trim(), account_id: inventory.account_id, regions: [...inventory.regions] };
}

function sameScope(source: EvidenceSource, inventory: Snapshot) {
  const regions = (values: string[]) => [...new Set(values)].sort();
  return source.account_id === inventory.account_id && JSON.stringify(regions(source.regions)) === JSON.stringify(regions(inventory.regions));
}

export interface SubmissionAttempt { sourceId: string; inventoryId: string; key: string }
export function evidenceSubmissionRequest(source: EvidenceSource | undefined, inventory: Snapshot | undefined, previous?: SubmissionAttempt) {
  if (!source) throw new Error('Choose the source receiving this inventory.');
  if (!inventory) throw new Error('Choose the saved inventory to submit.');
  if (!sameScope(source, inventory)) throw new Error('The inventory account and complete region set must match the selected source.');
  const attempt = previous?.sourceId === source.id && previous.inventoryId === inventory.id
    ? previous : { sourceId: source.id, inventoryId: inventory.id, key: crypto.randomUUID() };
  return { attempt, body: { inventory_id: inventory.id, idempotency_key: attempt.key } };
}

export function EvidenceMonitorRunResult({ run, analysisId }: { run: EvidenceMonitorRun; analysisId: string }) {
  return <section className="form-section">
    <div className="evidence-heading"><h4>Review job · {date(run.created_at)}</h4><Badge value={run.status} /></div>
    <Values value={{ submitted_evidence: run.submission_id, monitor_revision: run.monitor_revision, finished_at: run.finished_at }} />
    {run.job && <><h4>Saved job</h4><Badge value={run.job.status} /><p className="muted small">{run.job.message}</p>{run.job.error && <ErrorBanner message={run.job.error} />}</>}
    {run.review_status && <><h4>Saved review conclusion</h4><Badge value={run.review_status} /></>}
    {run.review_id && <a className="button small-button" href={`/api/analyses/${encodeURIComponent(analysisId)}/evidence-reviews/${encodeURIComponent(run.review_id)}/export`}>Download review with inputs</a>}
    <JsonView title="Frozen policy used by this job" value={run.policy} />
    <JsonView title="Full saved monitor run" value={run} />
  </section>;
}

export function EvidenceMonitorSummary({ monitor, source }: { monitor: EvidenceMonitor; source?: EvidenceSource }) {
  return <>
    <div className="evidence-heading"><div><h3>{source?.name ?? monitor.source_id}</h3><Badge value={monitor.enabled ? 'enabled' : 'paused'} /></div><span className="muted small">Saved revision {monitor.revision}</span></div>
    <Values value={{ latest_accepted_sequence: source?.latest_sequence, next_review_due: monitor.next_due_at, active_job: monitor.active_job_id }} />
    {monitor.last_error && <p className="muted small">Last scheduling message: {monitor.last_error}</p>}
  </>;
}

function SourceSubmissionHistory({ source }: { source: EvidenceSource }) {
  const [submissions, setSubmissions] = useState<EvidenceSubmission[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    const controller = new AbortController(); setLoading(true); setError('');
    void collection<EvidenceSubmission>(`/evidence-sources/${encodeURIComponent(source.id)}/submissions`, { signal: controller.signal }).then(history => {
      if (!controller.signal.aborted) setSubmissions(history.items);
    }).catch(failure => { if (!controller.signal.aborted) setError((failure as Error).message); }).finally(() => {
      if (!controller.signal.aborted) setLoading(false);
    });
    return () => controller.abort();
  }, [source.id, retry]);
  return <section className="form-section">
    <h3>{source.name} · submission history</h3>
    <Values value={{ account: source.account_id, regions: source.regions, latest_accepted_sequence: source.latest_sequence }} />
    <ErrorBanner message={error} onRetry={() => setRetry(value => value + 1)} />
    {loading ? <Spinner text="Loading complete source submission history" /> : !error && (!submissions.length ? <p className="muted small">This source has no accepted evidence yet. A monitor will wait for an explicit submission.</p> : submissions.map(submission => <section key={submission.id} className="form-section"><h4>Sequence {submission.sequence} · {date(submission.created_at)}</h4><Values value={{ saved_inventory: submission.inventory_id, payload_sha256: submission.payload_sha256 }} /><JsonView title="Saved source submission" value={submission} /></section>))}
  </section>;
}

export function MonitorRecord({ monitor, source, onSaved, readOnly = false }: { monitor: EvidenceMonitor; source?: EvidenceSource; onSaved: () => Promise<void>; readOnly?: boolean }) {
  const [interval, setInterval] = useState(String(monitor.interval_seconds));
  const [age, setAge] = useState(String(monitor.max_snapshot_age_seconds));
  const [enabled, setEnabled] = useState(monitor.enabled);
  const [runs, setRuns] = useState<EvidenceMonitorRun[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [historyError, setHistoryError] = useState('');
  const controllers = useRef(new Set<AbortController>());
  const generation = useRef(0);
  const path = `/evidence-monitors/${encodeURIComponent(monitor.id)}`;
  const load = useCallback(async () => {
    const controller = new AbortController(); controllers.current.add(controller);
    const current = ++generation.current;
    setLoading(true); setHistoryError('');
    try {
      const history = await collection<EvidenceMonitorRun>(`${path}/runs`, { signal: controller.signal });
      if (!controller.signal.aborted && current === generation.current) setRuns(history.items);
    } catch (failure) {
      if (!controller.signal.aborted && current === generation.current) setHistoryError((failure as Error).message);
    } finally {
      controllers.current.delete(controller);
      if (!controller.signal.aborted && current === generation.current) setLoading(false);
    }
  }, [path]);
  useEffect(() => {
    void load(); const active = controllers.current;
    return () => { ++generation.current; for (const controller of active) controller.abort(); active.clear(); };
  }, [load]);

  async function save(event: FormEvent) {
    event.preventDefault(); setError('');
    let request: ReturnType<typeof evidenceMonitorUpdate>;
    try { request = evidenceMonitorUpdate(monitor, interval, age, enabled); }
    catch (failure) { setError((failure as Error).message); return; }
    const controller = new AbortController(); controllers.current.add(controller); setBusy(true);
    let saved = false;
    try {
      await api<EvidenceMonitor>(path, { method: 'PUT', headers: request.headers, body: JSON.stringify(request.body), signal: controller.signal });
      saved = true;
      if (!controller.signal.aborted) await onSaved();
    } catch (failure) {
      if (!controller.signal.aborted) setError(saved ? `The monitor was saved, but its updated record could not be loaded. Refresh monitoring. ${(failure as Error).message}` : (failure as Error).message);
    } finally {
      controllers.current.delete(controller);
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return <section className="form-section">
    <EvidenceMonitorSummary monitor={monitor} source={source} />
    <form onSubmit={save}>
      <ErrorBanner message={error} />
      <div className="form-grid">
        <Field label="Review interval (seconds)"><input type="number" required min="10" max="31536000" step="1" value={interval} disabled={busy || readOnly} onChange={event => setInterval(event.target.value)} /></Field>
        <Field label="Maximum inventory age (seconds)"><input type="number" required min="1" max="31536000" step="1" value={age} disabled={busy || readOnly} onChange={event => setAge(event.target.value)} /></Field>
      </div>
      <label className="check-row"><input type="checkbox" checked={enabled} disabled={busy || readOnly} onChange={event => setEnabled(event.target.checked)} /><span>Enable scheduled reviews</span></label>
      <p className="muted small">Pausing stops future jobs. Reviews already queued or running finish using their frozen inputs and policy.</p>
      <button className="button" disabled={busy || readOnly}>{busy ? <Spinner text="Saving monitor" /> : 'Save monitor settings'}</button>
    </form>
    <div className="evidence-heading"><h4>Complete review job history</h4><button type="button" className="button small-button" disabled={loading || busy} onClick={() => void load()}><RefreshCw size={15} />Refresh jobs</button></div>
    <ErrorBanner message={historyError} onRetry={() => void load()} />
    {loading ? <Spinner text="Loading complete review job history" /> : !historyError && (!runs.length ? <p className="muted small">No review jobs have been recorded for this monitor.</p> : runs.map(run => <EvidenceMonitorRunResult key={run.id} run={run} analysisId={monitor.analysis_id} />))}
    <JsonView title="Full saved monitor configuration" value={monitor} />
  </section>;
}

export function EvidenceMonitoring({ analysisId, readOnly = false }: { analysisId: string; readOnly?: boolean }) {
  return <EvidenceMonitoringWorkspace key={analysisId} analysisId={analysisId} readOnly={readOnly} />;
}

function EvidenceMonitoringWorkspace({ analysisId, readOnly = false }: { analysisId: string; readOnly?: boolean }) {
  const [inventories, setInventories] = useState<Snapshot[]>([]);
  const [sources, setSources] = useState<EvidenceSource[]>([]);
  const [monitors, setMonitors] = useState<EvidenceMonitor[]>([]);
  const [sourceName, setSourceName] = useState('');
  const [scopeInventory, setScopeInventory] = useState('');
  const [submissionSource, setSubmissionSource] = useState('');
  const [submissionInventory, setSubmissionInventory] = useState('');
  const [monitorSource, setMonitorSource] = useState('');
  const [interval, setInterval] = useState('');
  const [age, setAge] = useState('');
  const [enabled, setEnabled] = useState(false);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [historyVersion, setHistoryVersion] = useState(0);
  const controllers = useRef(new Set<AbortController>());
  const generation = useRef(0);
  const pendingSubmission = useRef<SubmissionAttempt>();
  const monitorPath = `/analyses/${encodeURIComponent(analysisId)}/evidence-monitors`;

  const load = useCallback(async () => {
    const controller = new AbortController(); controllers.current.add(controller);
    const current = ++generation.current;
    setLoading(true); setLoadError('');
    try {
      const [inventoryData, sourceData, monitorData] = await Promise.all([
        collection<Snapshot>('/inventories', { signal: controller.signal }),
        collection<EvidenceSource>('/evidence-sources', { signal: controller.signal }),
        collection<EvidenceMonitor>(monitorPath, { signal: controller.signal }),
      ]);
      if (!controller.signal.aborted && current === generation.current) {
        setInventories(inventoryData.items); setSources(sourceData.items); setMonitors(monitorData.items); setHistoryVersion(value => value + 1);
      }
    } catch (failure) {
      if (!controller.signal.aborted && current === generation.current) setLoadError((failure as Error).message);
    } finally {
      controllers.current.delete(controller);
      if (!controller.signal.aborted && current === generation.current) setLoading(false);
    }
  }, [monitorPath]);
  useEffect(() => {
    void load(); const active = controllers.current;
    return () => { ++generation.current; for (const controller of active) controller.abort(); active.clear(); };
  }, [load]);
  async function action(path: string, body: unknown, message: (result: EvidenceSubmission) => string, onSaved?: () => void) {
    const controller = new AbortController(); controllers.current.add(controller); setBusy(true); setError(''); setNotice('');
    try {
      const result = await api<EvidenceSubmission>(path, { method: 'POST', body: JSON.stringify(body), signal: controller.signal });
      if (controller.signal.aborted) return;
      onSaved?.(); setNotice(message(result)); await load();
    } catch (failure) {
      if (!controller.signal.aborted) setError((failure as Error).message);
    } finally {
      controllers.current.delete(controller); if (!controller.signal.aborted) setBusy(false);
    }
  }
  function createSource(event: FormEvent) {
    event.preventDefault();
    try {
      const body = evidenceSourceRequest(sourceName, inventories.find(inventory => inventory.id === scopeInventory));
      void action('/evidence-sources', body, () => 'Evidence source saved. Choose it explicitly when submitting evidence or creating a monitor.', () => { setSourceName(''); setScopeInventory(''); });
    } catch (failure) { setError((failure as Error).message); }
  }
  function submitInventory(event: FormEvent) {
    event.preventDefault();
    try {
      const request = evidenceSubmissionRequest(sources.find(source => source.id === submissionSource), inventories.find(inventory => inventory.id === submissionInventory), pendingSubmission.current);
      pendingSubmission.current = request.attempt;
      void action(`/evidence-sources/${encodeURIComponent(submissionSource)}/submissions`, request.body, result => result.replayed ? `The earlier submission was already accepted as sequence ${result.sequence}. No duplicate was created.` : `Inventory accepted as source sequence ${result.sequence}.`, () => { pendingSubmission.current = undefined; });
    } catch (failure) { setError((failure as Error).message); }
  }
  function createMonitor(event: FormEvent) {
    event.preventDefault();
    try {
      const body = evidenceMonitorRequest(monitorSource, interval, age, enabled);
      void action(monitorPath, body, () => 'Monitor saved. Its recorded settings and review jobs appear below.', () => { setMonitorSource(''); setInterval(''); setAge(''); setEnabled(false); });
    } catch (failure) { setError((failure as Error).message); }
  }
  const disabled = loading || busy || !!loadError || readOnly;
  const selectedSource = sources.find(source => source.id === submissionSource);
  return <Panel title="Evidence monitoring" subtitle="Schedule saved-evidence reviews against inventories you explicitly submit to a named source.">
    <div className="panel-padding">
      <div className="notice compact"><ShieldAlert size={18} /><p>Monitoring reviews saved evidence while this app or its separate worker is running. It makes no cloud requests and sends no email. Submitted inventories are recorded declarations; submitting one does not authenticate its cloud facts. A new submission becomes the source's latest evidence; its collection time stays unchanged. A review preserves the original assessment deadline and does not approve cloud execution or establish the current live state.</p></div>
      <ErrorBanner message={error} />{notice && <Success>{notice}</Success>}
      <div className="evidence-heading"><h3>Evidence sources and monitor settings</h3><button type="button" className="button small-button" disabled={loading || busy} onClick={() => void load()}><RefreshCw size={15} />Refresh monitoring</button></div>
      <ErrorBanner message={loadError} onRetry={() => void load()} />
      {loading && <Spinner text="Loading complete source, inventory and monitor lists" />}
      <form className="form-section" onSubmit={createSource}>
        <h3>Create an evidence source</h3>
        <div className="form-grid">
          <Field label="Source name"><input required value={sourceName} disabled={disabled} onChange={event => setSourceName(event.target.value)} /></Field>
          <Field label="Inventory declaring the source account and regions" hint="Choose an actual saved inventory. This declares scope; it does not submit evidence."><select required value={scopeInventory} disabled={disabled} onChange={event => setScopeInventory(event.target.value)}><option value="">Choose a scope inventory</option>{inventories.map(inventory => <option key={inventory.id} value={inventory.id}>{inventory.name} · {inventory.account_id} · {inventory.regions.join(', ')}</option>)}</select></Field>
        </div>
        <button className="button" disabled={disabled || !inventories.length}>Save evidence source</button>
      </form>
      <form className="form-section" onSubmit={submitInventory}>
        <h3>Submit saved inventory</h3>
        <p className="muted small">Choose a source and an inventory with the same account and complete region set. Submitting the same saved inventory later does not refresh its collection time.</p>
        <div className="form-grid">
          <Field label="Source receiving this inventory"><select required value={submissionSource} disabled={disabled} onChange={event => { setSubmissionSource(event.target.value); pendingSubmission.current = undefined; }}><option value="">Choose a receiving source</option>{sources.map(source => <option key={source.id} value={source.id}>{source.name} · latest sequence {source.latest_sequence}</option>)}</select></Field>
          <Field label="Saved inventory to submit"><select required value={submissionInventory} disabled={disabled} onChange={event => { setSubmissionInventory(event.target.value); pendingSubmission.current = undefined; }}><option value="">Choose an inventory to submit</option>{inventories.map(inventory => <option key={inventory.id} value={inventory.id}>{inventory.name} · {inventory.account_id} · {date(inventory.created_at)}</option>)}</select></Field>
        </div>
        <button className="button" disabled={disabled || !sources.length || !inventories.length}>Submit selected inventory</button>
      </form>
      {selectedSource && <SourceSubmissionHistory key={`${selectedSource.id}:${historyVersion}`} source={selectedSource} />}
      <form className="form-section" onSubmit={createMonitor}>
        <h3>Create a monitor for this assessment</h3>
        <div className="form-grid">
          <Field label="Evidence source" hint="The source scope must match the assessment's original inventory."><select required value={monitorSource} disabled={disabled} onChange={event => setMonitorSource(event.target.value)}><option value="">Choose a monitor source</option>{sources.map(source => <option key={source.id} value={source.id}>{source.name} · {source.account_id} · {source.regions.join(', ')}</option>)}</select></Field>
          <Field label="Review interval (seconds)" hint="Declare an interval from 10 to 31536000 seconds. No interval is assumed."><input type="number" required min="10" max="31536000" step="1" value={interval} disabled={disabled} onChange={event => setInterval(event.target.value)} /></Field>
          <Field label="Maximum inventory age (seconds)" hint="Declare the age policy from 1 to 31536000 seconds. No age policy is assumed."><input type="number" required min="1" max="31536000" step="1" value={age} disabled={disabled} onChange={event => setAge(event.target.value)} /></Field>
        </div>
        <label className="check-row"><input type="checkbox" checked={enabled} disabled={disabled} onChange={event => setEnabled(event.target.checked)} /><span>Enable scheduled reviews</span></label>
        <p className="muted small">New monitors start paused unless you enable them. Without an accepted source submission, an enabled monitor waits for evidence.</p>
        <button className="button primary" disabled={disabled || !sources.length}><Clock3 size={16} />Save monitor</button>
      </form>
      <h3>Saved monitors for this assessment</h3>
      {!loading && !loadError && (!monitors.length ? <Empty title="No evidence monitors" description="Create a named source, submit actual saved evidence, and declare the review interval and inventory age policy." /> : monitors.map(monitor => <MonitorRecord key={`${monitor.id}:${monitor.revision}:${historyVersion}`} monitor={monitor} source={sources.find(source => source.id === monitor.source_id)} readOnly={readOnly} onSaved={load} />))}
    </div>
  </Panel>;
}
