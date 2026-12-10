import OperationalLab from './OperationalLab';
import { useCallback, useEffect, useState } from 'react';
import { api, send } from './api';
import { useCollectionPage, PageControls } from './pagination';
import { Badge, DataTable, date, DependencyGraph, Empty, ErrorBanner, JsonView, label, PageHeading, Panel, ProgressBar, Stat, Timeline, type GraphNode } from './components';
import { JobTable } from './Assessments';
import { VulnerabilityExplorer, type RuntimeComparison } from './VulnerabilityExplorer';
import type { Job } from './types';

type Validation = { passed: boolean; checks: Record<string, boolean> };
type ServiceValidation = {
  passed: boolean; unauthenticated_denied?: boolean;
  observed?: { version: string; count: number; cents: number } | null;
  transaction?: { after: { version: string; count: number; cents: number }; receipt: [string, number] | null; created: boolean } | null;
  error?: string;
};
type Run = {
  software_selection?: {
    service_validation?: ServiceValidation; status: string;
    selected?: { release: string; point: string; observed_sha256: string } | null;
    advisory_observations?: Record<string, { source: string; blocking: boolean; qualification_control?: boolean; collected_at: string; report_sha256?: string }>;
    pairs: { release: string; point: string; decision: string; requirements: Record<string,string> }[];
  };
  outcome?: string; blocked_reason?: string;
  configuration: { protect_backup: boolean };
  discovery: { resources: { id: string; kind: string; binding: string }[]; dependencies: string[][] };
  prediction: { verdict: string; states: number; bound: number; policy: string[]; scope: string };
  comparison: string; validation: Validation; containment: { passed: boolean; scope: string };
  events: { operation: string; elapsed_seconds: number; outcome?: string; observation?: { workload: Validation; backup: Validation } }[];
  measured_recovery_seconds: number | null; lost_order_ids: number[]; rpo_scope: string;
};
type Bundle = { report: { runs: Run[] }; independent_check: { status: string; scope: string } };
type SavedRun = { id: string; status: string; created_at: string; result?: Bundle };

function SelectionEvidence({ selection }: { selection: NonNullable<Run['software_selection']> }) {
  const selected = selection.selected;
  const control = Object.values(selection.advisory_observations ?? {}).some(o => o.qualification_control);
  const service = selection.service_validation;
  const transaction = service?.transaction;
  const selectedAdvisory = selected ? selection.advisory_observations?.[selected.observed_sha256] : undefined;
  return <div className="stack">
    <p>Selected: <strong>{selected ? `${selected.release} · ${selected.point}` : 'none'}</strong>{control ? ' · Qualification-control advisory evidence (runtime and database-freshness checks skipped)' : ''}</p>
    {service && <details><summary>Service validation evidence</summary>
      <p>Unauthenticated request denied: {service.unauthenticated_denied ? 'yes' : 'no'}</p>
      {service.observed && <p>Initial payments: {service.observed.count} orders, {service.observed.cents} cents</p>}
      {transaction && <><p>After write: {transaction.after.count} orders, {transaction.after.cents} cents</p><p>Database receipt: {transaction.receipt ? `${transaction.receipt[0]} · ${transaction.receipt[1]} cents` : 'missing'}</p><p>Write committed: {transaction.created ? 'yes' : 'no'}</p></>}
      {selectedAdvisory?.report_sha256 && <p>Grype report SHA-256 {selectedAdvisory.report_sha256}</p>}
      {!service.passed && service.error && <p>Error: {service.error}</p>}
    </details>}
  </div>;
}

export function LabEvidence({ bundle }: { bundle: Bundle }) {
  const baseline = bundle.report.runs.find(r => !r.configuration.protect_backup);
  const hardened = bundle.report.runs.find(r => r.configuration.protect_backup);
  const [selected, setSelected] = useState<Record<number, GraphNode | null>>({});
  return <><p>Evidence replay: <strong>{label(bundle.independent_check.status)}</strong>. {bundle.independent_check.scope}</p>
    {bundle.report.runs.map((run, index) => run.outcome === 'incomplete' || !run.discovery || !run.prediction || !run.containment || !run.validation ? <Panel key={index} title="Partial exercise evidence"><div className="panel-padding">
      <p>{label(run.outcome ?? 'interrupted')} · {run.blocked_reason ?? 'Incomplete observations'}</p>
      <dl>{(['discovery', 'prediction', 'containment', 'validation'] as const).map(field => <div key={field}><dt>{label(field)}</dt><dd>{run[field] ? 'Recorded' : 'Missing evidence'}</dd></div>)}</dl>
      <JsonView title="Recorded events" value={run.events} /></div></Panel> : <Panel key={index} title={run.configuration.protect_backup ? 'Protected backup experiment' : 'Shared backup access baseline'}>
      <div className="panel-padding stack">
        <div className="metrics compact-metrics">
          <Stat name="Model prediction" value={label(run.prediction.verdict)} />
          <Stat name="Observed recovery" value={run.validation.passed ? 'Succeeded' : 'Failed'} />
          <Stat name="Comparison" value={label(run.comparison)} />
          <Stat name="Recovery duration" value={run.measured_recovery_seconds === null ? 'Not recovered' : `${run.measured_recovery_seconds.toFixed(4)} s`} />
        </div>
        <p>{run.prediction.scope}. Explored {run.prediction.states} states at action bound {run.prediction.bound}.</p>
        <h3>Discovered recovery dependencies</h3>
        <DependencyGraph nodes={run.discovery.resources.map(r => ({ id: r.id, label: r.id, kind: r.kind, detail: r.binding }))} edges={run.discovery.dependencies.map(([source, target]) => ({ source, target, kind: 'depends on' }))} selectedId={selected[index]?.id ?? null} onSelect={node => setSelected(s => ({ ...s, [index]: node }))} title={`${run.discovery.resources.length} resources · ${run.discovery.dependencies.length} dependencies`} />
        <h3>Executed containment and recovery policy</h3>
        <ol>{run.prediction.policy.map(step => <li key={step}>{label(step)}</li>)}</ol>
        <p>Writer revocation: {run.containment.passed ? 'observed' : 'not established'}. {run.containment.scope}.</p>
        <h3>Observed timeline</h3>
        <Timeline events={run.events.map((e, i) => ({ id: `${e.operation}-${i}`, time: `${e.elapsed_seconds.toFixed(4)} s`, title: label(e.operation), detail: [e.outcome, e.observation ? `Workload ${e.observation.workload.passed ? 'valid' : 'degraded'}; backup ${e.observation.backup.passed ? 'valid' : 'invalid'}` : ''].filter(Boolean).join(' ') || undefined }))} />
        {run.software_selection && <><h3>Software recovery selection</h3><p>{label(run.software_selection.status)} · Service validation: {run.software_selection.service_validation ? (run.software_selection.service_validation.passed ? 'Passed' : 'Failed') : 'No execution recorded'}</p><table><thead><tr><th>Release</th><th>Backup</th><th>Decision</th><th>Unmet requirements</th></tr></thead><tbody>{run.software_selection.pairs.map(pair => <tr key={`${pair.release}-${pair.point}`}><td>{pair.release}</td><td>{pair.point}</td><td>{label(pair.decision)}</td><td>{Object.entries(pair.requirements).filter(([,v]) => v !== 'verified').map(([k,v]) => label(k) + ' (' + v + ')').join(', ')}</td></tr>)}</tbody></table><SelectionEvidence selection={run.software_selection} /></>}
        <h3>Independent business validation</h3>
        <ul>{Object.entries(run.validation.checks).map(([key, value]) => <li key={key}>{label(key)}: {value ? 'passed' : 'failed'}</li>)}</ul>
        <p>Observed recovery duration: {run.measured_recovery_seconds === null ? 'not recovered' : `${run.measured_recovery_seconds.toFixed(4)} seconds`}. Lost order IDs: {run.lost_order_ids.join(', ') || 'none'}. {run.rpo_scope}.</p>
      </div></Panel>)}
    {baseline?.outcome !== 'incomplete' && hardened?.outcome !== 'incomplete' && baseline?.validation && hardened?.validation && <Panel title="Baseline vs hardened" subtitle="Same workload, backup access changed">
      <div className="table-scroll"><table><thead><tr><th></th><th>Baseline (shared backup)</th><th>Hardened (read-only backup)</th></tr></thead><tbody>
        <tr><td>Model prediction</td><td>{label(baseline.prediction.verdict)}</td><td>{label(hardened.prediction.verdict)}</td></tr>
        <tr><td>Observed recovery</td><td>{baseline.validation.passed ? 'Succeeded' : 'Failed'}</td><td>{hardened.validation.passed ? 'Succeeded' : 'Failed'}</td></tr>
        <tr><td>Comparison</td><td>{label(baseline.comparison)}</td><td>{label(hardened.comparison)}</td></tr>
        <tr><td>Recovery duration</td><td>{baseline.measured_recovery_seconds === null ? 'Not recovered' : `${baseline.measured_recovery_seconds.toFixed(4)} s`}</td><td>{hardened.measured_recovery_seconds === null ? 'Not recovered' : `${hardened.measured_recovery_seconds.toFixed(4)} s`}</td></tr>
        <tr><td>Lost orders</td><td>{baseline.lost_order_ids.length}</td><td>{hardened.lost_order_ids.length}</td></tr>
      </tbody></table></div>
    </Panel>}
    <JsonView value={bundle} title="Complete evidence bundle" />
  </>;
}

export default function ResilienceLab({ id, readOnly = false, owner = false }: { id?: string; readOnly?: boolean; owner?: boolean }) {
  type Finding = {id: string; severity: string; component: string; installed: string; fixed_versions: string[]; source_url?: string};
  type Release = {version: string; integrity: string; schemas: number[]; imports: string[]; expected: string | null; observed: string; runtime_comparison?: RuntimeComparison[]; advisory?: {findings: Finding[]; version?: string; collected_at?: string} | null};
  const [software, setSoftware] = useState<{releases: Release[]; manifest_sha256: string; advisory_status: string; local_postgres_lab?: boolean}>();
  useEffect(() => {
    const controller = new AbortController();
    void api<{releases: Release[]; manifest_sha256: string; advisory_status: string; local_postgres_lab?: boolean}>('/lab/releases', {signal: controller.signal})
      .then(setSoftware).catch(e => { if (!controller.signal.aborted) setError(e.message); });
    return () => controller.abort();
  }, []);
  const [approved, setApproved] = useState(false), [harden, setHarden] = useState(false);
  const [adapter, setAdapter] = useState('sqlite'), [scenario, setScenario] = useState('data_deletion');
  const [busy, setBusy] = useState(false), [error, setError] = useState('');
  const jobPage = useCollectionPage<Job>('/jobs', 'local_lab');
  const savedPage = useCollectionPage<SavedRun>('/lab/runs');
  const jobs = jobPage.items, runs = savedPage.items;
  const [selected, setSelected] = useState<SavedRun | null>(null), [check, setCheck] = useState('');
  const refreshJobs = jobPage.refresh, refreshRuns = savedPage.refresh;
  const refresh = useCallback(() => { refreshJobs(); refreshRuns(); }, [refreshJobs, refreshRuns]);
  useEffect(() => {
    const controller = new AbortController(); setSelected(null);
    if (id) void api<SavedRun>(`/lab/runs/${encodeURIComponent(id)}`, {signal: controller.signal})
      .then(value => { if (!controller.signal.aborted) setSelected(value); })
      .catch(e => { if (!controller.signal.aborted) setError(e.message); });
    return () => controller.abort();
  }, [id]);
  async function launch() {
    setBusy(true); setError('');
    try { await send('/jobs/local-lab', 'POST', { authorize_disposable_failure: approved, harden, scenario, adapter }); setApproved(false); await refresh(); }
    catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  }
  async function cancel(jobId: string) {
    try { await send(`/jobs/${jobId}/cancel`, 'POST'); await refresh(); } catch (e) { setError((e as Error).message); }
  }
  const activeJob = jobs.find(j => ['queued', 'running'].includes(j.status));
  return <>
    <PageHeading title="Resilience Lab" />
    {owner && <OperationalLab postgres={Boolean(software?.local_postgres_lab)} />}
    <ErrorBanner message={error} />
    {software && <><Panel title="Payments releases" subtitle={`Advisory coverage: ${software.advisory_status}`}>
      <div className="table-scroll"><table><thead><tr><th>Version</th><th>Artifact integrity</th><th>Approved schema</th><th>Inspection</th></tr></thead><tbody>
      {software.releases.map(r => <tr key={r.version}><td>{r.version}</td><td>{label(r.integrity)}</td><td>{r.schemas.join(', ')}</td><td><details><summary>Digests and dependencies</summary><p>Expected {r.expected ?? 'unknown'}</p><p>Observed {r.observed}</p><p>{r.imports.join(', ')}</p>
      {r.advisory && <><p>Advisory findings: {r.advisory.findings.length}</p><p>Grype database {r.advisory.version ?? 'unknown'} · {r.advisory.collected_at ?? 'unknown'}</p><ul>{r.advisory.findings.map(f => <li key={f.id}>{f.id} · {f.severity} · {f.component} {f.installed}</li>)}</ul></>}
      </details></td></tr>)}
      </tbody></table></div><div className="panel-padding"><small className="break-word">Manifest SHA-256 {software.manifest_sha256}</small>
      <button className="button" disabled={readOnly} onClick={async () => {
        try { await send('/lab/manifest/approve', 'POST', {sha256:software.manifest_sha256}); setCheck('Manifest approval recorded'); }
        catch (e) { setError((e as Error).message); }
      }}>Approve manifest revision</button></div></Panel><VulnerabilityExplorer releases={software.releases} /></>}
    {activeJob && <Panel title="Exercise in progress" subtitle={activeJob.message ?? label(activeJob.kind)}><div className="panel-padding stack"><ProgressBar value={activeJob.progress} label={activeJob.status} /><div className="toolbar"><Badge value={activeJob.status} /><button className="button" disabled={readOnly || activeJob.cancel_requested} onClick={() => void cancel(activeJob.id)}>Cancel</button></div></div></Panel>}
    <div className="detail-grid">
      <Panel title="Launch exercise"><div className="panel-padding stack">
        <p>Each run creates fresh private databases and deletes only their lab records. All databases are removed when the run ends. No existing database, AWS account or Docker socket is used. This actor has bounded connection access; it is not a hostile operating-system process.</p>
        <label className="check-row"><input type="checkbox" checked={approved} disabled={readOnly} onChange={e => setApproved(e.target.checked)} />I authorize failure, writer revocation and recovery in newly created disposable lab databases.</label>
        <label className="check-row"><input type="checkbox" checked={harden} disabled={readOnly} onChange={e => setHarden(e.target.checked)} />Also apply read-only backup access in a fresh experiment and compare with the baseline.</label>
        <label>Failure scenario <select value={scenario} disabled={readOnly} onChange={e => setScenario(e.target.value)}>
          {['data_deletion', 'backup_integrity_failure', 'wrong_business_data', 'backup_unavailable'].map(s => <option key={s} value={s}>{label(s)}</option>)}
        </select></label>
        {software?.local_postgres_lab && <label>Database engine <select value={adapter} disabled={readOnly} onChange={e => setAdapter(e.target.value)}>
          <option value="sqlite">SQLite</option><option value="postgres">PostgreSQL (local)</option>
        </select></label>}
        <button className="button primary" disabled={!approved || busy || readOnly} onClick={() => void launch()}>{busy ? 'Queuing exercise' : 'Launch exercise'}</button>
      </div></Panel>
      <Panel title="Saved evidence" subtitle={`${runs.length} runs`}>
        {runs.length ? <DataTable<SavedRun> columns={[
          { key: 'date', header: 'Created', render: r => date(r.created_at), sortValue: r => r.created_at },
          { key: 'status', header: 'Evidence', render: r => <Badge value={r.status} /> },
          { key: 'id', header: 'Run', render: r => <span className="mono">{r.id.slice(0, 12)}</span> },
        ]} rows={runs} onRowClick={r => { window.location.hash = `#/lab/${r.id}`; }} emptyTitle="No exercises recorded" emptyDescription="Launch an exercise to record a saved evidence bundle." /> : <Empty title="No exercises recorded" description="Launch an exercise to record a saved evidence bundle." />}
        <PageControls page={savedPage} />
      </Panel>
    </div>
    <Panel title="Exercise jobs"><div className="panel-padding stack">{!jobs.length && <Empty title="No exercises launched" description="Launched exercises appear here with their progress." />}{jobs.length > 0 && <JobTable jobs={jobs} compact onCancel={cancel} onResult={j => { if (j.result_id) window.location.hash = `#/lab/${j.result_id}`; }} />}</div><PageControls page={jobPage} /></Panel>
    {selected?.result && <><div className="toolbar"><a className="button" href={`/api/lab/runs/${selected.id}/export`} download>Export</a><span className="muted small">Run {selected.id.slice(0, 12)} · {date(selected.created_at)}</span></div><LabEvidence bundle={selected.result} /></>}
    <Panel title="Replay exported evidence"><div className="panel-padding stack"><p>Load an exported JSON bundle. The checker recomputes model reachability and business checks without executing any runtime action. This verifies consistency, not provenance.</p><input aria-label="Evidence bundle" type="file" accept=".json,application/json" disabled={readOnly} onChange={async e => {
      const file = e.target.files?.[0]; if (!file) return;
      try { if (file.size > 1_000_000) throw new Error('Bundle exceeds 1 MB.'); const result = await send<{ status: string; scope: string }>('/lab/verify', 'POST', JSON.parse(await file.text())); setCheck(`${label(result.status)}: ${result.scope}`); }
      catch (err) { setCheck((err as Error).message); }
    }} /><p role="status">{check}</p></div></Panel>
  </>;
}
