import { useEffect, useState } from 'react';
import { api, send } from './api';
import { date, ErrorBanner, label, PageHeading, Panel, Spinner } from './components';
import { PageControls, useCollectionPage } from './pagination';
import { RecoveryDependencies } from './RecoveryDependencies';
import { VulnerabilityExplorer, type RuntimeComparison } from './VulnerabilityExplorer';
import { ScanRemediation } from './ScanRemediation';
import type { TelemetryEvent } from './types';

type Release = {
  version: string; integrity: string; imports: string[]; schemas: number[]; observed: string;
  runtime_comparison?: RuntimeComparison[];
  advisory?: { findings: { id: string; severity: string; component: string; installed: string;
    fixed_versions: string[]; source_url?: string }[] } | null;
};

export function SoftwarePage({ page, readOnly }: { page: 'releases' | 'vulnerabilities'; readOnly:boolean }) {
  const [releases, setReleases] = useState<Release[]>();
  const [error, setError] = useState('');
  const [revision, refresh] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    setError(''); setReleases(undefined);
    api<{releases: Release[]}>('/lab/releases', {signal: controller.signal})
      .then(response => { if (!controller.signal.aborted) setReleases(response.releases); })
      .catch(e => { if (!controller.signal.aborted) setError(e.message); });
    return () => controller.abort();
  }, [revision]);
  return <><PageHeading title={page === 'releases' ? 'Software Releases' : 'Vulnerabilities'} action={
    <button className="button" onClick={() => refresh(n => n + 1)}>Refresh</button>} />
    <ErrorBanner message={error} />
    {page === 'vulnerabilities' && <ScanRemediation readOnly={readOnly} />}
    {!error && !releases && <Spinner text="Loading release evidence" />}
    {releases && (page === 'vulnerabilities' ? <VulnerabilityExplorer releases={releases} /> :
      <Panel title="Payments releases"><div className="table-scroll"><table>
        <thead><tr><th>Version</th><th>Integrity</th><th>Database schemas</th><th>Artifact</th><th>Advisory matches</th></tr></thead>
        <tbody>{releases.map(r => <tr key={r.version}><td>{r.version}</td><td>{label(r.integrity)}</td>
          <td>{r.schemas.join(', ')}</td><td><details><summary>SHA-256 and imports</summary><code>{r.observed}</code><p>{r.imports.join(', ')}</p></details></td>
          <td>{r.advisory ? <a href="#/vulnerabilities">{r.advisory.findings.length}</a> : 'Unavailable'}</td></tr>)}</tbody>
      </table></div></Panel>)}</>;
}

export function DependenciesPage() {
  return <><PageHeading title="Dependencies" /><RecoveryDependencies /></>;
}

type Pair = {release:string; point:string; decision:string; requirements:Record<string,string>};
type RecordedRun = {result?:{report:{runs:{software_selection?:{
  pairs:Pair[]; advisory_observations?:Record<string,{qualification_control?:boolean}>
}}[]}}};

export function RecoverySelectionPage() {
  const page = useCollectionPage<{id:string; created_at:string; status:string}>('/lab/runs');
  const [choice,setChoice] = useState('');
  const [saved,setSaved] = useState<RecordedRun>();
  const [review,setReview] = useState<{evaluated_at:string; reviews:{run_index:number; pairs:Pair[]}[]}>();
  const [error,setError] = useState('');
  const id = page.items.some(r => r.id === choice) ? choice : page.items[0]?.id;
  useEffect(() => {
    const controller = new AbortController();
    setSaved(undefined); setReview(undefined); setError('');
    if (id) api<RecordedRun>('/lab/runs/'+encodeURIComponent(id),{signal:controller.signal})
      .then(data => {if (!controller.signal.aborted) setSaved(data);})
      .catch(e => {if (!controller.signal.aborted) setError(e.message);});
    const update = async () => {
      if (!id || controller.signal.aborted) return;
      try {
        const data = await api<NonNullable<typeof review>>('/lab/runs/'+encodeURIComponent(id)+'/eligibility',{signal:controller.signal});
        if (!controller.signal.aborted) setReview(data);
      } catch(e) { if (!controller.signal.aborted) {setReview(undefined);setError((e as Error).message);} }
    };
    void update();
    const timer = window.setInterval(() => {if (document.visibilityState === 'visible') void update();}, 60000);
    return () => {controller.abort();window.clearInterval(timer);};
  }, [id, page.items.find(r => r.id === id)?.status]);
  return <><PageHeading title="Recovery Selection" action={<a className="button" href="#/lab">Open lab</a>} />
    <Panel title="Recorded decisions"><div className="panel-padding"><label>Exercise <select value={id ?? ''} onChange={e => setChoice(e.target.value)}>
      {page.items.map(r => <option value={r.id} key={r.id}>{date(r.created_at)} · {r.status} · {r.id}</option>)}</select></label></div>
      <PageControls page={page} /><ErrorBanner message={error} />
      {saved && !saved.result?.report.runs.some(r => r.software_selection) && <p className="panel-padding">No recorded release selection.</p>}
      {saved?.result?.report.runs.map(({software_selection:s},i) => s && <div key={i} className="table-scroll"><table>
        <caption>Run {i+1}{Object.values(s.advisory_observations ?? {}).some(a => a.qualification_control) && ' · Synthetic advisory control'}</caption>
        <thead><tr><th>Release</th><th>Backup</th><th>Recorded decision</th><th>Current policy on recorded backup</th><th>Recorded unmet requirements</th></tr></thead>
        <tbody>{s.pairs.map(p => <tr key={JSON.stringify([p.release,p.point])}><td>{p.release}</td><td>{p.point}</td><td>{label(p.decision)}</td>
          <td>{label(review?.reviews.find(r => r.run_index === i)?.pairs.find(pair => pair.release === p.release && pair.point === p.point)?.decision ?? 'unknown')}</td>
          <td>{Object.entries(p.requirements).filter(([,v]) => v !== 'verified').map(([k,v]) => label(k)+' ('+label(v)+')').join(', ') || 'None'}</td></tr>)}</tbody>
      </table></div>)}
      {review && <p className="panel-padding">Policy evaluated {date(review.evaluated_at)} · Backup observations from the saved exercise</p>}
      {id && <div className="panel-padding"><a href={'#/lab/'+id}>Open exercise evidence</a></div>}</Panel></>;
}

type Incident = {id:string; status:'open'|'resolved'; event:TelemetryEvent; created_at:string};

export function ForensicEvents({readOnly}:{readOnly:boolean}) {
  const cases = useCollectionPage<Incident>('/incidents');
  const [error,setError] = useState('');
  const [pending,setPending] = useState(false);
  async function change(path:string, method:'PATCH'|'POST', data?:object) {
    setError(''); setPending(true);
    try { await send(path,method,data); cases.refresh(); }
    catch(e) {setError((e as Error).message);} finally {setPending(false);}
  }
  const [kind,setKind] = useState('');
  const page = useCollectionPage<TelemetryEvent>('/telemetry?kind='+encodeURIComponent(kind));
  return <><Panel title="Incidents"><ErrorBanner message={error} />
    <div className="table-scroll"><table><thead><tr><th>Opened</th><th>Evidence</th><th>Status</th><th>Action</th></tr></thead>
    <tbody>{cases.items.map(c => <tr key={c.id}><td>{date(c.created_at)}</td><td>{c.event.message}</td><td>{label(c.status)}</td>
      <td><button className="button" disabled={readOnly || pending} onClick={() => void change('/incidents/'+c.id,'PATCH',{status:c.status === 'open' ? 'resolved' : 'open'})}>{c.status === 'open' ? 'Resolve' : 'Reopen'}</button></td>
    </tr>)}</tbody></table></div><PageControls page={cases}/></Panel><Panel title="Forensic event timeline"><div className="panel-padding"><label>Event type <select value={kind} onChange={e => setKind(e.target.value)}>
    <option value="">All events</option>{['auth','log','db_observation','integrity','health','recovery','worker'].map(k => <option key={k} value={k}>{label(k)}</option>)}</select></label></div>
    <div className="table-scroll"><table><thead><tr><th>Observed</th><th>Type</th><th>Message</th><th>Source</th><th>Investigation</th></tr></thead>
      <tbody>{page.items.map(event => <tr key={event.id}><td>{date(event.created_at)}</td><td>{label(event.kind)}</td><td>{event.message}</td>
        <td>{event.source_id ? <a href={'#/data-sources/'+event.source_id}>{event.source_id}</a> : 'Unavailable'}</td><td><button className="button" disabled={readOnly || pending} onClick={() => void change('/telemetry/'+event.id+'/incident','POST')}>Investigate</button></td></tr>)}</tbody></table></div>
    <PageControls page={page} /></Panel></>;
}
