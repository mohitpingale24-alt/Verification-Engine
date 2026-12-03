import { useEffect, useState } from 'react';
import { api, send } from './api';
import { date, ErrorBanner, label, Panel } from './components';
import { PageControls, useCollectionPage } from './pagination';
import type { SbomFinding, SbomScan } from './types';

function useFindings(scan?: SbomScan) {
  const [record,setRecord] = useState<SbomScan>();
  const [error,setError] = useState('');
  const id = scan?.id, status = scan?.status;
  useEffect(() => {
    const controller = new AbortController();
    setRecord(undefined); setError('');
    if (id) api<SbomScan>('/sbom-scans/'+encodeURIComponent(id),{signal:controller.signal})
      .then(value => {if (!controller.signal.aborted) setRecord(value);})
      .catch(e => {if (!controller.signal.aborted) setError(e.message);});
    return () => controller.abort();
  }, [id,status]);
  return {record:record?.id === id ? record : undefined,error};
}

function identity(f:SbomFinding) { return JSON.stringify([f.advisory_id,f.component_name,f.component_version]); }

export function ScanRemediation({readOnly}:{readOnly:boolean}) {
  const page = useCollectionPage<SbomScan>('/sbom-scans');
  const [chosen,choose] = useState(''), [baseline,setBaseline] = useState('');
  const [busy,setBusy] = useState(false), [actionError,setActionError] = useState('');
  const selected = page.items.find(s => s.id === chosen) ?? page.items[0];
  const previous = page.items.filter(s => selected && s.source_id === selected.source_id &&
    s.target === selected.target && s.created_at < selected.created_at && s.status === 'completed');
  const current = useFindings(selected), before = useFindings(previous.find(s => s.id === baseline));
  const [filter,setFilter] = useState('');
  const comparable = current.record?.status === 'completed' && before.record?.status === 'completed';
  const original = new Map((before.record?.findings ?? []).map(f => [identity(f),f]));
  const observed = new Map((current.record?.findings ?? []).map(f => [identity(f),f]));
  const keys = [...new Set([...observed.keys(),...(comparable ? original.keys() : [])])];
  async function rescan() {
    if (!selected || busy || readOnly) return;
    setBusy(true); setActionError('');
    try {
      const scan = await send<SbomScan>('/sbom-scans','POST',{target:selected.target,source_id:selected.source_id,offline:false});
      setBaseline(selected.id); choose(scan.id); page.refresh();
    } catch(e) {setActionError((e as Error).message);} finally {setBusy(false);}
  }
  return <Panel title="Collected vulnerability scans"><div className="panel-padding stack">
    <ErrorBanner message={current.error || before.error || actionError} />
    <label>Scan <select value={selected?.id ?? ''} onChange={e => {choose(e.target.value);setBaseline('');}}>
      {page.items.map(s => <option key={s.id} value={s.id}>{date(s.created_at)} · {s.target} · {label(s.status)}</option>)}</select></label>
    {selected && <><label>Earlier scan on this page <select value={previous.some(s => s.id === baseline) ? baseline : ''} onChange={e => setBaseline(e.target.value)}>
      <option value="">No comparison</option>{previous.map(s => <option key={s.id} value={s.id}>{date(s.created_at)} · {s.id}</option>)}</select></label>
      <div>{label(selected.status)} · {selected.tool} · {selected.component_count} components
        {selected.advisory_stale && ' · Stale advisory evidence'}</div>
      <button className="button" disabled={readOnly || busy} onClick={() => void rescan()}>Rescan target</button></>}
    <label>Filter scan findings <input value={filter} onChange={e => setFilter(e.target.value)} /></label>
    <div className="table-scroll" tabIndex={0} role="region" aria-label="Scan findings"><table><thead><tr><th>Advisory</th><th>Component</th><th>Installed</th><th>Severity</th><th>Reported fix</th>{comparable && <th>Comparison</th>}</tr></thead>
    <tbody>{keys.map(k => {
      const f = (observed.get(k) ?? original.get(k))!;
      if (![f.advisory_id,f.component_name,f.severity].join(' ').toLowerCase().includes(filter.toLowerCase())) return null;
      return <tr key={k}><td>{f.advisory_id}</td><td>{f.component_name}</td><td>{f.component_version}</td><td>{f.severity}</td>
        <td>{f.fixed_version || 'Unavailable'}</td>{comparable && <td>{!original.has(k) ? 'New match' : observed.has(k) ? 'Still observed' : 'Absent from selected scan'}</td>}</tr>;
    })}</tbody></table></div></div><PageControls page={page} /></Panel>;
}
