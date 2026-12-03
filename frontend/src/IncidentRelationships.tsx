import { useState } from 'react';
import { date, DependencyGraph, Panel, type GraphNode } from './components';
import { PageControls, useCollectionPage } from './pagination';
import type { TelemetryEvent } from './types';

export function IncidentRelationships() {
  const cases = useCollectionPage<{id:string; created_at:string; status:string; event:TelemetryEvent}>('/incidents');
  const [choice,choose] = useState('');
  const [focus,setFocus] = useState<string | null>(null);
  const record = cases.items.find(c => c.id === choice) ?? cases.items[0];
  const nodes:GraphNode[] = [];
  const edges:{source:string; target:string;kind:string}[] = [];
  if (record) {
    const event = record.event;
    nodes.push({id:record.id,label:'Incident',kind:'incident',detail:record.status},
      {id:event.id,label:event.kind,kind:'telemetry',detail:event.message});
    edges.push({source:record.id,target:event.id,kind:'investigates'});
    if (event.source_id) {
      nodes.push({id:event.source_id,label:'Data source',kind:'source',detail:event.source_id});
      edges.push({source:event.id,target:event.source_id,kind:'collected from'});
    }
  }
  const selected = nodes.find(n => n.id === focus);
  return <Panel title="Incident relationships"><div className="panel-padding">
    {record && <><label>Investigation <select value={record.id} onChange={e => {choose(e.target.value);setFocus(null);}}>
      {cases.items.map(c => <option key={c.id} value={c.id}>{date(c.created_at)} · {c.status} · {c.event.kind}</option>)}</select></label>
      <DependencyGraph nodes={nodes} edges={edges} selectedId={selected?.id ?? null} onSelect={n=>setFocus(n.id)} title="Incident evidence relationships" />
      {selected && <p>{selected.detail}</p>}
      {record.event.source_id && <a href={'#/data-sources/'+record.event.source_id}>View source evidence</a>}</>}
    {!record && !cases.loading && !cases.error && <p>No recorded investigations.</p>}
    </div><PageControls page={cases}/></Panel>;
}
