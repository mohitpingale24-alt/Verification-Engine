import { useEffect, useState } from 'react';
import { api } from './api';
import { DependencyGraph, ErrorBanner, Panel, type GraphNode } from './components';
import { useCollectionPage, PageControls } from './pagination';

type Assessment = {findings: {id:string; component:string; severity:string}[]};
type Selection = {advisory_observations: Record<string, Assessment>; pairs: {release:string; point:string; observed_sha256:string; decision:string}[]};
type Saved = {result:{report:{runs:{software_selection?: Selection}[]}}};

export function RecoveryDependencies() {
  const page = useCollectionPage<{id:string}>('/lab/runs');
  const [chosen,setChosen] = useState('');
  const [finding,setFinding] = useState('');
  const [saved,setSaved] = useState<Saved>();
  const [error,setError] = useState('');
  const [selected,setSelected] = useState<GraphNode|null>(null);
  const id = page.items.some(r => r.id === chosen) ? chosen : page.items[0]?.id;
  useEffect(() => {
    const controller = new AbortController();
    setSaved(undefined); setError(''); setSelected(null); setFinding('');
    if (id) void api<Saved>('/lab/runs/'+encodeURIComponent(id),{signal:controller.signal})
      .then(data => {if (!controller.signal.aborted) setSaved(data);})
      .catch(e => {if (!controller.signal.aborted) setError(e.message);});
    return () => controller.abort();
  }, [id]);
  const selections = saved?.result?.report?.runs.map(r => r.software_selection).filter((s):s is Selection => !!s) ?? [];
  const advisories = [...new Set(selections.flatMap(s => Object.values(s.advisory_observations ?? {}).flatMap(a => a.findings.map(f => f.id))))].sort();
  const current = advisories.includes(finding) ? finding : advisories[0];
  const nodes = new Map<string,GraphNode>();
  const edges = new Map<string,{source:string;target:string;kind:string}>();
  function node(id:string, name:string, kind:string, detail:string) { nodes.set(id,{id,label:name,kind,detail}); return id; }
  function edge(source:string,target:string,kind:string) {edges.set(JSON.stringify([source,target,kind]),{source,target,kind});}
  selections.forEach((s,index) => s.pairs.forEach(pair => {
    for (const f of s.advisory_observations?.[pair.observed_sha256]?.findings ?? []) {
      if (f.id !== current) continue;
      const advisory = node(f.id,f.id,'advisory',f.severity);
      const dep = node('component/'+f.component,f.component,'component',f.severity);
      const release = node(pair.observed_sha256,'Payments '+pair.release,'release',pair.observed_sha256);
      const point = node(index+'/'+pair.point+'/'+pair.release,'Run '+(index+1)+' · '+pair.point,'recovery alternative',pair.decision);
      edge(advisory,dep,'affects'); edge(dep,release,'used by'); edge(release,point,pair.decision);
    }
  }));
  return <Panel title="Recovery dependencies"><div className="panel-padding">
    <ErrorBanner message={error || page.error}/>
    <label>Exercise <select value={id ?? ''} onChange={e => setChosen(e.target.value)}>{page.items.map(r => <option key={r.id}>{r.id}</option>)}</select></label>
    <PageControls page={page}/>
    {current ? <><label>Advisory <select value={current} onChange={e => {setFinding(e.target.value);setSelected(null);}}>{advisories.map(a => <option key={a}>{a}</option>)}</select></label>
    <DependencyGraph nodes={[...nodes.values()]} edges={[...edges.values()]} selectedId={selected?.id ?? null} onSelect={setSelected} title="Recorded release and backup impact"/>
    {selected && <p>{selected.label} · {selected.detail}</p>}</> : <p>No recorded vulnerability relationships for this exercise.</p>}
  </div></Panel>;
}
