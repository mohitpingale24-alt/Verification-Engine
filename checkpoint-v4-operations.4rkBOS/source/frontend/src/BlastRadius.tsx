import { useEffect, useState } from 'react';
import { api } from './api';
import { DataTable, ErrorBanner, JsonView, PageHeading, Panel, StatusBadge, label } from './components';
import type { SecurityGraph } from './IdentitySecurity';
import type { Snapshot } from './types';

type Member = { id: string; freshness: string; evidence_edge_ids: string[] };
type Result = {
  advisory_id: string;
  affected: Record<string, Member[]>;
  unknown: { missing_link: string; reason: string; would_need: string }[];
  coverage: { findings: number };
};

export default function BlastRadius() {
  const [inventories, setInventories] = useState<Snapshot[]>([]);
  const [inventory, setInventory] = useState('');
  const [advisories, setAdvisories] = useState<string[]>([]);
  const [advisory, setAdvisory] = useState('');
  const [result, setResult] = useState<Result | null>(null);
  const [bucket, setBucket] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    api<{ items: Snapshot[] }>('/inventories?limit=100', { signal: controller.signal })
      .then(value => setInventories(value.items))
      .catch(failure => { if (!controller.signal.aborted) setError(failure.message); });
    return () => controller.abort();
  }, []);
  useEffect(() => {
    if (!inventory) return;
    const controller = new AbortController();
    api<SecurityGraph>(`/v4/inventories/${encodeURIComponent(inventory)}/security-graph`, { signal: controller.signal })
      .then(graph => {
        if (!controller.signal.aborted) setAdvisories(
          graph.nodes.filter(node => node.type === 'ADVISORY').map(node => node.id).sort(),
        );
      })
      .catch(failure => { if (!controller.signal.aborted) setError(failure.message); });
    return () => controller.abort();
  }, [inventory]);
  async function evaluate() {
    setBusy(true);
    setError('');
    setResult(null);
    setBucket('');
    try {
      const query = new URLSearchParams({ advisory_id: advisory });
      setResult(await api<Result>(`/v4/inventories/${encodeURIComponent(inventory)}/blast-radius?${query}`));
    } catch (failure) {
      setError((failure as Error).message);
    } finally {
      setBusy(false);
    }
  }
  const groups = Object.entries(result?.affected ?? {});
  const rows = groups.filter(([group]) => !bucket || bucket === group).flatMap(([group, members]) =>
    members.map(member => ({ ...member, id: `${group}:${member.id}`, identity: member.id, group })),
  );
  return <>
    <PageHeading title="Blast Radius" />
    <ErrorBanner message={error} />
    <Panel title="Modeled advisory impact">
      <form className="panel-padding form-grid" onSubmit={event => { event.preventDefault(); void evaluate(); }}>
        <label>Inventory<select value={inventory} disabled={busy} onChange={event => {
          setInventory(event.target.value); setAdvisory(''); setAdvisories([]); setResult(null); setError('');
        }}>
          <option value="">Choose an inventory</option>
          {inventories.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
        </select></label>
        <label>Advisory<select value={advisory} disabled={busy || !inventory} onChange={event => {
          setAdvisory(event.target.value); setResult(null);
        }}>
          <option value="">Choose an advisory</option>
          {advisories.map(id => <option key={id} value={id}>{id}</option>)}
        </select></label>
        <div><button className="button primary" disabled={busy || !inventory || !advisory}>
          {busy ? 'Evaluating…' : 'Evaluate'}
        </button></div>
      </form>
    </Panel>
    {result && <>
      <Panel title={result.advisory_id}>
        <div className="panel-padding">
          <p>{result.coverage.findings} attributed findings · Stored links only</p>
          <label>Member type<select value={bucket} onChange={event => setBucket(event.target.value)}>
            <option value="">All types</option>
            {groups.map(([group, members]) => <option key={group} value={group}>{label(group)} ({members.length})</option>)}
          </select></label>
        </div>
        <DataTable rows={rows} columns={[
          { key: 'resource', header: 'Member', render: row => <span className="mono break-word">{row.identity}</span> },
          { key: 'group', header: 'Type', render: row => label(row.group) },
          { key: 'status', header: 'Freshness', render: row => <StatusBadge value={row.freshness} /> },
          { key: 'evidence', header: 'Evidence links', render: row => row.evidence_edge_ids.length },
        ]} emptyTitle="No members established by stored evidence" />
        <div className="panel-padding"><JsonView value={result} /></div>
      </Panel>
      {!!result.unknown.length && <Panel title="Unknown relationships">
        <ul className="panel-padding">{result.unknown.map((gap, index) =>
          <li key={index}><strong>{gap.missing_link}</strong> · {gap.reason}</li>,
        )}</ul>
      </Panel>}
    </>}
  </>;
}
