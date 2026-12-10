import { useEffect, useState } from 'react';
import { api, send } from './api';
import { DataTable, ErrorBanner, JsonView, Panel, StatusBadge, label } from './components';
import type { Contract, Job, Snapshot } from './types';

type Alternative = {
  cut_ids: string[];
  verification: string;
  findings_closed: string[];
  preserves: Record<string, string[]>;
  cost: { total_weight: number | null };
};
type ProposalJob = Job & {
  result?: { status: string; reason?: string; alternatives?: Alternative[]; conflict?: unknown; workspace?: unknown };
};

const proposalPath = '/v4/policy-synthesis/proposals';

export default function PolicySynthesisPanel({ snapshots, contracts, readOnly }: {
  snapshots: Snapshot[]; contracts: Contract[]; readOnly: boolean;
}) {
  const [inventoryId, setInventoryId] = useState('');
  const [selected, setSelected] = useState<string[]>([]);
  const [proposalId, setProposalId] = useState('');
  const [lookup, setLookup] = useState('');
  const [proposal, setProposal] = useState<ProposalJob | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const available = contracts.filter(contract => contract.id && contract.snapshot_id === inventoryId);

  useEffect(() => {
    if (!proposalId || proposal?.status === 'succeeded' || proposal?.status === 'failed' || proposal?.status === 'cancelled') return;
    const controller = new AbortController();
    const task = window.setTimeout(async () => {
      try {
        const value = await api<ProposalJob>(`${proposalPath}/${encodeURIComponent(proposalId)}`, { signal: controller.signal });
        if (!controller.signal.aborted) setProposal(value);
      } catch (failure) {
        if (!controller.signal.aborted) setError((failure as Error).message);
      }
    }, proposal ? 1000 : 0);
    return () => { window.clearTimeout(task); controller.abort(); };
  }, [proposalId, proposal]);

  async function queue() {
    setError('');
    setBusy(true);
    try {
      const job = await send<ProposalJob>(proposalPath, 'POST', { inventory_id: inventoryId, contract_ids: selected });
      setProposal(job);
      setProposalId(job.id);
      setLookup(job.id);
    } catch (failure) {
      setError((failure as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const result = proposal?.result;
  return <Panel title="Recovery-aware policy proposals">
    <ErrorBanner message={error} />
    {!readOnly && <form className="panel-padding form-grid" onSubmit={event => { event.preventDefault(); void queue(); }}>
      <label>Inventory
        <select value={inventoryId} onChange={event => { setInventoryId(event.target.value); setSelected([]); }}>
          <option value="">Choose an inventory</option>
          {snapshots.map(snapshot => <option key={snapshot.id} value={snapshot.id}>{snapshot.name}</option>)}
        </select>
      </label>
      <fieldset className="selection-field">
        <legend>Recovery contracts to preserve</legend>
        {available.map(contract => {
          const id = contract.id!;
          return <label className="check-row" key={id}>
            <input type="checkbox" checked={selected.includes(id)}
              disabled={!selected.includes(id) && selected.length >= 50}
              onChange={event => setSelected(current => event.target.checked ? [...current, id] : current.filter(item => item !== id))} />
            {contract.name}
          </label>;
        })}
        {!available.length && <p>No matching recovery contracts</p>}
      </fieldset>
      <div><button className="button primary" disabled={busy || !inventoryId || !selected.length}>
        {busy ? 'Queuing…' : 'Evaluate proposals'}
      </button></div>
    </form>}
    <form className="panel-padding form-grid" onSubmit={event => {
      event.preventDefault(); setError(''); setProposal(null); setProposalId(lookup.trim());
    }}>
      <label>Saved proposal ID<input value={lookup} onChange={event => setLookup(event.target.value)} maxLength={36} /></label>
      <div><button className="button" disabled={!lookup.trim()}>Open proposal</button></div>
    </form>
    {proposal && <div className="panel-padding"><p role="status">
      <StatusBadge value={proposal.status} /> · {proposal.message} · <span className="mono">{proposal.id}</span>
    </p></div>}
    {result && <>
      <div className="panel-padding"><p><StatusBadge value={result.status} />{result.reason ? ` · ${label(result.reason)}` : ''} · Draft controls</p></div>
      <DataTable columns={[
        { key: 'controls', header: 'Controls', render: row => row.cut_ids.join(', ') },
        { key: 'verification', header: 'Verification', render: row => <StatusBadge value={row.verification} /> },
        { key: 'exposure', header: 'Findings closed', render: row => row.findings_closed.length },
        { key: 'recovery', header: 'Contracts with surviving plans', render: row => Object.keys(row.preserves).length },
        { key: 'cost', header: 'Estimated cost', render: row => row.cost.total_weight ?? 'Unknown' },
      ]} rows={(result.alternatives ?? []).map((row, index) => ({ ...row, id: index }))}
      emptyTitle="No verified alternatives" />
      <div className="panel-padding"><JsonView title="Comparison and verification evidence" value={result.workspace ?? result.conflict ?? result} /></div>
    </>}
  </Panel>;
}
