import { useEffect, useState } from 'react';
import { api } from './api';
import { DataTable, date, ErrorBanner, PageHeading, Panel, Spinner, StatusBadge, label } from './components';
import type { Snapshot } from './types';

type Posture = {
  scope: string;
  inventory: { collected_at: string | null };
  graph_fingerprint: string;
  observation_status: string;
  exposure_by_severity: Record<string, number>;
  exposure_by_freshness: Record<string, number>;
  coverage: Record<string, number>;
  assessments: Record<string, number>;
  flagged_assessments: number;
};

export default function SecurityPosture() {
  const [snapshots, setSnapshots] = useState<Snapshot[]>([]);
  const [inventory, setInventory] = useState('');
  const [revision, setRevision] = useState(0);
  const [report, setReport] = useState<Posture | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    api<{ items: Snapshot[] }>('/inventories?limit=100', { signal: controller.signal })
      .then(value => setSnapshots(value.items))
      .catch(failure => { if (!controller.signal.aborted) setError(failure.message); });
    return () => controller.abort();
  }, []);
  useEffect(() => {
    setReport(null);
    if (!inventory) return;
    const controller = new AbortController();
    setBusy(true);
    setError('');
    api<Posture>(`/v4/inventories/${encodeURIComponent(inventory)}/security-posture`, { signal: controller.signal })
      .then(value => { if (!controller.signal.aborted) setReport(value); })
      .catch(failure => { if (!controller.signal.aborted) setError(failure.message); })
      .finally(() => { if (!controller.signal.aborted) setBusy(false); });
    return () => controller.abort();
  }, [inventory, revision]);

  function counts(values: Record<string, number>, caption: string) {
    return <DataTable columns={[
      { key: 'status', header: caption, render: row => label(row.id) },
      { key: 'count', header: 'Count', render: row => row.count, sortValue: row => row.count },
    ]} rows={Object.entries(values).map(([id, count]) => ({ id, count }))} emptyTitle="No records established" />;
  }

  return <>
    <PageHeading title="Security Posture" />
    <ErrorBanner message={error} />
    <Panel title="Inventory evidence">
      <div className="panel-padding form-grid">
        <label>Inventory<select value={inventory} onChange={event => {
          setInventory(event.target.value); setBusy(false); setError('');
        }}>
          <option value="">Choose an inventory</option>
          {snapshots.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
        </select></label>
        <div><button type="button" className="button" disabled={busy || !inventory}
          onClick={() => setRevision(value => value + 1)}>Refresh evidence</button></div>
      </div>
      {busy && <Spinner text="Loading posture evidence" />}
      {report && <div className="panel-padding">
        <p><StatusBadge value={report.observation_status} /> · Inventory collected {report.inventory.collected_at ? date(report.inventory.collected_at) : 'at an unknown time'}</p>
        <p className="mono break-word">Graph SHA-256 {report.graph_fingerprint}</p>
      </div>}
    </Panel>
    {report && <>
      <Panel title="Exposure coverage">{counts(report.coverage, 'Evidence')}</Panel>
      <div className="detail-grid">
        <Panel title="Exposure severity">{counts(report.exposure_by_severity, 'Severity')}</Panel>
        <Panel title="Exposure freshness">{counts(report.exposure_by_freshness, 'Freshness')}</Panel>
      </div>
      <Panel title="Saved recovery assessments">
        {counts({ ...report.assessments, reassessment_needed: report.flagged_assessments }, 'Status')}
      </Panel>
    </>}
  </>;
}
