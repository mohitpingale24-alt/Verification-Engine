import { useState } from 'react';
import { api, send } from './api';
import { Badge, date, ErrorBanner, Field, JsonView, Panel, Spinner } from './components';
import { PageControls, useCollectionPage } from './pagination';
import type { Job } from './types';

type LabRun = {
  id: string;
  verdict: string;
  created_at: string;
  rows_lost: number | null;
  export_id: string | null;
  measured_recovery_seconds?: unknown;
  steps?: { step: string; verdict: string }[];
};

const RUNS = '/operational-lab/runs';

export default function OperationalLab({ postgres }: { postgres: boolean }) {
  const jobs = useCollectionPage<Job>('/jobs', 'p9_lab_run');
  const runs = useCollectionPage<LabRun>(RUNS);
  const [authorized, setAuthorized] = useState(false);
  const [adapter, setAdapter] = useState('sqlite');
  const [busy, setBusy] = useState(false);
  const [selected, setSelected] = useState<LabRun | null>(null);
  const [error, setError] = useState('');
  const active = jobs.items.find(job => job.status === 'queued' || job.status === 'running');

  async function launch() {
    setBusy(true);
    setError('');
    try {
      await send('/jobs/operational-lab', 'POST', { authorize_disposable_failure: authorized, adapter });
      setAuthorized(false);
      jobs.refresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function cancel(job: Job) {
    setBusy(true);
    try {
      await send(`/jobs/${encodeURIComponent(job.id)}/cancel`, 'POST');
      jobs.refresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function open(id: string) {
    setBusy(true);
    setError('');
    try {
      setSelected(await api<LabRun>(`${RUNS}/${encodeURIComponent(id)}`));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return <Panel title="Operational lab">
    <div className="panel-padding stack">
      <p className="muted small">Synthetic exposure and drift controls. Database recovery runs against disposable workloads.</p>
      <ErrorBanner message={error || jobs.error || runs.error} />
      <div className="toolbar">
        {postgres && <Field label="Database engines">
          <select value={adapter} onChange={event => setAdapter(event.target.value)}>
            <option value="sqlite">SQLite</option>
            <option value="postgres">SQLite and local PostgreSQL</option>
          </select>
        </Field>}
        <label className="check-row">
          <input type="checkbox" checked={authorized} onChange={event => setAuthorized(event.target.checked)} />
          Authorize failure exercises in disposable databases
        </label>
        <button className="button" type="button" disabled={busy || !authorized || Boolean(active)}
          onClick={() => void launch()}>Run laboratory</button>
      </div>
      {active && <div className="toolbar" role="status">
        <Badge value={active.status} /> <span>{active.message}</span>
        <button className="button" type="button" disabled={busy || active.cancel_requested}
          onClick={() => void cancel(active)}>Cancel laboratory run</button>
      </div>}
      {runs.loading && <Spinner text="Reading laboratory evidence" />}
      {!runs.loading && runs.items.length === 0 && <p role="status">No operational lab evidence recorded</p>}
      {runs.items.length > 0 && <div className="table-wrap" ref={runs.listRef}>
        <table className="data-table" aria-label="Operational lab evidence">
          <thead><tr><th scope="col">Recorded</th><th scope="col">Verdict</th>
            <th scope="col">Lost orders in validated recoveries</th><th scope="col">Evidence</th></tr></thead>
          <tbody>{runs.items.map(run => <tr key={run.id}>
            <td>{date(run.created_at)}</td><td><Badge value={run.verdict} /></td>
            <td>{run.rows_lost ?? 'Unknown'}</td>
            <td><button className="text-button" type="button" disabled={busy} onClick={() => void open(run.id)}>View run</button></td>
          </tr>)}</tbody>
        </table>
      </div>}
      <PageControls page={runs} />
      {selected && <div className="stack">
        <JsonView title="Recovery measurements" value={selected.measured_recovery_seconds} />
        <JsonView title="Step evidence" value={selected.steps} />
        {selected.export_id && <a className="button" href={`/api${RUNS}/${encodeURIComponent(selected.id)}/export`} download>
          Export operational lab evidence
        </a>}
      </div>}
    </div>
  </Panel>;
}
