import { useEffect, useState } from 'react';
import { api, send } from './api';
import { DataTable, ErrorBanner, JsonView, PageHeading, Panel, StatusBadge, label } from './components';

type Model = { id: string; family: string; category: string; steps: number };
type Trace = { states: number[]; cycle_start?: number };
type Check = {
  model_id: string;
  scope: string;
  fairness: string;
  duration_ms?: number;
  explicit: {
    status: string;
    reason?: string;
    reachable_states?: number;
    possible_recovery?: { holds: boolean; witness: number[] | null };
    inevitable_recovery?: { holds: boolean; counterexample: Trace | null };
    avoids_failure?: { holds: boolean; counterexample: number[] | null };
    non_goal_deadlocks?: number[];
  };
  bounded_failure: { status: string; reason?: string; max_steps?: number; states?: number[] };
};

type Prediction = {
  available: boolean;
  predicted_seconds?: number;
  model_version?: string;
  model?: string;
  held_out_mae_seconds?: number;
  reason?: string;
};

export default function FormalVerification({ readOnly = false }: { readOnly?: boolean }) {
  const [models, setModels] = useState<Model[]>([]);
  const [model, setModel] = useState('');
  const [steps, setSteps] = useState('8');
  const [result, setResult] = useState<Check | null>(null);
  const [prediction, setPrediction] = useState<Prediction | null>(null);
  const [replays, setReplays] = useState<Partial<Record<"liveness" | "failure", boolean>>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    api<{ models: Model[] }>('/v4/formal/models', { signal: controller.signal })
      .then(value => setModels(value.models))
      .catch(failure => { if (!controller.signal.aborted) setError(failure.message); });
    return () => controller.abort();
  }, []);
  useEffect(() => {
    if (!model || !/^\d+$/.test(steps) || Number(steps) > 32) { setPrediction(null); return; }
    const controller = new AbortController();
    api<Prediction>(`/v4/formal/models/${encodeURIComponent(model)}/runtime-prediction?steps=${Number(steps)}`, { signal: controller.signal })
      .then(value => setPrediction(value))
      .catch(() => { if (!controller.signal.aborted) setPrediction(null); });
    return () => controller.abort();
  }, [model, steps]);

  const base = `/v4/formal/models/${encodeURIComponent(model)}`;
  const validSteps = /^\d+$/.test(steps) && Number(steps) <= 32;
  const lasso = result?.explicit.inevitable_recovery?.counterexample;
  const failure = result?.bounded_failure.states ?? result?.explicit.avoids_failure?.counterexample;
  const traces = [
    ...(lasso ? [{ kind: 'liveness' as const, trace: lasso }] : []),
    ...(failure ? [{ kind: 'failure' as const, trace: { states: failure } as Trace }] : []),
  ];

  async function check() {
    setResult(null);
    setReplays({});
    setError('');
    setBusy(true);
    try {
      setResult(await api<Check>(`${base}/check?steps=${Number(steps)}`));
    } catch (failure) {
      setError((failure as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function replayTrace(kind: 'liveness' | 'failure', trace: Trace) {
    setBusy(true);
    setError('');
    try {
      const outcome = await send<{ valid: boolean }>(`${base}/replay`, 'POST', trace);
      setReplays(current => ({ ...current, [kind]: outcome.valid }));
    } catch (failure) {
      setError((failure as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const properties = result ? [
    { id: 'possible', name: 'Possible validation', formula: 'CTL EF validated', holds: result.explicit.possible_recovery?.holds },
    { id: 'inevitable', name: 'Inevitable validation', formula: 'CTL AF validated / universal LTL F validated', holds: result.explicit.inevitable_recovery?.holds },
    { id: 'failure', name: 'Failure invariant', formula: 'CTL AG ¬failure / universal LTL G ¬failure', holds: result.explicit.avoids_failure?.holds },
  ] : [];

  return <>
    <PageHeading title="Formal Verification" />
    <ErrorBanner message={error} />
    <Panel title="Bundled finite reference models">
      <form className="panel-padding form-grid" onSubmit={event => { event.preventDefault(); void check(); }}>
        <label>Reference model
          <select value={model} disabled={busy} onChange={event => {
            const selected = models.find(item => item.id === event.target.value);
            setModel(event.target.value);
            setSteps(String(selected?.steps ?? 8));
            setResult(null);
            setReplays({});
          }}>
            <option value="">Choose a model</option>
            {['analytical', 'extended'].map(family => <optgroup key={family} label={label(family)}>
              {models.filter(item => item.family === family).map(item => (
                <option key={item.id} value={item.id}>{label(item.id)}</option>
              ))}
            </optgroup>)}
          </select>
        </label>
        <label>SMT transition bound
          <input type="number" min="0" max="32" step="1" value={steps} disabled={busy}
            onChange={event => { setSteps(event.target.value); setResult(null); setReplays({}); }} />
        </label>
        <div><button className="button primary" disabled={busy || !model || !validSteps}>{busy ? 'Working…' : 'Verify'}</button></div>
      </form>
    </Panel>
    {model && <Panel title="ML-Assisted Verification Insights">
      <div className="panel-padding">
        <p>ML estimates are advisory. Formal verification determines the actual verdict.</p>
        {prediction === null && <p>Estimating…</p>}
        {prediction !== null && !prediction.available && <p>Prediction unavailable{ prediction.reason ? `: ${prediction.reason}` : ''}.</p>}
        {prediction !== null && prediction.available && <>
          <p>Estimated verification runtime: {prediction.predicted_seconds} seconds</p>
          <p>The Random Forest underperformed the training median on held-out MAE, RMSE and R². Use the measured execution time for verification evidence.</p>
          <p>Model: {prediction.model ?? 'Random Forest'}{prediction.model_version ? ` (${prediction.model_version})` : ''}</p>
          {prediction.held_out_mae_seconds !== undefined && <p>Held-out prediction error: MAE {prediction.held_out_mae_seconds} seconds</p>}
        </>}
        {result?.duration_ms !== undefined && <p>Actual measured execution time: {(result.duration_ms / 1000).toFixed(3)} seconds</p>}
      </div>
    </Panel>}
    {result && <>
      <Panel title="Property results">
        <div className="panel-padding">
          <p>Scope: finite reference model · Fairness: {result.fairness}</p>
          <p>Explicit check: {label(result.explicit.status)}{result.explicit.reason ? ` · ${result.explicit.reason}` : ''}</p>
          <p>Bounded failure: {label(result.bounded_failure.status)}{result.bounded_failure.max_steps !== undefined ? ` · ${result.bounded_failure.max_steps} transitions` : ''}</p>
          {result.explicit.reachable_states !== undefined && <p>Reachable states: {result.explicit.reachable_states} · Non-goal deadlocks: {result.explicit.non_goal_deadlocks?.join(', ') || 'None'}</p>}
        </div>
        <DataTable columns={[
          { key: 'name', header: 'Property', render: row => row.name },
          { key: 'formula', header: 'Formula', render: row => row.formula },
          { key: 'result', header: 'Result', render: row => <StatusBadge value={row.holds === undefined ? 'unknown' : row.holds ? 'holds' : 'violated'} /> },
        ]} rows={properties} emptyTitle="No properties checked" />
      </Panel>
      {traces.map(({ kind, trace }) => (
        <Panel key={kind} title={`${label(kind)} counterexample`}
          action={readOnly ? undefined : <button className="button" type="button" disabled={busy}
            onClick={() => void replayTrace(kind, trace)}>Replay {kind} trace</button>}>
          <div className="panel-padding">
            {replays[kind] !== undefined && <p role="status">{replays[kind] ? 'Replay verified' : 'Replay rejected'}</p>}
            <ol aria-label={`${kind} state trace`}>{trace.states.map((state, index) => (
              <li key={index}>State {state}{trace.cycle_start === index ? ' · cycle start' : ''}</li>
            ))}</ol>
          </div>
        </Panel>
      ))}
      <Panel title="Verification evidence"><div className="panel-padding"><JsonView value={result} /></div></Panel>
    </>}
  </>;
}
