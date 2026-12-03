import { useEffect, useState, type FormEvent } from 'react';
import { LifeBuoy } from 'lucide-react';
import { api, collection, send } from './api';
import { useCollectionPage, PageControls } from './pagination';
import { Badge, DataTable, date, Empty, ErrorBanner, Field, Modal, PageHeading, Panel, short, Spinner, label } from './components';
import type { Analysis, Contract, RecoveryExecutionRow, RecoverySelectionRow } from './types';

export function labAlternativeId(release: string, point: string) {
  if (!release.trim() || !point.trim()) throw new Error('A lab alternative needs a release and a backup point.');
  return `${release.trim()}@${point.trim()}`;
}
export function recoverySelectionRequest(source: string, analysisId: string, labRunId: string, alternativeId: string, rationale: string) {
  if (source !== 'analysis' && source !== 'lab') throw new Error('Choose whether the alternative comes from an analysis or a lab run.');
  if (source === 'analysis' && !analysisId) throw new Error('An analysis selection needs an analysis.');
  if (source === 'lab' && !labRunId) throw new Error('A lab selection needs a lab run.');
  if (!alternativeId.trim()) throw new Error('Choose the recovery alternative to select.');
  return { source, ...(source === 'analysis' ? { analysis_id: analysisId } : { lab_run_id: labRunId }), alternative_id: alternativeId.trim(), rationale: rationale.trim() };
}

export function recoveryExecutionRequest(adapter: string, scenario: string) {
  if (adapter !== 'sqlite' && adapter !== 'postgres') throw new Error('Choose SQLite or PostgreSQL for the execution.');
  if (!scenario.trim()) throw new Error('Choose the lab scenario to restore under.');
  return { adapter, scenario: scenario.trim() };
}

type AnalysisPlan = { backup_id: string; feasible: boolean | null; unmet?: unknown[] };
type LabPair = { release: string; point: string; decision: string; requirements?: Record<string, string> };

function analysisPlans(result: Record<string, unknown> | undefined): AnalysisPlan[] {
  const plans = (result?.recovery_plans ?? result?.plans ?? []) as AnalysisPlan[];
  return Array.isArray(plans) ? plans.filter(p => p && typeof p.backup_id === 'string') : [];
}
function labPairs(result: Record<string, unknown> | undefined): LabPair[] {
  const runs = ((result?.report ?? {}) as Record<string, unknown>).runs;
  const pairs: LabPair[] = [];
  if (Array.isArray(runs)) for (const run of runs) {
    const selection = (run as Record<string, unknown>)?.software_selection as Record<string, unknown> | undefined;
    for (const pair of (selection?.pairs ?? []) as LabPair[]) {
      if (pair && typeof pair.release === 'string' && typeof pair.point === 'string') pairs.push(pair);
    }
  }
  return pairs;
}

export default function RecoverySelection({ readOnly = false }: { readOnly?: boolean }) {
  const [contracts, setContracts] = useState<Contract[]>([]);
  const [isOwner, setIsOwner] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    void collection<Contract>('/contracts', { signal: controller.signal }).then(r => { if (!controller.signal.aborted) setContracts(r.items); }).catch(() => undefined);
    void api<{ can_manage_team: boolean }>('/team/access', { signal: controller.signal }).then(a => { if (!controller.signal.aborted) setIsOwner(a.can_manage_team); }).catch(() => undefined);
    return () => controller.abort();
  }, []);
  const selectionsPage = useCollectionPage<RecoverySelectionRow>('/recovery-selections');
  const analysesPage = useCollectionPage<Analysis>('/analyses');
  const runsPage = useCollectionPage<{ id: string; status: string; created_at: string }>('/lab/runs');
  const [analysisId, setAnalysisId] = useState('');
  const [analysisDetail, setAnalysisDetail] = useState<Analysis>();
  const [analysisLoading, setAnalysisLoading] = useState(false), [analysisError, setAnalysisError] = useState('');
  const [runId, setRunId] = useState('');
  const [runDetail, setRunDetail] = useState<{ id: string; result?: Record<string, unknown> }>();
  const [runLoading, setRunLoading] = useState(false), [runError, setRunError] = useState('');
  const [selecting, setSelecting] = useState<{ source: 'analysis' | 'lab'; analysisId: string; labRunId: string; alternativeId: string; label: string } | null>(null);
  const [rationale, setRationale] = useState('');
  const [busy, setBusy] = useState(''), [error, setError] = useState(''), [notice, setNotice] = useState('');
  const [execSelection, setExecSelection] = useState<RecoverySelectionRow | null>(null);
  const [executions, setExecutions] = useState<RecoveryExecutionRow[]>([]);
  const [execLoading, setExecLoading] = useState(false);
  const [execAdapter, setExecAdapter] = useState('sqlite'), [execScenario, setExecScenario] = useState('data_deletion');
  const [execBusy, setExecBusy] = useState('');
  useEffect(() => {
    if (!analysisId) { setAnalysisDetail(undefined); return; }
    const controller = new AbortController();
    setAnalysisLoading(true); setAnalysisError('');
    void api<Analysis>(`/analyses/${encodeURIComponent(analysisId)}`, { signal: controller.signal })
      .then(a => { if (!controller.signal.aborted) setAnalysisDetail(a); })
      .catch(e => { if (!controller.signal.aborted && (e as Error).name !== 'AbortError') setAnalysisError((e as Error).message); })
      .finally(() => { if (!controller.signal.aborted) setAnalysisLoading(false); });
    return () => controller.abort();
  }, [analysisId]);
  useEffect(() => {
    if (!runId) { setRunDetail(undefined); return; }
    const controller = new AbortController();
    setRunLoading(true); setRunError('');
    void api<{ id: string; result?: Record<string, unknown> }>(`/lab/runs/${encodeURIComponent(runId)}`, { signal: controller.signal })
      .then(r => { if (!controller.signal.aborted) setRunDetail(r); })
      .catch(e => { if (!controller.signal.aborted && (e as Error).name !== 'AbortError') setRunError((e as Error).message); })
      .finally(() => { if (!controller.signal.aborted) setRunLoading(false); });
    return () => controller.abort();
  }, [runId]);
  async function select(e: FormEvent) {
    e.preventDefault();
    if (!selecting) return;
    setBusy('select'); setError(''); setNotice('');
    try {
      await send('/recovery-selections', 'POST', recoverySelectionRequest(selecting.source, selecting.analysisId, selecting.labRunId, selecting.alternativeId, rationale));
      setNotice(`Selected ${selecting.label}. It is recorded as selected — nothing is approved by selecting it.`);
      setSelecting(null); setRationale('');
      selectionsPage.refresh();
    } catch (err) { setError((err as Error).message); } finally { setBusy(''); }
  }
  async function approve(selection: RecoverySelectionRow) {
    setBusy(`approve:${selection.id}`); setError(''); setNotice('');
    try {
      await send(`/recovery-selections/${encodeURIComponent(selection.id)}/approve`, 'POST');
      setNotice(`Approved ${selection.alternative_id}. Approval is an explicit owner decision, independent from the solver's recommendation.`);
      selectionsPage.refresh();
    } catch (err) { setError((err as Error).message); } finally { setBusy(''); }
  }
  async function loadExecutions(selection: RecoverySelectionRow) {
    setExecSelection(selection); setExecLoading(true);
    try {
      const page = await api<{ items: RecoveryExecutionRow[] }>(`/recovery-selections/${encodeURIComponent(selection.id)}/executions`);
      setExecutions(page.items);
    } catch (err) { setError((err as Error).message); } finally { setExecLoading(false); }
  }
  async function evaluate(selection: RecoverySelectionRow) {
    setExecBusy(`evaluate:${selection.id}`); setError(''); setNotice('');
    try {
      await send(`/recovery-selections/${encodeURIComponent(selection.id)}/executions/evaluate`, 'POST', recoveryExecutionRequest(execAdapter, execScenario));
      setNotice(`Evaluated ${selection.alternative_id} against a disposable lab resource. No restore ran — approve the execution to authorise one.`);
      await loadExecutions(selection);
    } catch (err) { setError((err as Error).message); } finally { setExecBusy(''); }
  }
  async function executionAction(execution: RecoveryExecutionRow, action: 'approve' | 'restore' | 'cancel' | 'validate') {
    setExecBusy(`${action}:${execution.id}`); setError(''); setNotice('');
    try {
      const body = action === 'restore' ? recoveryExecutionRequest(execution.adapter, execScenario) : undefined;
      await send(`/recovery-selections/${encodeURIComponent(execution.selection_id)}/executions/${encodeURIComponent(execution.id)}/${action}`, 'POST', body);
      setNotice(action === 'approve' ? `Execution approved. Restore is now authorised for ${execSelection?.alternative_id ?? 'this selection'}.`
        : action === 'restore' ? 'Restore executed against a disposable lab resource. See the measured duration and data loss below.'
        : action === 'cancel' ? 'Execution cancelled.'
        : 'Independent validation recorded on the execution.');
      if (execSelection) await loadExecutions(execSelection);
      selectionsPage.refresh();
    } catch (err) { setError((err as Error).message); } finally { setExecBusy(''); }
  }
  const plans = analysisPlans(analysisDetail?.result as Record<string, unknown> | undefined);
  const pairs = labPairs(runDetail?.result);
  return <>
    <PageHeading title="Recovery Selection" />
    <ErrorBanner message={error} />
    {notice && <div className="success-banner" role="status"><span>{notice}</span></div>}
    <Panel title="Recorded selections" subtitle={`${selectionsPage.items.length} on this page`}>
      {selectionsPage.loading ? <div className="panel-padding"><Spinner text="Loading selections" /></div> : !selectionsPage.items.length ? <Empty title="No recovery alternative selected yet" description="Pick an alternative from an assessment or a lab exercise below. Selecting records your choice; approval is a separate explicit action." icon={<LifeBuoy size={28} />} /> : <DataTable<RecoverySelectionRow> columns={[
        { key: 'alternative', header: 'Alternative', render: s => <><strong className="mono">{s.alternative_id}</strong><small>{s.source === 'analysis' ? 'Assessment plan' : 'Lab selection pair'}</small></>, sortValue: s => s.alternative_id },
        { key: 'status', header: 'Status', render: s => <Badge value={s.status} /> },
        { key: 'rationale', header: 'Rationale', render: s => s.rationale ?? '—' },
        { key: 'created', header: 'Selected', render: s => date(s.created_at), sortValue: s => s.created_at },
        { key: 'approved', header: 'Approved', render: s => s.approved_at ? date(s.approved_at) : '—' },
        { key: 'actions', header: 'Actions', render: s => <div className="toolbar">{s.status === 'approved' ? <Badge value="approved" /> : <button className="button small-button" disabled={readOnly || !isOwner || busy === `approve:${s.id}`} title={isOwner ? 'Approve this selection' : 'Only the workspace owner can approve a selection'} onClick={() => void approve(s)}>{busy === `approve:${s.id}` ? <Spinner text="Approving" /> : 'Approve'}</button>}<button className="button small-button" disabled={readOnly} onClick={() => void loadExecutions(s)}>Executions</button></div> },
      ]} rows={selectionsPage.items} emptyTitle="No recovery alternative selected yet" emptyDescription="Pick an alternative from an assessment or a lab exercise below." />}
      <PageControls page={selectionsPage} />
    </Panel>
    <Panel title="Recovery executions" subtitle={execSelection ? `For ${execSelection.alternative_id}` : 'Choose a selection above'}>
      <div className="panel-padding stack">
        <p className="muted small">Executions restore only disposable lab resources — a throwaway SQLite copy, or disposable PostgreSQL containers. Nothing here restores a production database or a cloud account. Evaluate predicts the restore without running one; Restore runs the real restore through the adapter and only for an approved selection with an approved execution.</p>
        {!execSelection ? <Empty title="No selection chosen for execution" description="Use Executions on a recorded selection to evaluate it, approve the execution, and restore it." icon={<LifeBuoy size={28} />} /> : <>
          <div className="toolbar">
            <label>Adapter <select value={execAdapter} disabled={readOnly} onChange={e => setExecAdapter(e.target.value)}><option value="sqlite">SQLite</option><option value="postgres">PostgreSQL</option></select></label>
            <label>Scenario <select value={execScenario} disabled={readOnly} onChange={e => setExecScenario(e.target.value)}>{['data_deletion', 'backup_integrity_failure', 'wrong_business_data', 'backup_unavailable'].map(s => <option key={s} value={s}>{label(s)}</option>)}</select></label>
            <button className="button primary" disabled={readOnly || execBusy === `evaluate:${execSelection.id}`} onClick={() => void evaluate(execSelection)}>{execBusy === `evaluate:${execSelection.id}` ? <Spinner text="Evaluating" /> : 'Evaluate'}</button>
          </div>
          {execLoading ? <Spinner text="Loading executions" /> : !executions.length ? <Empty title="No executions yet" description="Evaluate this selection to record its predicted restore time and data loss." /> : <DataTable<RecoveryExecutionRow> columns={[
            { key: 'adapter', header: 'Adapter', render: e => <span className="mono">{e.adapter}</span> },
            { key: 'status', header: 'Status', render: e => <><Badge value={e.status} /><small>{e.progress}%{e.current_operation ? ` · ${e.current_operation}` : ''}</small></> },
            { key: 'rto', header: 'Restore time', render: e => (e.data_loss as Record<string, unknown>).measured_duration_ms != null ? `${(e.data_loss as Record<string, unknown>).measured_duration_ms} ms` : (e.data_loss as Record<string, unknown>).predicted_rto_ms != null ? `~${(e.data_loss as Record<string, unknown>).predicted_rto_ms} ms predicted` : '—' },
            { key: 'loss', header: 'Rows lost', render: e => (e.data_loss as Record<string, unknown>).measured_rows_lost != null ? String((e.data_loss as Record<string, unknown>).measured_rows_lost) : (e.data_loss as Record<string, unknown>).predicted_rows_lost != null ? `${String((e.data_loss as Record<string, unknown>).predicted_rows_lost)} predicted` : '—' },
            { key: 'validation', header: 'Validation', render: e => e.validation ? (e.validation.passed ? 'Passed' : 'Failed') : '—' },
            { key: 'error', header: 'Reason', render: e => e.error ? <small>{e.error}</small> : '—' },
            { key: 'actions', header: 'Actions', render: e => <div className="toolbar">
              <button className="button small-button" disabled={readOnly || !isOwner || e.status !== 'evaluating' || execBusy === `approve:${e.id}`} title={isOwner ? 'Approve this execution to authorise a restore' : 'Only the workspace owner can approve an execution'} onClick={() => void executionAction(e, 'approve')}>{execBusy === `approve:${e.id}` ? <Spinner text="Approving" /> : 'Approve'}</button>
              <button className="button small-button" disabled={readOnly || !isOwner || e.status !== 'approved' || execSelection.status !== 'approved' || execBusy === `restore:${e.id}`} title={execSelection.status !== 'approved' ? 'The selection itself must be approved before restore' : isOwner ? 'Execute the real restore through the adapter' : 'Only the workspace owner can restore'} onClick={() => void executionAction(e, 'restore')}>{execBusy === `restore:${e.id}` ? <Spinner text="Restoring" /> : 'Restore'}</button>
              <button className="button small-button" disabled={readOnly || !isOwner || (e.status !== 'evaluating' && e.status !== 'approved') || execBusy === `cancel:${e.id}`} onClick={() => void executionAction(e, 'cancel')}>{execBusy === `cancel:${e.id}` ? <Spinner text="Cancelling" /> : 'Cancel'}</button>
              <button className="button small-button" disabled={readOnly || e.status !== 'succeeded' || execBusy === `validate:${e.id}`} title="Independent business validation after execution" onClick={() => void executionAction(e, 'validate')}>{execBusy === `validate:${e.id}` ? <Spinner text="Validating" /> : 'Validate'}</button>
              <a className="button small-button" href={`/api/recovery-selections/${encodeURIComponent(e.selection_id)}/executions/${encodeURIComponent(e.id)}/export`} download>Export</a>
            </div> },
          ]} rows={executions} emptyTitle="No executions yet" emptyDescription="Evaluate this selection to record its predicted restore time and data loss." />}
        </>}
      </div>
    </Panel>
    <div className="detail-grid">
      <Panel title="From saved assessments">
        <div className="panel-padding">
          <Field label="Assessment"><select value={analysisId} onChange={e => setAnalysisId(e.target.value)}><option value="">Choose an assessment</option>{analysesPage.items.map(a => <option key={a.id} value={a.id}>{contracts.find(c => c.id === a.contract_id)?.name ?? short(a.contract_id, 24)} · {a.status} · {date(a.created_at)}</option>)}</select></Field>
          {analysisLoading && <Spinner text="Loading assessment" />}
          <ErrorBanner message={analysisError} />
          {analysisDetail && (plans.length ? <div className="stack">{plans.map(p => <div className="coverage-item" key={p.backup_id}><div><strong className="mono">{p.backup_id}</strong><small>Feasible: {p.feasible === true ? 'yes' : p.feasible === false ? 'no' : 'unknown'}{p.unmet?.length ? ` · Unmet: ${p.unmet.length}` : ''}</small></div><button className="button small-button" disabled={readOnly} onClick={() => setSelecting({ source: 'analysis', analysisId: analysisDetail.id, labRunId: '', alternativeId: p.backup_id, label: p.backup_id })}>Select</button></div>)}</div> : <Empty title="No recovery plans recorded" description="This assessment recorded no recovery plans to select from." />)}
          {!analysisDetail && !analysisLoading && <p className="muted small">Choose an assessment to inspect its recorded recovery plans.</p>}
        </div>
      </Panel>
      <Panel title="From lab exercises">
        <div className="panel-padding">
          <Field label="Lab exercise"><select value={runId} onChange={e => setRunId(e.target.value)}><option value="">Choose a lab run</option>{runsPage.items.map(r => <option key={r.id} value={r.id}>{short(r.id, 24)} · {r.status} · {date(r.created_at)}</option>)}</select></Field>
          {runLoading && <Spinner text="Loading lab run" />}
          <ErrorBanner message={runError} />
          {runDetail && (pairs.length ? <div className="stack">{pairs.map(p => <div className="coverage-item" key={`${p.release}@${p.point}`}><div><strong className="mono">{p.release} @ {p.point}</strong><small>Exercise decision: {label(p.decision)}</small></div><button className="button small-button" disabled={readOnly} onClick={() => setSelecting({ source: 'lab', analysisId: '', labRunId: runDetail.id, alternativeId: labAlternativeId(p.release, p.point), label: `${p.release} @ ${p.point}` })}>Select</button></div>)}</div> : <Empty title="No selection pairs recorded" description="This lab run recorded no software-selection pairs to select from." />)}
          {!runDetail && !runLoading && <p className="muted small">Choose a lab run to inspect its recorded selection pairs.</p>}
        </div>
      </Panel>
    </div>
    {selecting && <Modal title={`Select ${selecting.label}?`} subtitle={selecting.source === 'analysis' ? 'From a saved assessment' : 'From a lab exercise'} onClose={() => setSelecting(null)}>
      <form onSubmit={select} className="modal-body"><ErrorBanner message={error} />
        <p className="muted small">Selecting records your choice with status "selected". It does not approve the alternative and does not change any cloud configuration.</p>
        <Field label="Rationale" hint="Why this alternative, recorded with the selection."><textarea rows={3} value={rationale} onChange={e => setRationale(e.target.value)} placeholder="Why this alternative was chosen." /></Field>
        <div className="modal-actions"><button type="button" className="button" onClick={() => setSelecting(null)}>Cancel</button><button className="button primary" disabled={busy === 'select'}>{busy === 'select' ? <Spinner text="Selecting" /> : 'Select alternative'}</button></div>
      </form>
    </Modal>}
  </>;
}
