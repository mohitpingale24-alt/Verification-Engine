import PolicyExplorer from './PolicyExplorer';
import PolicyRecheck from './PolicyRecheck';
import { RecoverabilityDetail, RecoverabilityDialog } from './Recoverability';
import { useCollectionPage, PageControls } from './pagination';
import { readTimingFormConstraints, checkTimingSize, type TimingFormConstraints, readTimingChoices, readOperationChoices, emptyOperationDelays, readTimingLimits, timingNumber, timingInput, type TimingLimits } from './capabilities';
import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { ArrowLeft, CheckCircle2, Clock3, Download, FileCheck2, Play, Plus, RotateCcw, ShieldAlert, ShieldCheck, SlidersHorizontal, Square } from 'lucide-react';
import { api, send } from './api';
import { EvidenceReviews } from './EvidenceReviews';
import { EvidenceMonitoring } from './EvidenceMonitoring';
import { Badge, date, DependencyGraph, Empty, ErrorBanner, Field, JsonView, label, Modal, PageHeading, Panel, short, Spinner, Tabs, tabListKeyDown, Values, type GraphEdge, type GraphNode } from './components';
import type { Analysis, ContainmentOperation, ContainmentTiming, Contract, Job, ObservationField, RecoveryContainmentSafety, RecoveryObservationField, RecoveryOperation, RecoveryTiming, RestoreOutcome, Snapshot, TimedContainmentResult, ValidationOutcome } from './types';

// gaps-retry: kinds the retry endpoint accepts (idempotent re-runs
// only — see backend/app/gaps_retry.py). A Retry button is shown only
// on failed jobs of these kinds with retry budget left; the server
// re-checks kind, status, budget, queue and permissions, so a row the
// server refuses reports the reason instead of silently doing nothing.
// Cancelled jobs get no button: cancelling is a deliberate operator
// stop and the endpoint refuses to re-run one (409).
const RETRYABLE_JOB_KINDS = ['collection', 'sbom_scan', 'analysis', 'reassessment', 'hardening', 'requalification'];

export function JobTable({ jobs, onCancel, onResult, compact = false }: { jobs: Job[]; onCancel: (id: string) => Promise<void>; onResult: (job: Job) => void; compact?: boolean }) {
  const [cancelling, setCancelling] = useState('');
  const [retrying, setRetrying] = useState('');
  const [retried, setRetried] = useState<Record<string, string>>({});
  const [retryError, setRetryError] = useState('');
  function retryable(job: Job) {
    // retry_count is served by the retry endpoint's own view; list rows
    // do not carry it yet, so an absent count means "budget unknown" and
    // the server enforces the 3-retry cap (409, shown inline below).
    const retryCount = (job as unknown as { retry_count?: number }).retry_count ?? 0;
    return job.status === 'failed' && RETRYABLE_JOB_KINDS.includes(job.kind) && retryCount < 3 && !retried[job.id];
  }
  async function retry(id: string) {
    setRetrying(id); setRetryError('');
    try { const created = await send<Job>(`/jobs/${id}/retry`, 'POST', {}); setRetried(r => ({ ...r, [id]: created.id })); } catch (e) { setRetryError((e as Error).message); } finally { setRetrying(''); }
  }
  return !jobs.length ? <Empty title="No jobs yet" description="Cloud collections and assessments run as durable jobs. Their progress and saved results will appear here." icon={<Clock3 size={28} />} /> : <>{retryError && <div className="panel-padding"><ErrorBanner message={retryError} /></div>}<div className="table-scroll"><table><thead><tr><th>Job</th><th>Status / progress</th>{!compact && <th>Created</th>}<th>Details</th><th></th></tr></thead><tbody>{jobs.map(job => <tr key={job.id}><td><strong>{label(job.kind)}</strong><small className="mono" title={job.id}>{short(job.id, 18)}</small></td><td><Badge value={job.status} /><div className="progress-line"><div className="progress-track" role="progressbar" aria-label={`${job.kind} progress`} aria-valuenow={job.progress} aria-valuemin={0} aria-valuemax={100}><span style={{ width: `${Math.max(0, Math.min(100, job.progress))}%` }} /></div><small>{job.progress}%</small></div></td>{!compact && <td>{date(job.created_at)}</td>}<td className="job-message">{job.error || job.message || 'Waiting for worker'}{job.finished_at && <small>Finished {date(job.finished_at)}</small>}</td><td>{['queued', 'running'].includes(job.status) ? <button className="button small-button" disabled={cancelling === job.id} onClick={async () => { setCancelling(job.id); try { await onCancel(job.id); } finally { setCancelling(''); } }}>{cancelling === job.id ? <Spinner text="Cancelling" /> : <><Square size={13} />Cancel</>}</button> : <>{job.result_id ? <button className="button small-button" onClick={() => onResult(job)}>View result</button> : null}{retryable(job) ? <button className="button small-button" disabled={retrying === job.id} onClick={() => void retry(job.id)}>{retrying === job.id ? <Spinner text="Retrying" /> : <><RotateCcw size={13} />Retry</>}</button> : retried[job.id] ? <small>Retry queued</small> : null}</>}</td></tr>)}</tbody></table></div></>;
}

export function Assessments({ contracts, snapshots, initialTab, onAnalyze, onOpen, onCancel, onJobResult }: { analyses: Analysis[]; contracts: Contract[]; snapshots: Snapshot[]; jobs: Job[]; loading: boolean; initialTab?: string; onAnalyze: () => void; onOpen: (id: string) => void; onCancel: (id: string) => Promise<void>; onJobResult: (job: Job) => void }) {
  const [tab, setTab] = useState(initialTab === 'jobs' ? 'jobs' : 'results');
  useEffect(() => { if (initialTab) setTab(initialTab === 'jobs' ? 'jobs' : 'results'); }, [initialTab]);
  const [query, setQuery] = useState('');
  const [staleOnly, setStaleOnly] = useState(false);
  const [reassessing, setReassessing] = useState('');
  const [reassessError, setReassessError] = useState('');
  const [recoverability, setRecoverability] = useState(false);
  const page = useCollectionPage<Analysis | Job>(tab === 'jobs' ? '/jobs' : staleOnly ? '/analyses?stale=true' : '/analyses', query);
  const analyses = tab === 'results' ? page.items as Analysis[] : [], jobs = tab === 'jobs' ? page.items as Job[] : [], loading = page.loading;
  const active = jobs.filter(j => ['running', 'queued'].includes(j.status)).length;
  const staleCount = analyses.filter(a => (a.summary as Record<string, unknown> | undefined)?.reassessment_needed === true).length;
  async function reassess(id: string) {
    setReassessing(id); setReassessError('');
    try { onJobResult(await send<Job>(`/analyses/${id}/reassess`, 'POST', {})); } catch (e) { setReassessError((e as Error).message); } finally { setReassessing(''); }
  }
  return <div ref={page.listRef}><PageHeading title="Assessments" action={<><button className="button" onClick={() => setRecoverability(true)} disabled={!contracts.length}><ShieldCheck size={16} />2.0 recoverability</button><button className="button primary" onClick={onAnalyze} disabled={!contracts.length}><Play size={16} />Run assessment</button></>} /><div className="notice"><ShieldAlert size={18} /><p>Results reflect recorded configuration, modeled actions, and declared bounds. Proposed controls are reviewable plans; this workbench does not apply them to AWS.</p></div>{tab === 'results' && staleCount > 0 && <div className="notice" role="alert"><ShieldAlert size={18} /><p>{staleCount} assessment{staleCount === 1 ? '' : 's'} need{staleCount === 1 ? 's' : ''} reassessment — their evidence changed after they were run. Reassess before relying on the result.</p></div>}<Panel><div className="panel-padding"><Field label="Search all assessments or jobs"><input maxLength={200} value={query} onChange={e => setQuery(e.target.value)} placeholder="Name, ID, or status" /></Field>{tab === 'results' && <label className="check-row"><input type="checkbox" checked={staleOnly} onChange={e => setStaleOnly(e.target.checked)} /><span>Show only assessments needing reassessment</span></label>}<ErrorBanner message={reassessError} /></div><div className="tabs" role="tablist" onKeyDown={e => tabListKeyDown(e, [{ key: 'results' }, { key: 'jobs' }], k => setTab(k as 'results' | 'jobs'))}><button role="tab" aria-selected={tab === 'results'} className={tab === 'results' ? 'active' : ''} onClick={() => setTab('results')}>Saved results</button><button role="tab" aria-selected={tab === 'jobs'} className={tab === 'jobs' ? 'active' : ''} onClick={() => setTab('jobs')}>Jobs{active > 0 && <span className="live-count">{active} active</span>}</button></div>{loading ? <div className="panel-padding"><Spinner text="Loading assessments" /></div> : tab === 'jobs' ? <JobTable jobs={jobs} onCancel={onCancel} onResult={onJobResult} /> : !analyses.length ? <Empty title="Assess your first recovery contract" description={contracts.length ? 'Run a bounded assessment to find attack sequences, executable recovery plans, and containment choices supported by your evidence.' : 'Create a recovery contract from an inventory before starting an assessment.'} icon={<FileCheck2 size={28} />} action={contracts.length ? <button className="button primary" onClick={onAnalyze}><Play size={16} />Run assessment</button> : undefined} /> : <div className="table-scroll"><table><thead><tr><th>Recovery contract</th><th>Result</th><th>Inventory</th><th>Completed</th><th></th></tr></thead><tbody>{analyses.map(a => <tr key={a.id}><td><button className="table-link" onClick={() => onOpen(a.id)}>{contracts.find(c => c.id === a.contract_id)?.name ?? short(a.contract_id)}</button><small className="mono">{short(a.id, 22)}</small>{(a.summary as Record<string, unknown> | undefined)?.reassessment_needed === true && <small> · Stale — needs reassessment</small>}</td><td><Badge value={a.status} /></td><td>{snapshots.find(s => s.id === a.snapshot_id)?.name ?? short(a.snapshot_id)}</td><td>{date(a.created_at)}</td><td><button className="button small-button" onClick={() => onOpen(a.id)}>Review result</button>{(a.summary as Record<string, unknown> | undefined)?.reassessment_needed === true && <button className="button small-button" disabled={reassessing === a.id} onClick={() => void reassess(a.id)}>{reassessing === a.id ? <Spinner text="Queuing" /> : 'Reassess'}</button>}</td></tr>)}</tbody></table></div>}</Panel>{recoverability && <RecoverabilityDialog contracts={contracts} onClose={() => setRecoverability(false)} onCreated={() => { setRecoverability(false); setTab('jobs'); }} />}<PageControls page={page} /></div>;
}

const observationLabels: Record<string, string> = {
  keys: 'Encryption key states', deleted: 'Deleted backup resources', unlocked: 'Unlocked backup vaults',
  denied_roles: 'Effective role restrictions', denied_keys: 'Changed key policies', attacker_roles: 'Attacker role sessions',
  changed_trust: 'Changed role trust', removed_boundaries: 'Removed permission boundaries',
  restore_jobs: 'Restore job states and outcomes', application_validation: 'Application validation results',
};
const roleArnPattern = /^arn:(?:aws|aws-us-gov|aws-cn):iam::\d{12}:role\/[\w+=,.@/-]+$/;

export function RecoverySafetySelect({ value, onChange, choices }: { value: RecoveryContainmentSafety; onChange: (value: RecoveryContainmentSafety) => void; choices: string[] }) {
  return <Field label="Containment safety during recovery" hint="Both choices apply only to the declared bounded model and depend on collected authority evidence.">
    <select value={value} onChange={e => onChange(e.target.value as RecoveryContainmentSafety)}>
      {choices.map(choice => <option key={choice} value={choice}>{choice === 'conservative' ? 'Conservative: check every repairable key' : choice === 'strategy_specific' ? 'Strategy-specific: check the chosen recovery steps' : label(choice)}</option>)}
    </select>
    <p className="muted small">{value === 'strategy_specific'
      ? 'Require containment to hold at every chosen recovery step and possible outcome. Unused backup keys remain in their actual modeled state.'
      : 'Require containment to hold even if every modeled repairable key becomes enabled, including keys for unused backup alternatives.'}</p>
  </Field>;
}

export function StrategyCertificateOption({ checked, onChange }: { checked: boolean; onChange: (checked: boolean) => void }) {
  return <label className="check-row"><input type="checkbox" checked={checked} onChange={e => onChange(e.target.checked)} /><span>Save the complete selected-policy certificate<small>Record every selected strategy step and possible outcome for an independent model check and JSON download. Supported fragments can be checked independently; this does not verify AWS behavior.</small></span></label>;
}

export function AnalyzeDialog({ contracts, contractId, onClose, onCreated }: { contracts: Contract[]; contractId?: string; onClose: () => void; onCreated: (job: Job) => void }) {
  const [selected, setSelected] = useState(contractId ?? ''), [attack, setAttack] = useState(''), [recovery, setRecovery] = useState(''), [states, setStates] = useState(''), [timeout, setTimeoutValue] = useState('');
  const [timed, setTimed] = useState(false), [tick, setTick] = useState(''), [horizon, setHorizon] = useState(''), [lag, setLag] = useState(''), [beliefLimit, setBeliefLimit] = useState('');
  const [containmentOperations, setContainmentOperations] = useState<ContainmentOperation[]>([]);
  const [recoveryOperations, setRecoveryOperations] = useState<RecoveryOperation[]>([]);
  const [delays, setDelays] = useState<Record<string, { min: string; max: string }>>({});
  const [observations, setObservations] = useState<ObservationField[]>([]), [sessionRoles, setSessionRoles] = useState<string[]>([]), [additionalRoles, setAdditionalRoles] = useState('');
  const [completeSessions, setCompleteSessions] = useState(false), [assumptions, setAssumptions] = useState(''), [snapshot, setSnapshot] = useState<Snapshot>(), [snapshotError, setSnapshotError] = useState('');
  const [includeRecovery, setIncludeRecovery] = useState(false), [deadline, setDeadline] = useState(''), [sessionEnd, setSessionEnd] = useState(''), [recoveryAssumptions, setRecoveryAssumptions] = useState('');
  const [recoveryContainment, setRecoveryContainment] = useState<RecoveryContainmentSafety>('conservative');
  const [strategyCertificate, setStrategyCertificate] = useState(false);
  const [recoveryDelays, setRecoveryDelays] = useState<Record<string, { min: string; max: string }>>({});
  const [recoveryObservations, setRecoveryObservations] = useState<RecoveryObservationField[]>([]), [restoreOutcomes, setRestoreOutcomes] = useState<RestoreOutcome[]>([]), [validationOutcomes, setValidationOutcomes] = useState<ValidationOutcome[]>([]);
  const [busy, setBusy] = useState(false), [error, setError] = useState('');
  const [limits, setLimits] = useState<Record<string, {minimum: number; maximum: number; default: number}>>();
  const [formConstraints, setFormConstraints] = useState<TimingFormConstraints>();
  const [timingLimits, setTimingLimits] = useState<TimingLimits>();
  const [observationChoices, setObservationChoices] = useState<{value: ObservationField; name: string}[]>([]);
  const [recoveryObservationChoices, setRecoveryObservationChoices] = useState<{value: RecoveryObservationField; name: string}[]>([]);
  const [restoreOutcomeChoices, setRestoreOutcomeChoices] = useState<RestoreOutcome[]>([]);
  const [validationOutcomeChoices, setValidationOutcomeChoices] = useState<ValidationOutcome[]>([]);
  const [capabilityError, setCapabilityError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    void api<{version: number; input_schemas: unknown; bounds: Record<string, {minimum: number; maximum: number; default: number}>}>('/capabilities', {signal: controller.signal}).then(data => {
      if (controller.signal.aborted) return;
      if (data.version !== 1 || ['attack_depth', 'recovery_depth', 'max_states', 'timeout_seconds'].some(key => {
        const field = data.bounds?.[key];
        return !field || ![field.minimum, field.maximum, field.default].every(Number.isInteger) || field.minimum > field.default || field.default > field.maximum;
      })) throw new Error('The server returned unsupported analysis capabilities.');
      const form = readTimingFormConstraints(data.input_schemas);
      setFormConstraints(form); setRecoveryContainment(form.safety.default as RecoveryContainmentSafety);
      const parsedTiming = readTimingLimits(data.input_schemas);
      const operations = readOperationChoices(data.input_schemas);
      const choices = readTimingChoices(data.input_schemas);
      setObservationChoices(choices.observations.map(value => ({value: value as ObservationField, name: observationLabels[value] ?? label(value)})));
      setRecoveryObservationChoices(choices.recoveryObservations.map(value => ({value: value as RecoveryObservationField, name: observationLabels[value] ?? label(value)})));
      setRestoreOutcomeChoices(choices.restoreOutcomes as RestoreOutcome[]); setValidationOutcomeChoices(choices.validationOutcomes as ValidationOutcome[]);
      setContainmentOperations(operations.containment); setRecoveryOperations(operations.recovery);
      setDelays(emptyOperationDelays(operations.containment)); setRecoveryDelays(emptyOperationDelays(operations.recovery));
      setTimingLimits(parsedTiming);
      setLimits(data.bounds); setAttack(String(data.bounds.attack_depth.default)); setRecovery(String(data.bounds.recovery_depth.default));
      setStates(String(data.bounds.max_states.default)); setTimeoutValue(String(data.bounds.timeout_seconds.default));
    }).catch(e => {if (!controller.signal.aborted) setCapabilityError(e.message);});
    return () => controller.abort();
  }, []);
  const contract = contracts.find(c => c.id === selected);
  useEffect(() => {
    setSnapshot(undefined); setSnapshotError('');
    if (!timed || !contract?.snapshot_id) return;
    const controller = new AbortController();
    void api<Snapshot>(`/inventories/${contract.snapshot_id}?summary=true`, { signal: controller.signal }).then(setSnapshot).catch(e => {
      if ((e as Error).name !== 'AbortError') setSnapshotError('Inventory role choices could not be loaded. Enter the actual session role ARNs below.');
    });
    return () => controller.abort();
  }, [timed, contract?.snapshot_id]);
  const roleChoices = [...new Set([
    contract?.compromised_principal_arn ?? '',
    ...(snapshot?.payload?.principals ?? []).map(p => p.arn),
    ...(snapshot?.payload?.resources ?? []).filter(r => r.type === 'iam_role').map(r => typeof r.properties.arn === 'string' ? r.properties.arn : r.id),
  ].filter(arn => roleArnPattern.test(arn)))];
  function changeContract(value: string) { setSelected(value); setSessionRoles([]); setAdditionalRoles(''); setCompleteSessions(false); }
  function updateDelay(operation: ContainmentOperation, key: 'min' | 'max', value: string) { setDelays(current => ({ ...current, [operation]: { ...current[operation], [key]: value } })); }
  function updateRecoveryDelay(operation: RecoveryOperation, key: 'min' | 'max', value: string) { setRecoveryDelays(current => ({ ...current, [operation]: { ...current[operation], [key]: value } })); }
  function recoveryTimingValue(): RecoveryTiming | undefined {
    if (!includeRecovery) return undefined;
    if (!recoveryObservations.length) throw new Error('Select at least one field the recovery policy can observe.');
    if (!restoreOutcomes.length) throw new Error('Declare at least one possible restore outcome.');
    if (!validationOutcomes.length) throw new Error('Declare at least one possible application validation outcome.');
    if (!recoveryAssumptions.trim()) throw new Error('Reference the recovery timing, session lifetime, observation, and outcome evidence or reviewed assumptions.');
    for (const [key, values] of Object.entries({observation_fields: recoveryObservations, restore_outcomes: restoreOutcomes, validation_outcomes: validationOutcomes})) checkTimingSize(formConstraints, 'lists', `RecoveryTiming.${key}`, values.length);
    checkTimingSize(formConstraints, 'text', 'RecoveryTiming', [...recoveryAssumptions.trim()].length);
    const operationDelays: RecoveryTiming['operation_delays'] = {};
    for (const operation of recoveryOperations) {
      const interval = recoveryDelays[operation];
      if (!interval.min.trim() && !interval.max.trim()) continue;
      if (!interval.min.trim() || !interval.max.trim()) throw new Error(`Recovery ${operation} needs both delay bounds, or leave both blank.`);
      const min = timingNumber(timingLimits, 'DelayInterval.min_ticks', `Recovery ${operation} minimum delay`, interval.min);
      const max = timingNumber(timingLimits, 'DelayInterval.max_ticks', `Recovery ${operation} maximum delay`, interval.max);
      if (max < min) throw new Error(`Recovery ${operation} maximum delay must be at least its minimum delay.`);
      operationDelays[operation] = { min_ticks: min, max_ticks: max };
    }
    return {
      deadline_ticks: timingNumber(timingLimits, 'RecoveryTiming.deadline_ticks', 'Overall recovery deadline', deadline),
      sessions_valid_through_tick: timingNumber(timingLimits, 'RecoveryTiming.sessions_valid_through_tick', 'Recovery session lifetime', sessionEnd),
      operation_delays: operationDelays, observation_fields: recoveryObservations,
      restore_outcomes: restoreOutcomes, validation_outcomes: validationOutcomes,
      assumptions_reference: recoveryAssumptions.trim(),
    };
  }
  function timingValue(): ContainmentTiming | undefined {
    if (!timed) return undefined;
    const tickSeconds = timingNumber(timingLimits, 'ContainmentTiming.tick_seconds', 'Tick duration', tick);
    if (!observations.length) throw new Error('Select at least one state field that the defender can observe.');
    checkTimingSize(formConstraints, 'lists', 'ContainmentTiming.observation_fields', observations.length);
    checkTimingSize(formConstraints, 'text', 'ContainmentTiming', [...assumptions.trim()].length);
    const roles = [...sessionRoles, ...additionalRoles.split(/[\s,]+/).filter(Boolean)];
    checkTimingSize(formConstraints, 'lists', 'ContainmentTiming.initial_attacker_role_arns', roles.length);
    if (roles.some(arn => !roleArnPattern.test(arn))) throw new Error('Identify actual attacker session role ARNs.');
    if (new Set(roles).size !== roles.length) throw new Error('List each attacker session role ARN only once.');
    if (!assumptions.trim()) throw new Error('Reference the timing and observation evidence or reviewed assumptions.');
    const operationDelays: ContainmentTiming['operation_delays'] = {};
    for (const operation of containmentOperations) {
      if (!delays[operation].min.trim() && !delays[operation].max.trim()) continue;
      if (!delays[operation].min.trim() || !delays[operation].max.trim()) throw new Error(`${operation} needs both delay bounds, or leave both blank.`);
      const min = timingNumber(timingLimits, 'DelayInterval.min_ticks', `${operation} minimum delay`, delays[operation].min);
      const max = timingNumber(timingLimits, 'DelayInterval.max_ticks', `${operation} maximum delay`, delays[operation].max);
      if (max < min) throw new Error(`${operation} maximum delay must be at least its minimum delay.`);
      operationDelays[operation] = { min_ticks: min, max_ticks: max };
    }
    return {
      tick_seconds: tickSeconds, horizon_ticks: timingNumber(timingLimits, 'ContainmentTiming.horizon_ticks', 'Containment horizon', horizon), operation_delays: operationDelays,
      observation_lag_ticks: timingNumber(timingLimits, 'ContainmentTiming.observation_lag_ticks', 'Observation lag', lag), observation_fields: observations,
      initial_attacker_role_arns: roles, sessions_complete: completeSessions, assumptions_reference: assumptions.trim(),
      max_belief_states: timingNumber(timingLimits, 'ContainmentTiming.max_belief_states', 'Maximum belief states', beliefLimit),
      ...(includeRecovery ? { recovery: recoveryTimingValue(), recovery_containment: recoveryContainment } : {}),
    };
  }
  async function submit(e: FormEvent) {
    e.preventDefault(); setBusy(true); setError('');
    try {
      if (!limits || !timingLimits) throw new Error('Analysis capabilities must load before submitting.');
      const timing = timingValue();
      onCreated(await send<Job>('/jobs/analyze', 'POST', { contract_id: selected, bounds: { attack_depth: Number(attack), recovery_depth: Number(recovery), max_states: Number(states), timeout_seconds: Number(timeout), ...(timing ? { containment_timing: timing } : {}), ...(timing?.recovery && strategyCertificate ? { strategy_certificate: true } : {}) } }));
    } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  }
  return <Modal title="Run a recovery assessment" subtitle="Jobs and their evidence are saved to this workspace." onClose={onClose} wide={timed}>
    <form className="modal-body" onSubmit={submit}>
      <ErrorBanner message={error || capabilityError} />
      {!limits && !capabilityError && <Spinner text="Loading supported analysis limits" />}
      <Field label="Recovery contract"><select required value={selected} onChange={e => changeContract(e.target.value)}><option value="">Select a contract</option>{contracts.map(c => <option key={c.id} value={c.id}>{c.name}</option>)}</select></Field>
      <div className="form-section"><h3>Exploration bounds</h3><p className="muted small">Bounds control the explored attack and recovery space. Exhausted or unsupported paths are reported as unknown.</p><div className="form-grid">
        <Field label="Attack depth"><input type="number" min={limits?.attack_depth.minimum} max={limits?.attack_depth.maximum} disabled={!limits} required value={attack} onChange={e => setAttack(e.target.value)} /></Field>
        <Field label="Recovery depth"><input type="number" min={limits?.recovery_depth.minimum} max={limits?.recovery_depth.maximum} disabled={!limits} required value={recovery} onChange={e => setRecovery(e.target.value)} /></Field>
        <Field label="Maximum states"><input type="number" min={limits?.max_states.minimum} max={limits?.max_states.maximum} disabled={!limits} required value={states} onChange={e => setStates(e.target.value)} /></Field>
        <Field label="Timeout (seconds)"><input type="number" min={limits?.timeout_seconds.minimum} max={limits?.timeout_seconds.maximum} disabled={!limits} required value={timeout} onChange={e => setTimeoutValue(e.target.value)} /></Field>
      </div></div>
      <section className="form-section">
        <label className="check-row"><input type="checkbox" checked={timed} onChange={e => setTimed(e.target.checked)} /><span>Evaluate delayed containment and uncertain observations<small>Optional bounded model with explicit assumptions about permission changes, visible state, and existing attacker sessions.</small></span></label>
        {timed && <>
          <p className="muted small">Supply measured bounds or reviewed assumptions. These inputs do not establish AWS behavior. A successful strategy applies only to the declared model and horizon.</p>
          <div className="form-grid">
            <Field label="Duration of one tick (seconds)"><input type="number" {...timingInput(timingLimits, 'ContainmentTiming.tick_seconds')} required value={tick} onChange={e => setTick(e.target.value)} /></Field>
            <Field label="Containment horizon (ticks)"><input type="number" {...timingInput(timingLimits, 'ContainmentTiming.horizon_ticks')} required value={horizon} onChange={e => setHorizon(e.target.value)} /></Field>
            <Field label="Observation lag (ticks)" hint="Delay between the physical state and the defender's observation."><input type="number" {...timingInput(timingLimits, 'ContainmentTiming.observation_lag_ticks')} required value={lag} onChange={e => setLag(e.target.value)} /></Field>
            <Field label="Maximum belief states" hint="Maximum possible physical worlds in any single observation-consistent set."><input type="number" {...timingInput(timingLimits, 'ContainmentTiming.max_belief_states')} required value={beliefLimit} onChange={e => setBeliefLimit(e.target.value)} /></Field>
          </div>
          <h3>Operation delay bounds</h3><p className="muted small">Enter minimum and maximum ticks until a submitted operation becomes effective. Leave both blank when no interval is available; a strategy needing that operation stays unknown. Zero in both fields declares an immediate effect.</p>
          {containmentOperations.map(operation => <div className="form-grid" key={operation}>
            <Field label={`${operation} minimum ticks`}><input type="number" {...timingInput(timingLimits, 'DelayInterval.min_ticks')} value={delays[operation].min} onChange={e => updateDelay(operation, 'min', e.target.value)} /></Field>
            <Field label={`${operation} maximum ticks`}><input type="number" {...timingInput(timingLimits, 'DelayInterval.max_ticks')} value={delays[operation].max} onChange={e => updateDelay(operation, 'max', e.target.value)} /></Field>
          </div>)}
          <fieldset className="selection-field"><legend>State visible to the defender</legend><p className="muted small">Select fields available through your observation mechanism. Omitted fields remain hidden.</p><div className="checkbox-list">{observationChoices.map(choice => <label className="check-row" key={choice.value}><input type="checkbox" checked={observations.includes(choice.value)} onChange={() => setObservations(current => current.includes(choice.value) ? current.filter(value => value !== choice.value) : [...current, choice.value])} /><span>{choice.name}</span></label>)}</div></fieldset>
          <fieldset className="selection-field"><legend>Existing attacker role sessions</legend><p className="muted small">Select every role the attacker already holds at the start. Collected role definitions alone do not establish active sessions.</p>{roleChoices.length > 0 && <div className="checkbox-list">{roleChoices.map(arn => <label className="check-row" key={arn}><input type="checkbox" checked={sessionRoles.includes(arn)} onChange={() => setSessionRoles(current => current.includes(arn) ? current.filter(value => value !== arn) : [...current, arn])} /><span className="mono">{arn}{arn === contract?.compromised_principal_arn && <small>Compromised role from the selected contract</small>}</span></label>)}</div>}{snapshotError && <p className="inline-warning">{snapshotError}</p>}</fieldset>
          <Field label="Additional actual session role ARNs" hint="Enter one ARN per line when an existing session role is absent from the choices above."><textarea className="code-input" rows={3} value={additionalRoles} onChange={e => setAdditionalRoles(e.target.value)} spellCheck={false} /></Field>
          <label className="check-row"><input type="checkbox" checked={completeSessions} onChange={e => setCompleteSessions(e.target.checked)} /><span>The initial attacker session list is complete<small>Confirm only when supported by your evidence or explicit threat-model assumption. An incomplete list leaves the delayed analysis unknown.</small></span></label>
          <Field label="Timing and observation evidence / assumption reference" hint="Reference the measured evidence or reviewed document supporting delay bounds, visible fields, and session completeness."><textarea required maxLength={formConstraints?.text.ContainmentTiming.maximum} rows={3} value={assumptions} onChange={e => setAssumptions(e.target.value)} /></Field>
          <section className="form-section">
            <label className="check-row"><input type="checkbox" checked={includeRecovery} onChange={e => setIncludeRecovery(e.target.checked)} /><span>Include a common recovery workflow and overall deadline<small>Evaluate containment, repair, restore completion, and application validation using one policy across states the defender cannot distinguish.</small></span></label>
            {includeRecovery && <>
              <p className="muted small">The overall deadline starts at containment tick zero and includes every recovery step. Success requires a common policy that succeeds for every declared restore and validation outcome. AWS behavior remains unverified.</p>
              <RecoverySafetySelect choices={formConstraints?.safety.choices ?? []} value={recoveryContainment} onChange={setRecoveryContainment} />
              <StrategyCertificateOption checked={strategyCertificate} onChange={setStrategyCertificate} />
              <div className="form-grid">
                <Field label="Overall recovery deadline (absolute tick)" hint="Ticks from the start of containment, including containment and validated recovery."><input type="number" {...timingInput(timingLimits, 'RecoveryTiming.deadline_ticks')} required value={deadline} onChange={e => setDeadline(e.target.value)} /></Field>
                <Field label="Recovery sessions valid through absolute tick" hint="Declare the tick through which the modeled recovery sessions remain valid."><input type="number" {...timingInput(timingLimits, 'RecoveryTiming.sessions_valid_through_tick')} required value={sessionEnd} onChange={e => setSessionEnd(e.target.value)} /></Field>
              </div>
              <h3>Recovery operation delay bounds</h3><p className="muted small">Use the same tick duration as containment. Leave both fields blank if no interval is available; a workflow requiring it stays unknown. Restore completion and validation durations need their own declared bounds.</p>
              {recoveryOperations.map(operation => <div className="form-grid" key={operation}>
                <Field label={`Recovery ${operation} minimum ticks`}><input type="number" {...timingInput(timingLimits, 'DelayInterval.min_ticks')} value={recoveryDelays[operation].min} onChange={e => updateRecoveryDelay(operation, 'min', e.target.value)} /></Field>
                <Field label={`Recovery ${operation} maximum ticks`}><input type="number" {...timingInput(timingLimits, 'DelayInterval.max_ticks')} value={recoveryDelays[operation].max} onChange={e => updateRecoveryDelay(operation, 'max', e.target.value)} /></Field>
              </div>)}
              <fieldset className="selection-field"><legend>State visible during recovery</legend><p className="muted small">Select fields the recovery policy can observe. Omitted state and outcomes remain hidden.</p><div className="checkbox-list">{recoveryObservationChoices.map(choice => <label className="check-row" key={choice.value}><input type="checkbox" checked={recoveryObservations.includes(choice.value)} onChange={() => setRecoveryObservations(current => current.includes(choice.value) ? current.filter(value => value !== choice.value) : [...current, choice.value])} /><span>{choice.name}</span></label>)}</div></fieldset>
              <div className="form-grid">
                <fieldset className="selection-field"><legend>Possible restore outcomes</legend><p className="muted small">Declare every possible outcome supported by your evidence or assumptions.</p><div className="checkbox-list">{restoreOutcomeChoices.map(outcome => <label className="check-row" key={outcome}><input type="checkbox" checked={restoreOutcomes.includes(outcome)} onChange={() => setRestoreOutcomes(current => current.includes(outcome) ? current.filter(value => value !== outcome) : [...current, outcome])} /><span>{label(outcome.toLowerCase())}</span></label>)}</div></fieldset>
                <fieldset className="selection-field"><legend>Possible validation outcomes</legend><p className="muted small">A successful model must handle every declared validation outcome.</p><div className="checkbox-list">{validationOutcomeChoices.map(outcome => <label className="check-row" key={outcome}><input type="checkbox" checked={validationOutcomes.includes(outcome)} onChange={() => setValidationOutcomes(current => current.includes(outcome) ? current.filter(value => value !== outcome) : [...current, outcome])} /><span>{label(outcome)}</span></label>)}</div></fieldset>
              </div>
              <Field label="Recovery workflow evidence / assumption reference" hint="Reference bounds on operation duration, session lifetime, visible fields, and declared restore and validation outcomes."><textarea required maxLength={formConstraints?.text.RecoveryTiming.maximum} rows={3} value={recoveryAssumptions} onChange={e => setRecoveryAssumptions(e.target.value)} /></Field>
            </>}
          </section>
        </>}
      </section>
      <div className="modal-actions"><button type="button" className="button" onClick={onClose}>Cancel</button><button className="button primary" disabled={busy || !contracts.length || !limits}>{busy ? <Spinner text="Queuing assessment" /> : <><Play size={16} />Start assessment</>}</button></div>
    </form>
  </Modal>;
}

export function TimedContainmentEvidence({ result, analysisId }: { result: TimedContainmentResult; analysisId: string }) {
  const recoveryConfigured = !!result.profile?.recovery;
  function downloadEvidence(value: unknown = result, name = 'delayed-containment') {
    const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url; link.download = `cloudsentinel-${name}-${analysisId}.json`;
    link.click(); window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  if (result.status === 'not_configured') return <div className="notice compact"><Clock3 size={18} /><p>Delayed containment was not configured for this assessment. Supply timing, observations, and attacker session assumptions in a new assessment to evaluate it.</p></div>;
  return <section className="form-section">
    <div className="section-intro"><h3>{recoveryConfigured ? 'Containment and validated recovery under declared assumptions' : 'Delayed containment under declared assumptions'}</h3><p>The strategy uses the same action for states the defender cannot distinguish. Its conclusion depends on the supplied timing and observation profile.</p></div>
    {result.handoff_durability?.enabled && <div className="notice compact"><ShieldAlert size={18} /><div><h4>Recovery containment safety</h4><Values value={{
      mode: result.handoff_durability.mode ? label(result.handoff_durability.mode) : undefined,
      criterion: result.handoff_durability.criterion,
      scope: result.handoff_durability.scope,
      checks_all_repairable_keys: result.handoff_durability.checks_all_repairable_keys,
      recovery_prefix_containment_checked: result.handoff_durability.recovery_prefix_containment_checked,
    }} /></div></div>}
    <div className="notice assessment-scope"><ShieldAlert size={21} /><div><strong>Conditional model result · AWS behavior remains unverified</strong><p>{recoveryConfigured ? 'The declared model covers containment and validated recovery. The overall deadline starts at containment tick zero. Success requires a common policy for every declared restore and validation outcome; real AWS execution and restoration remain unverified.' : 'The horizon bounds containment. Recovery is checked in each possible physical state; a common executable recovery strategy across hidden states and the full restore deadline remain unverified.'}</p></div></div>
    <div className="evidence-heading"><div><Badge value={result.status ?? 'unknown'} /><h3>{result.model_status ? label(result.model_status) : 'Model conclusion unavailable'}</h3></div><button type="button" className="button small-button" onClick={() => downloadEvidence()}><Download size={15} />Download delayed model evidence</button></div>
    <div className="metrics compact-metrics">
      <div className="metric"><span>Belief states explored</span><strong>{result.evaluated_belief_states ?? '—'}</strong></div>
      <div className="metric"><span>Physical transitions</span><strong>{result.evaluated_world_transitions ?? '—'}</strong></div>
      <div className="metric"><span>Largest belief set</span><strong>{result.maximum_belief_size ?? '—'}</strong></div>
      <div className="metric"><span>Containment horizon</span><strong>{result.horizon_ticks ?? '—'}<small> ticks</small></strong>{result.tick_seconds != null && <p>{result.tick_seconds} seconds per tick</p>}</div>
    </div>
    {recoveryConfigured && <>
      <h4>Verification within the declared recovery model</h4>
      <Values value={{
        modeled_goal: result.goal === 'containment_and_validated_recovery' ? 'Containment and validated recovery' : result.goal === 'containment' ? 'Containment' : null,
        common_recovery_policy_verified_within_model: result.model_recovery_strategy_verified ?? null,
        overall_deadline_verified_within_model: result.model_overall_restore_deadline_verified ?? null,
        recovery_belief_states_explored: typeof result.recovery_workflow?.evaluated_belief_states === 'number' ? result.recovery_workflow.evaluated_belief_states : null,
        overall_deadline_absolute_tick: result.profile?.recovery?.deadline_ticks,
        recovery_sessions_valid_through_tick: result.profile?.recovery?.sessions_valid_through_tick,
        timing_scope: result.timing_scope,
      }} />
      {result.recovery_workflow?.containment_safety && <><h4>Containment checks during recovery</h4><Values value={result.recovery_workflow.containment_safety} /></>}
      {result.recovery_workflow && <><JsonView title="Common recovery workflow and deadline evidence" value={result.recovery_workflow} /><button type="button" className="button small-button" onClick={() => downloadEvidence(result.recovery_workflow, 'recovery-workflow')}><Download size={15} />Download recovery workflow evidence</button></>}
    </>}
    {result.strategy_certificate && <section className="form-section">
      <div className="evidence-heading"><div><h4>Independent strategy check</h4><Badge value={result.strategy_certificate.verification?.status ?? 'unknown'} /></div>{result.strategy_certificate.status === 'available' && result.strategy_certificate.certificate && <button type="button" className="button small-button" onClick={() => downloadEvidence(result.strategy_certificate?.certificate, 'strategy-certificate')}><Download size={15} />Download strategy certificate</button>}</div>
      {result.strategy_certificate.status === 'available' && result.strategy_certificate.certificate && <a className="button small-button" href={`/api/analyses/${analysisId}/certificate/bundle`} download><Download size={15} />Download verification bundle</a>}
      <p className="muted small">The independent checker evaluates complete selected policies within its supported model fragment. AWS behavior and real recovery remain unverified.</p>
      <Values value={{
        certificate_status: result.strategy_certificate.status,
        selected_policy_nodes: result.strategy_certificate.node_count,
        selected_policy_edges: result.strategy_certificate.edge_count,
        certificate_sha256: result.strategy_certificate.certificate_sha256,
        model_policy_verified: result.strategy_certificate.verification?.model_policy_verified ?? null,
      }} />
      {result.strategy_certificate.reason && <p className="inline-warning">{result.strategy_certificate.reason}</p>}
      {result.strategy_certificate.verification?.reason && <p className="muted small">{result.strategy_certificate.verification.reason}</p>}
      {!result.strategy_certificate.verification && <p className="muted small">No independent check was recorded for this certificate.</p>}
    </section>}
    {result.strategy_certificate?.status === 'available' && result.strategy_certificate.certificate && <><PolicyExplorer certificate={result.strategy_certificate.certificate} verification={result.strategy_certificate.verification} /><PolicyRecheck key={analysisId} analysisId={analysisId} /></>}
    {!!result.unknown_reasons?.length && <><h4>Limits on this conclusion</h4><Values value={result.unknown_reasons} /></>}
    <JsonView title="Timing assumptions, observations, and strategy evidence" value={result} />
  </section>;
}

function stepLabel(step: unknown): string {
  if (typeof step === 'string') return step;
  if (step && typeof step === 'object') {
    const r = step as Record<string, unknown>;
    const action = typeof r.action === 'string' ? r.action : typeof r.operation === 'string' ? r.operation : '';
    const target = typeof r.resource_id === 'string' ? r.resource_id : typeof r.resource_arn === 'string' ? r.resource_arn : typeof r.target === 'string' ? r.target : '';
    if (action || target) return [action, target].filter(Boolean).join(' ');
    return JSON.stringify(r).slice(0, 60);
  }
  return String(step ?? '');
}

function attackGraph(sequence: { steps: unknown[]; outcome: unknown }): { nodes: GraphNode[]; edges: GraphEdge[] } {
  const nodes: GraphNode[] = sequence.steps.map((step, j) => ({ id: `step-${j}`, label: stepLabel(step), kind: `Step ${j + 1}`, detail: typeof step === 'object' && step !== null ? JSON.stringify(step).slice(0, 120) : undefined }));
  const edges: GraphEdge[] = sequence.steps.slice(1).map((_, j) => ({ source: `step-${j}`, target: `step-${j + 1}`, kind: 'then' }));
  nodes.push({ id: 'outcome', label: 'Outcome', kind: 'result', detail: typeof sequence.outcome === 'string' ? sequence.outcome : JSON.stringify(sequence.outcome ?? '').slice(0, 120) });
  if (sequence.steps.length) edges.push({ source: `step-${sequence.steps.length - 1}`, target: 'outcome', kind: 'leads to' });
  return { nodes, edges };
}

// One card per attack sequence, owning its own graph selection. The graph
// component only shows its inspector when the parent passes selectedId /
// onSelect, so without this the attack graphs were click-dead while the
// Twin graph (which wires both) selected fine.
function AttackSequenceCard({ sequence, index }: { sequence: { steps: unknown[]; outcome: unknown }; index: number }) {
  const [selected, setSelected] = useState<GraphNode | null>(null);
  return <article className="evidence-card"><div className="evidence-heading"><div><p className="eyebrow">MODELED ATTACK</p><h3>Sequence {index + 1}</h3></div><ShieldAlert size={20} /></div><div className="evidence-body"><DependencyGraph nodes={attackGraph(sequence).nodes} edges={attackGraph(sequence).edges} selectedId={selected?.id ?? null} onSelect={setSelected} title={`Sequence ${index + 1} · ${sequence.steps.length} steps`} /><Values value={sequence.steps} /><div className="outcome"><h4>Outcome</h4><Values value={sequence.outcome} /></div><JsonView title="Recovery evidence at this attack state" value={(sequence as unknown as Record<string, unknown>).recovery_plans} /></div></article>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// A done analysis can carry an empty or partial result (the U01 seed
// analysis is done with result {}). The detail render reads summary,
// findings, recovery_plans, attack_sequences, coverage and strategy
// unguarded on the 1.x path and verdict, plans, killing_sets, exploration,
// mode_a, hardening and unknown_reasons unguarded on the 2.0 path, so a
// result missing any of those unmounts the whole app. Treat it like a
// missing result instead: the ErrorBanner path below renders.
function hasUsableResult(result: unknown): boolean {
  if (!isRecord(result)) return false;
  if (result.version === '2.0.0') {
    return typeof result.verdict === 'string'
      && Array.isArray(result.plans) && Array.isArray(result.killing_sets)
      && Array.isArray(result.unknown_reasons)
      && isRecord(result.exploration) && isRecord(result.mode_a) && isRecord(result.hardening);
  }
  return isRecord(result.summary)
    && Array.isArray(result.findings) && Array.isArray(result.recovery_plans)
    && Array.isArray(result.attack_sequences) && Array.isArray(result.coverage)
    && isRecord(result.strategy);
}

export function AnalysisDetail({ id, contracts, snapshots, onBack, onCreated, initialTab, jobs = [], onCancel = async () => {}, onJobResult = () => {} }: { id: string; initialTab?: string; contracts: Contract[]; snapshots: Snapshot[]; onBack: () => void; onCreated: (job: Job) => void; jobs?: Job[]; onCancel?: (id: string) => Promise<void>; onJobResult?: (job: Job) => void }) {
  const [analysis, setAnalysis] = useState<Analysis>(), [loading, setLoading] = useState(true), [error, setError] = useState('');
  // Tab fallback (wave-2 follow-up to B1/B2): an unknown ?tab value falls back
  // to findings instead of rendering an empty panel. The two sibling views
  // already guard by allowlist (Assessments list, RecoverabilityDetail); the
  // 1.0 detail was the only unguarded one. No jobs tab is added here.
  const [tab, setTab] = useState<string>(['findings', 'recovery', 'attacks', 'strategy', 'hardening', 'evidence', 'reviews', 'monitoring'].includes(initialTab ?? '') ? initialTab ?? 'findings' : 'findings'), [hardening, setHardening] = useState(false);
  const closeHardening = useCallback(() => setHardening(false), []);
  const load = useCallback(async (signal?: AbortSignal) => { setLoading(true); setError(''); try { setAnalysis(await api<Analysis>(`/analyses/${id}`, { signal })); } catch (e) { if ((e as Error).name !== 'AbortError') setError((e as Error).message); } finally { setLoading(false); } }, [id]);
  useEffect(() => { const controller = new AbortController(); void load(controller.signal); return () => controller.abort(); }, [load]);
  if (loading) return <div className="page-loading"><Spinner text="Opening assessment evidence" /></div>;
  if (!analysis?.result || !hasUsableResult(analysis.result)) return <><button className="back-button" onClick={onBack}><ArrowLeft size={16} />Assessments</button><ErrorBanner message={error || 'This assessment does not contain an evidence result.'} onRetry={() => void load()} /></>;
  const result = analysis.result;
  const contract = analysis.contract_snapshot ?? contracts.find(c => c.id === analysis.contract_id);
    if ((result as unknown as Record<string, unknown>).version === '2.0.0') return <RecoverabilityDetail analysis={analysis} contracts={contracts} snapshots={snapshots} onBack={onBack} initialTab={initialTab} jobs={jobs} onCancelJob={onCancel} onJobResult={onJobResult} />;
  const modeA = String(result.summary.mode ?? '').toUpperCase() === 'A';
  const containmentUnverified = result.summary.mode_b_verified !== true;
  const tabs = [{ key: 'findings', name: 'Findings', count: result.findings.length }, { key: 'recovery', name: 'Recovery plans', count: result.recovery_plans.length }, { key: 'attacks', name: 'Attack sequences', count: result.attack_sequences.length }, { key: 'strategy', name: 'Containment strategy' }, { key: 'hardening', name: 'Hardening' }, { key: 'evidence', name: 'Coverage & evidence' }, { key: 'reviews', name: 'Evidence reviews' }, { key: 'monitoring', name: 'Evidence monitoring' }];
  return <><button className="back-button" onClick={onBack}><ArrowLeft size={16} />Assessments</button><PageHeading title={contract?.name ?? 'Recovery assessment'} description={`${snapshots.find(s => s.id === analysis.snapshot_id)?.name ?? analysis.snapshot_id} · Contract version ${analysis.contract_version ?? 'not recorded'} · ${date(analysis.created_at)}`} action={<><a className="button" href={`/api/analyses/${id}/export`} download><Download size={16} />Download report</a><button className="button primary" onClick={() => setHardening(true)}><SlidersHorizontal size={16} />Evaluate hardening</button></>} /><ErrorBanner message={error} /><div className={`result-banner ${result.status === 'holds_within_bounds' ? 'good' : result.status === 'violation' ? 'bad' : 'warn'}`}><div className="result-symbol">{result.status === 'holds_within_bounds' ? <CheckCircle2 size={27} /> : <ShieldAlert size={27} />}</div><div><Badge value={result.status} /><h2>{typeof result.summary.label === 'string' ? result.summary.label : 'Review the recorded assessment conclusion'}</h2><p>{result.status === 'holds_within_bounds' ? 'Review coverage, assumptions, and exploration bounds before relying on this result.' : result.status === 'violation' ? 'Inspect the attack sequence and unmet recovery requirements to understand the failure.' : 'Inspect collection gaps, unsupported semantics, and exhausted search bounds.'}</p></div></div>{modeA && containmentUnverified && <div className="notice assessment-scope"><ShieldAlert size={21} /><div><strong>Mode A · recovery after assumed containment</strong><p>Recovery assumes containment has completed; containment strategy remains unverified.</p></div></div>}<div className="metrics compact-metrics"><div className="metric"><span>Recorded findings</span><strong>{result.findings.length}</strong></div><div className="metric"><span>Feasible recovery plans</span><strong>{result.recovery_plans.filter(p => p.feasible).length}<small> / {result.recovery_plans.length}</small></strong></div><div className="metric"><span>Attack sequences</span><strong>{result.attack_sequences.length}</strong></div><div className="metric"><span>Coverage components</span><strong>{result.coverage.length}</strong></div></div><Panel className="assessment-panel"><Tabs tabs={tabs} active={tab} onChange={setTab} className="tabs assessment-tabs" /><div className="panel-padding">{tab === 'findings' && (result.findings.length ? <div className="stack">{result.findings.map(f => <article className="finding-card" key={f.id}><div className="finding-heading"><Badge value={f.severity} /><span className="mono muted small">{f.id}</span></div><h3>{f.title}</h3><p>{f.explanation}</p>{f.resource_ids?.length > 0 && <div className="resource-chips">{f.resource_ids.map(r => <span className="mono" key={r} title={r}>{short(r, 55)}</span>)}</div>}<JsonView title="Supporting evidence" value={f.evidence} /></article>)}</div> : <Empty title="No findings recorded" description="This result reports no findings. Review coverage and bounds for limits on that conclusion." icon={<FileCheck2 size={28} />} />)}{tab === 'recovery' && (result.recovery_plans.length ? <div className="stack">{result.recovery_plans.map((p, i) => <article className="evidence-card" key={`${p.backup_id}-${i}`}><div className="evidence-heading"><div><p className="eyebrow">RECOVERY PLAN {i + 1}</p><h3 className="mono break-word">{p.backup_id}</h3></div><Badge value={p.feasible === true ? 'feasible' : p.feasible === false ? 'infeasible' : 'unknown'} /></div><div className="evidence-body"><h4>Executable steps</h4><Values value={p.steps} />{p.unmet?.length > 0 && <div className="unmet-block"><h4>Unmet requirements</h4><Values value={p.unmet} /></div>}<JsonView title="Backup freshness evidence" value={p.freshness} /><JsonView title="Recovery time evidence" value={p.rto} />{p.evidence_level && <p className="muted small plan-evidence-level">Evidence level: {p.evidence_level.replace(/_/g, ' ')}</p>}</div></article>)}</div> : <Empty title="No recovery plans recorded" description="Review the findings and evidence gaps for why a recovery path could not be constructed." />)}{tab === 'attacks' && (result.attack_sequences.length ? <div className="stack">{result.attack_sequences.map((sequence, i) => <AttackSequenceCard key={i} sequence={sequence} index={i} />)}</div> : <Empty title="No attack sequences recorded" description="Sequence availability depends on the bounded search and collected authority evidence." icon={<ShieldAlert size={28} />} />)}{tab === 'strategy' && <>{result.strategy.timed_model && <TimedContainmentEvidence result={result.strategy.timed_model} analysisId={id} />}<h3 className="section-title" title="Review ordered actions, handover requirements, and branch conditions assuming each operation is immediately effective.">Atomic operation model</h3><Values value={Object.fromEntries(Object.entries(result.strategy).filter(([key]) => key !== 'timed_model'))} /></>}{tab === 'hardening' && <><div className="section-intro"><h3>Proposed controls</h3><p>Controls are evaluated against modeled attacks and recovery requirements. Changes to AWS require a separate implementation and review.</p></div>{Object.keys(result.hardening ?? {}).length ? <Values value={result.hardening} /> : <Empty title="Hardening has not been evaluated" description="Start a hardening job to search proposed controls and recheck the resulting configuration." action={<button className="button primary" onClick={() => setHardening(true)}><SlidersHorizontal size={16} />Evaluate hardening</button>} icon={<SlidersHorizontal size={28} />} />}</>}{tab === 'reviews' && <EvidenceReviews analysisId={id} />}{tab === 'monitoring' && <EvidenceMonitoring analysisId={id} />}{tab === 'evidence' && <><h3 className="section-title first">Coverage</h3>{result.coverage.length ? <div className="coverage-list">{result.coverage.map((c, i) => <div className="coverage-item" key={i}><div><strong>{label(c.component)}</strong><Values value={c.details} /></div><Badge value={c.status} /></div>)}</div> : <p className="muted">No coverage components recorded.</p>}<h3 className="section-title">Exploration bounds</h3><Values value={result.bounds} /><h3 className="section-title">Recorded summary</h3><Values value={result.summary} /><JsonView title="Full analysis evidence" value={result.evidence} open /></>}</div></Panel>{hardening && <HardeningDialog analysisId={id} onClose={closeHardening} onCreated={job => { closeHardening(); onCreated(job); }} />}</>;
}

function HardeningDialog({ analysisId, onClose, onCreated }: { analysisId: string; onClose: () => void; onCreated: (job: Job) => void }) {
  const [controls, setControls] = useState(''), [weights, setWeights] = useState(''), [busy, setBusy] = useState(false), [error, setError] = useState('');
  async function submit(e: FormEvent) {
    e.preventDefault(); setBusy(true); setError('');
    try {
      const parsedWeights = weights.trim() ? JSON.parse(weights) : undefined;
      if (parsedWeights && (typeof parsedWeights !== 'object' || Array.isArray(parsedWeights) || Object.values(parsedWeights).some(x => typeof x !== 'number' || !Number.isFinite(x) || x <= 0 || x > 1000000))) throw new Error('Weights must be a JSON object mapping control IDs to positive finite numbers up to 1,000,000.');
      const chosen = controls.split(/[\s,]+/).filter(Boolean);
      onCreated(await send<Job>('/jobs/harden', 'POST', { analysis_id: analysisId, ...(chosen.length ? { controls: chosen } : {}), ...(parsedWeights ? { weights: parsedWeights } : {}) }));
    } catch (e) { setError(e instanceof SyntaxError ? 'Control weights are not valid JSON.' : (e as Error).message); } finally { setBusy(false); }
  }
  return <Modal title="Evaluate recovery-preserving hardening" subtitle="Produces a saved evidence report and proposed controls." onClose={onClose}><form onSubmit={submit} className="modal-body"><ErrorBanner message={error} /><div className="notice compact"><SlidersHorizontal size={18} /><p>The engine evaluates controls and rechecks all modeled attacks. No cloud configuration is changed.</p></div><details className="advanced"><summary>Restrict controls and customize cost</summary><Field label="Control IDs (optional)" hint="Separate supported engine control IDs with commas. Leave blank to evaluate the available control set."><input value={controls} onChange={e => setControls(e.target.value)} /></Field><Field label="Control weights (optional JSON)" hint="Control IDs mapped to numeric costs; omitted weights use engine defaults."><textarea className="code-input" rows={5} value={weights} onChange={e => setWeights(e.target.value)} spellCheck={false} /></Field></details><div className="modal-actions"><button type="button" className="button" onClick={onClose}>Cancel</button><button className="button primary" disabled={busy}>{busy ? <Spinner text="Queuing hardening" /> : <><Plus size={16} />Start evaluation</>}</button></div></form></Modal>;
}
