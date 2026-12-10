import { useState, type FormEvent } from 'react';
import { ArrowLeft, CheckCircle2, Download, Play, ShieldAlert, ShieldCheck } from 'lucide-react';
import { send } from './api';
import { AndOrTree, Badge, date, Empty, ErrorBanner, Field, JsonView, label, Modal, PageHeading, Panel, short, Spinner, Tabs, Values } from './components';
import { JobTable } from './Assessments';
import { EvidenceReviews } from './EvidenceReviews';
import type { Analysis, Contract, Job, Snapshot } from './types';

export interface RecoverabilityAtom {
  id: string; kind: string; resource_id: string; label: string;
  initial_status: string; falsifiable_within_bound: boolean;
  falsification_cost: number | null;
}
export interface RecoverabilityPlan {
  backup_id: string; initial_status: string; requirements: RecoverabilityAtom[];
}
export interface RecoverabilityStep {
  step?: number; actor?: string; action: string; resource_id?: string; resource_arn?: string; effect?: string;
}
export interface RecoverabilityResultData {
  version: string; verdict: 'violation_found' | 'holds_within_bounds' | 'unknown'; label: string;
  claim_scope?: string;
  plans: RecoverabilityPlan[];
  killing_sets: string[][];
  minimum_killing_set: { atoms: string[]; estimated_cost: number; composed_witness_verified: boolean; method?: string } | null;
  witness: { steps: RecoverabilityStep[]; replay_verified?: boolean } | null;
  unkillable_plan: string | null;
  exploration: { attack_states: number; exhausted: boolean };
  hardening: {
    status: string; reason?: string; reverified_by?: string;
    selected_controls?: { id: string; title: string; cost: number }[];
    total_cost?: number | null;
  };
  unknown_reasons: string[];
  mode_a: { status: string | null; agreement: boolean | null };
  duration_seconds?: number;
}

export function RecoverabilityDialog({ contracts, contractId, onClose, onCreated }: { contracts: Contract[]; contractId?: string; onClose: () => void; onCreated: (job: Job) => void }) {
  const [selected, setSelected] = useState(contractId ?? contracts[0]?.id ?? '');
  const [attack, setAttack] = useState('3'), [recovery, setRecovery] = useState('8');
  const [states, setStates] = useState('20000'), [timeout, setTimeoutValue] = useState('60');
  const [harden, setHarden] = useState(false);
  const [busy, setBusy] = useState(false), [error, setError] = useState('');
  function parseField(value: string, name: string, min: number, max: number) {
    const parsed = Number(value);
    if (!Number.isInteger(parsed) || parsed < min || parsed > max) throw new Error(`${name} must be a whole number between ${min} and ${max}.`);
    return parsed;
  }
  async function submit(e: FormEvent) {
    e.preventDefault(); setBusy(true); setError('');
    try {
      if (!selected) throw new Error('Choose a recovery contract.');
      const bounds = {
        attack_depth: parseField(attack, 'Attack depth', 0, 6),
        recovery_depth: parseField(recovery, 'Recovery depth', 1, 16),
        max_states: parseField(states, 'Maximum states', 100, 200000),
        timeout_seconds: parseField(timeout, 'Timeout', 1, 300),
      };
      onCreated(await send<Job>('/jobs/recoverability', 'POST', { contract_id: selected, bounds, harden }));
    } catch (err) { setError((err as Error).message); } finally { setBusy(false); }
  }
  return <Modal title="Recoverability check (2.0)" subtitle="Verifies that a valid recovery plan survives every bounded attacker sequence." onClose={onClose}>
    <form onSubmit={submit} className="modal-body"><ErrorBanner message={error} />
      <div className="notice compact"><ShieldCheck size={18} /><p>Each plan is checked as a conjunction of its requirements. Verdict: violation found, holds within bounds, or unknown. No cloud configuration is changed.</p></div>
      <Field label="Recovery contract"><select value={selected} onChange={e => setSelected(e.target.value)}>{contracts.map(c => <option key={c.id} value={c.id}>{c.name}</option>)}</select></Field>
      <Field label="Attack depth" hint="Maximum attacker actions in one sequence (0-6)."><input type="number" min={0} max={6} value={attack} onChange={e => setAttack(e.target.value)} /></Field>
      <Field label="Recovery depth" hint="Maximum trusted repair steps per requirement (1-16)."><input type="number" min={1} max={16} value={recovery} onChange={e => setRecovery(e.target.value)} /></Field>
      <Field label="Maximum states" hint="Bounded exploration limit (100-200,000)."><input type="number" min={100} max={200000} value={states} onChange={e => setStates(e.target.value)} /></Field>
      <Field label="Timeout (seconds)" hint="Worker time limit (1-300)."><input type="number" min={1} max={300} value={timeout} onChange={e => setTimeoutValue(e.target.value)} /></Field>
      <label className="check-row"><input type="checkbox" checked={harden} onChange={e => setHarden(e.target.checked)} /><span>Also search for hardening controls<small>If a violation is found, propose the cheapest control set and re-verify it with the 2.0 verifier.</small></span></label>
      <div className="modal-actions"><button type="button" className="button" onClick={onClose}>Cancel</button><button className="button primary" disabled={busy || !contracts.length}>{busy ? <Spinner text="Queuing check" /> : <><Play size={16} />Start check</>}</button></div>
    </form></Modal>;
}

function verdictBadge(verdict: string) { return verdict === 'violation_found' ? 'violation' : verdict; }

// B1/B2 fix (wave-2 group 3): the 2.0 detail previously returned before any
// tab rendered, so ?tab=jobs / ?tab=reviews were silently ignored. The detail
// now has its own tab bar — results (default, the existing content), jobs
// (jobs that produced or target this analysis), reviews (evidence reviews) —
// honouring initialTab from the route. All new props are optional so existing
// callers (incl. the recoverability test, which passes only the four base
// props) keep rendering the results tab by default.
export function RecoverabilityDetail({ analysis, contracts, snapshots, onBack, initialTab, jobs = [], onCancelJob = async () => {}, onJobResult = () => {} }: { analysis: Analysis; contracts: Contract[]; snapshots: Snapshot[]; onBack: () => void; initialTab?: string; jobs?: Job[]; onCancelJob?: (id: string) => Promise<void>; onJobResult?: (job: Job) => void }) {
  const result = analysis.result as unknown as RecoverabilityResultData;
  const contract = analysis.contract_snapshot ?? contracts.find(c => c.id === analysis.contract_id);
  const verdict = result.verdict;
  const relatedJobs = jobs.filter(j => j.result_id === analysis.id || j.analysis_id === analysis.id);
  const [tab, setTab] = useState<string>(initialTab === 'jobs' || initialTab === 'reviews' ? initialTab : 'results');
  return <><button className="back-button" onClick={onBack}><ArrowLeft size={16} />Assessments</button>
    <PageHeading title={contract?.name ?? 'Recoverability check'} description={`${snapshots.find(s => s.id === analysis.snapshot_id)?.name ?? analysis.snapshot_id} · Contract version ${analysis.contract_version ?? 'not recorded'} · ${date(analysis.created_at)}`} action={<a className="button" href={`/api/analyses/${analysis.id}/export`} download><Download size={16} />Download report</a>} />
    <div className={`result-banner ${verdict === 'holds_within_bounds' ? 'good' : verdict === 'violation_found' ? 'bad' : 'warn'}`}><div className="result-symbol">{verdict === 'holds_within_bounds' ? <CheckCircle2 size={27} /> : <ShieldAlert size={27} />}</div><div><Badge value={verdictBadge(verdict)} /><h2>{result.label}</h2><p>{result.claim_scope ?? 'Conditional finite-model result under the declared bounds.'}</p></div></div>
    <div className="metrics compact-metrics">
      <div className="metric"><span>Recovery plans</span><strong>{result.plans.length}</strong></div>
      <div className="metric"><span>Killing sets</span><strong>{result.killing_sets.length}</strong></div>
      <div className="metric"><span>Attack states explored</span><strong>{result.exploration.attack_states}</strong></div>
      <div className="metric"><span>Mode A agreement</span><strong>{result.mode_a.agreement === null ? '—' : result.mode_a.agreement ? 'Yes' : 'No'}</strong>{result.mode_a.status && <p>Mode A: {label(result.mode_a.status)}</p>}</div>
    </div>
    <Tabs tabs={[{ key: 'results', name: 'Results' }, { key: 'jobs', name: 'Jobs', count: relatedJobs.length }, { key: 'reviews', name: 'Evidence reviews' }]} active={tab} onChange={setTab} className="tabs assessment-tabs" />
    {tab === 'jobs' ? <Panel className="assessment-panel"><div className="panel-padding"><JobTable jobs={relatedJobs} onCancel={onCancelJob} onResult={onJobResult} /></div></Panel> : tab === 'reviews' ? <Panel className="assessment-panel"><div className="panel-padding"><EvidenceReviews analysisId={analysis.id} /></div></Panel> : <>
    {result.unkillable_plan && result.verdict === 'holds_within_bounds' && <div className="notice"><ShieldCheck size={18} /><p>Plan <strong className="mono">{result.unkillable_plan}</strong> could not be defeated within the declared bound: at least one of its requirements is beyond the modeled attacker's reach.</p></div>}
    {result.unknown_reasons.length > 0 && <Panel title="Why the verdict is limited" subtitle="Evidence or bound limits behind an unknown outcome"><div className="panel-padding"><Values value={result.unknown_reasons} /></div></Panel>}
    <Panel title="Recovery plans" subtitle="Each plan is the conjunction of its requirements; alternatives are disjunctions">
      {result.plans.length ? <div className="stack panel-padding">
        <AndOrTree root={{ id: 'root', label: 'At least one recovery plan survives', kind: 'or', status: verdict === 'holds_within_bounds' ? 'holds_within_bounds' : verdict === 'violation_found' ? 'violation_found' : 'unknown', children: result.plans.map((plan, i) => ({ id: plan.backup_id, label: `Plan ${i + 1}: ${plan.backup_id}`, kind: 'and', status: plan.initial_status === 'executable' ? 'feasible' : plan.initial_status, children: plan.requirements.map(atom => ({ id: atom.id, label: atom.label, kind: 'leaf', status: atom.initial_status, detail: `${label(atom.kind)} · ${atom.falsifiable_within_bound ? 'defeatable within bound' : 'not defeatable within bound'}` })) })) }} />
        {result.plans.map((plan, i) => <article className="evidence-card" key={`${plan.backup_id}-${i}`}>
        <div className="evidence-heading"><div><p className="eyebrow">RECOVERY PLAN {i + 1}</p><h3 className="mono break-word">{plan.backup_id}</h3></div><Badge value={plan.initial_status === 'executable' ? 'feasible' : plan.initial_status} /></div>
        <div className="table-scroll"><table><thead><tr><th>Requirement</th><th>Type</th><th>Holds initially</th><th>Attacker can defeat</th><th>Defeat cost</th></tr></thead><tbody>
          {plan.requirements.map(atom => <tr key={atom.id}><td><strong>{atom.label}</strong><small className="mono">{short(atom.resource_id, 40)}</small></td><td>{label(atom.kind)}</td><td>{label(atom.initial_status)}</td><td>{atom.falsifiable_within_bound ? 'Yes' : 'Not established'}</td><td>{atom.falsification_cost ?? '—'}</td></tr>)}
        </tbody></table></div>
      </article>)}</div> : <Empty title="No recovery plans recorded" description="The contract named no backups, or no plan could be constructed from the evidence." />}
    </Panel>
    {verdict === 'violation_found' && <Panel title="Killing sets" subtitle="Minimal requirement sets whose defeat eliminates every recovery plan">
      <div className="panel-padding stack">
        {result.minimum_killing_set && <div className="notice"><ShieldAlert size={18} /><div><h4>Estimated killing-set cost</h4>{result.minimum_killing_set.method === 'bounded_enumeration' && <span className="muted small">Bounded candidate</span>}<p>Sum of individual falsification costs: {result.minimum_killing_set.estimated_cost} step(s). Composed witness replay-verified: {result.minimum_killing_set.composed_witness_verified ? 'yes' : 'no'}.</p><div className="resource-chips">{result.minimum_killing_set.atoms.map(a => <span className="mono" key={a}>{a}</span>)}</div></div></div>}
        {result.killing_sets.map((set, i) => <div className="coverage-item" key={i}><div><strong>Set {i + 1}</strong><div className="resource-chips">{set.map(a => <span className="mono" key={a}>{a}</span>)}</div></div></div>)}
      </div></Panel>}
    {result.witness && <Panel title="Defeating modeled sequence" subtitle="Replay-verified against the modeled transition system">
      <div className="panel-padding"><p className="muted small">Replay verified: {result.witness.replay_verified ? 'yes' : 'no'}</p><Values value={result.witness.steps} /></div></Panel>}
    <Panel title="Hardening" subtitle="Proposed controls, re-verified by the 2.0 verifier">
      <div className="panel-padding">{result.hardening.status === 'not_requested'
        ? <Empty title="Hardening was not requested" description="Run the check again with hardening enabled to search for the cheapest control set that restores recoverability." icon={<ShieldCheck size={28} />} />
        : result.hardening.status === 'verified_candidate'
          ? <><div className="evidence-heading"><div><h3>Verified candidate</h3><p className="muted small">Total cost {result.hardening.total_cost ?? '—'} · re-verified by {result.hardening.reverified_by === '2.0' ? 'the 2.0 recoverability verifier' : 'not recorded'}</p></div><Badge value="verified_candidate" /></div>
            <div className="stack">{(result.hardening.selected_controls ?? []).map(control => <div className="coverage-item" key={control.id}><div><strong>{control.title}</strong><small className="mono">{control.id}</small></div><span>Cost {control.cost}</span></div>)}</div>
            <p className="muted small">Controls are proposals inside the model. Nothing was applied to AWS.</p></>
          : <><Badge value={result.hardening.status} /><p>{result.hardening.reason ?? 'Hardening did not produce a verified candidate.'}</p></>}
      </div></Panel>
    <Panel title="Full evidence" subtitle="Complete 2.0 result record"><div className="panel-padding"><JsonView value={result} title="View full 2.0 result" open /></div></Panel>
    </>}
  </>;
}
