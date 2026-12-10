import { useEffect, useState } from 'react';
import { api, collection, send } from './api';
import { Badge, date, ErrorBanner, Field, JsonView, Panel, Spinner } from './components';
import { PageControls, useCollectionPage } from './pagination';
import type { Contract, Job } from './types';

type Proposal = {
  id: string;
  status: string;
  verification?: string;
  unknown_reasons?: string[];
  created_at: string;
  cut_ids: string[];
  advisories_closed: string[];
  validity?: { state: string; reasons: string[] };
  verdicts: unknown;
  tie_information?: TieInformation | null;
};

type RejectedEntry = {
  candidate?: { cut_ids?: string[] };
  reason?: string;
  witness?: unknown;
  contract_verdicts?: Record<string, string>;
};

type SynthesisResult = {
  status?: string;
  reason?: string;
  stage?: string;
  alternatives?: unknown[];
  closest?: { cut_ids?: string[] } | null;
  rejected?: RejectedEntry[];
  unknown_candidates?: { candidate?: { cut_ids?: string[] }; unknown_reasons?: string[] }[];
  not_attempted?: unknown[];
  tie_information?: TieInformation | null;
};

/** Structured D2 tie facts, backend-derived (policy_synthesis
 *  _tie_information). Present only when a genuine tie exists;
 *  absent (or null) for historical results and for strictly
 *  superior top candidates. */
type TieInformation = {
  tied_alternative_count: number;
  findings_closed_count: number;
  advisories_closed_count: number;
  cost: number | null;
  tie_broken_by: 'kind_preference' | 'lexicographic';
};

type SynthesisJob = Job & { result?: SynthesisResult | null; proposal_id?: string | null };

const PROPOSALS_PATH = '/v4/policy-synthesis/proposals';

/** Formal verification outcome of a synthesis result, as a display
 *  label plus a detail line. The execution status (queued / running /
 *  succeeded / failed) is a different fact and is rendered separately:
 *  a run that completed but verified nothing must never read as a
 *  verified proposal, and Unknown is named with its reason. */
export function synthesisOutcome(result: SynthesisResult | null | undefined): { label: string; detail: string } {
  if (!result || typeof result.status !== 'string') return { label: 'No result yet', detail: '' };
  if (result.status === 'verified') {
    const counts = synthesisCounts(result);
    const parts: string[] = [];
    if (counts.rejected) parts.push(`${counts.rejected} rejected`);
    if (counts.unknown) parts.push(`${counts.unknown} unknown`);
    if (counts.notAttempted) parts.push(`${counts.notAttempted} not attempted`);
    return { label: 'Verified proposal', detail: parts.length ? parts.join(', ') : 'every re-verified candidate held' };
  }
  if (result.status === 'stage1_only') {
    return { label: 'Stage 1 only — not re-verified', detail: 'Stage 2 has not run; nothing here is verified' };
  }
  if (result.status === 'no_verified_proposal') {
    const reasonLabels: Record<string, string> = {
      stage2_rejected_all: 'all candidates rejected in Stage 2',
      stage2_unknown_all: 'Stage 2 unknown',
      unsat: 'unsatisfiable',
      no_finding_closing_cut: 'no finding-closing cut',
    };
    let detail = reasonLabels[result.reason ?? ''] ?? (result.reason ?? 'no verified proposal');
    if (result.reason === 'stage2_rejected_all' && rejectedByRequiredOperations(result)) {
      detail += ' (required legitimate operations violated)';
    }
    return { label: 'No verified proposal', detail };
  }
  if (result.status === 'unknown') {
    const detail = result.reason
      ? `${result.reason}${result.stage ? ` (stage: ${result.stage})` : ''}`
      : 'no verdict was produced';
    return { label: 'Unknown', detail };
  }
  return { label: result.status, detail: result.reason ?? '' };
}

export function synthesisCounts(result: SynthesisResult): { verified: number; rejected: number; unknown: number; notAttempted: number } {
  return {
    verified: (result.alternatives ?? []).length,
    rejected: (result.rejected ?? []).length,
    unknown: (result.unknown_candidates ?? []).length,
    notAttempted: (result.not_attempted ?? []).length,
  };
}

/** D2 tie explanation, rendered only from backend-provided tie
 *  information. The control count comes from the top alternative's
 *  (or, when no verified alternative exists, the closest candidate's)
 *  own cut list, already in the API response — the frontend never
 *  reconstructs ranking logic. Returns null when there is no genuine
 *  tie to explain. Unknown cost is shown as unknown, never zero.
 *  A known cost is a lower bound (P5), so it is shown as "cost at
 *  least", never as an exact cost. The population names the tie's
 *  source: verified alternatives for a verified outcome, Stage-1
 *  ranked candidates otherwise — a Stage-1 tie never implies the
 *  preferred candidate is verified or approved for implementation. */
export function tieExplanation(
  tie: TieInformation | null | undefined,
  cutCount: number,
  population: 'verified' | 'stage1' = 'verified'
): string | null {
  if (!tie || typeof tie.tied_alternative_count !== 'number' || tie.tied_alternative_count < 2) return null;
  const costText = tie.cost == null ? 'unknown cost' : `cost at least ${tie.cost}`;
  const brokenBy = tie.tie_broken_by === 'lexicographic'
    ? 'lexicographic cut order'
    : 'control-kind preference';
  if (population === 'verified') {
    return `${tie.tied_alternative_count} verified alternatives tie on findings closed (${tie.findings_closed_count}), advisories closed (${tie.advisories_closed_count}), control count (${cutCount}), and ${costText}. The preferred alternative is selected by ${brokenBy}.`;
  }
  return `${tie.tied_alternative_count} Stage-1 ranked candidates tie on findings closed (${tie.findings_closed_count}), advisories closed (${tie.advisories_closed_count}), control count (${cutCount}), and ${costText}. The preferred candidate is selected by ${brokenBy}. This is a Stage-1 ranking tie; the preferred candidate is not verified and is not approved for implementation.`;
}

/** Cut count for a D2 tie: the top verified alternative's cut count
 *  when verified alternatives exist, else the closest candidate's
 *  cut count. Never zero merely because the verified alternatives
 *  array is empty. Defensive: the alternatives list is untyped in
 *  the API shape, and closest may be absent. */
export function firstAlternativeCutCount(result: SynthesisResult): number {
  const alternatives = result.alternatives ?? [];
  if (alternatives.length > 0) {
    const first = alternatives[0] as { cut_ids?: string[] } | undefined;
    return first?.cut_ids?.length ?? 0;
  }
  const closest = result.closest as { cut_ids?: string[] } | null | undefined;
  return closest?.cut_ids?.length ?? 0;
}

/** True when every Stage-2 rejection in this result is a
 *  required-operations rejection: each rejected entry's contract
 *  verdicts all read holds. A candidate is rejected only when some
 *  verdict is violation_found, and the synthesis overwrites a verdict
 *  to violation_found for a required-operations violation while the
 *  entry's own verdict stays holds — so all-holds verdicts on a
 *  rejected entry can only mean the required operations failed. */
export function rejectedByRequiredOperations(result: SynthesisResult): boolean {
  const rejected = result.rejected ?? [];
  if (!rejected.length) return false;
  return rejected.every(entry => {
    const verdicts = Object.values(entry.contract_verdicts ?? {});
    return verdicts.length > 0 && verdicts.every(value => value === 'holds_within_bounds');
  });
}

export function rejectionCause(entry: RejectedEntry): string {
  const verdicts = Object.values(entry.contract_verdicts ?? {});
  if (verdicts.length === 0) return 'Rejection cause unknown';
  if (verdicts.every(value => value === 'holds_within_bounds')) {
    return 'Required legitimate operations violated';
  }
  return 'Recovery violated';
}

export function witnessLabel(entry: RejectedEntry): string {
  return entry.witness == null ? 'Witness unavailable' : 'Witness available';
}

export default function PolicyProposals({ inventoryId, readOnly }: {
  inventoryId: string; readOnly: boolean;
}) {
  const [contracts, setContracts] = useState<Contract[]>([]);
  const [contract, setContract] = useState('');
  const [job, setJob] = useState<SynthesisJob | null>(null);
  const [selected, setSelected] = useState<Proposal | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [opening, setOpening] = useState(false);
  const endpoint = PROPOSALS_PATH + '?inventory_id=' + encodeURIComponent(inventoryId);
  const page = useCollectionPage<Proposal>(endpoint);
  const refresh = page.refresh;

  useEffect(() => {
    if (readOnly) return;
    const controller = new AbortController();
    void collection<Contract>('/contracts', { signal: controller.signal }).then(result => {
      if (!controller.signal.aborted) {
        setContracts(result.items.filter(item => item.id && item.snapshot_id === inventoryId));
      }
    }).catch((err: Error) => { if (!controller.signal.aborted) setError(err.message); });
    return () => controller.abort();
  }, [inventoryId, readOnly]);

  useEffect(() => {
    if (!job || !['queued', 'running'].includes(job.status)) return;
    const request = new AbortController();
    const timer = window.setTimeout(() => {
      void api<SynthesisJob>(`${PROPOSALS_PATH}/${encodeURIComponent(job.id)}`, { signal: request.signal })
        .then(value => {
          if (!request.signal.aborted) {
            setJob(value);
            if (value.status === 'succeeded') refresh();
          }
        }).catch((err: Error) => { if (!request.signal.aborted) setError(err.message); });
    }, 1000);
    return () => { window.clearTimeout(timer); request.abort(); };
  }, [job, refresh]);

  async function propose() {
    setBusy(true);
    setError('');
    try {
      setJob(await send<SynthesisJob>(PROPOSALS_PATH, 'POST', { inventory_id: inventoryId, contract_ids: [contract] }));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function open(proposal: Proposal) {
    setOpening(true);
    setError('');
    setSelected(null);
    try {
      setSelected(await api<Proposal>(`${PROPOSALS_PATH}/by-id/${encodeURIComponent(proposal.id)}`));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setOpening(false);
    }
  }

  const active = job && ['queued', 'running'].includes(job.status);
  const outcome = job?.result ? synthesisOutcome(job.result) : null;
  const jobTieText = job?.result?.tie_information
    ? tieExplanation(
        job.result.tie_information,
        firstAlternativeCutCount(job.result),
        job.result.status === 'verified' ? 'verified' : 'stage1'
      )
    : null;
  const selectedTieText = selected?.tie_information
    ? tieExplanation(
        selected.tie_information,
        selected.cut_ids.length,
        selected.status === 'verified' ? 'verified' : 'stage1'
      )
    : null;
  return <Panel title="Recovery-aware proposals">
    <div className="panel-padding stack">
      <ErrorBanner message={error || page.error} />
      {!readOnly && <div className="toolbar">
        <Field label="Recovery contract">
          <select value={contract} onChange={event => setContract(event.target.value)}>
            <option value="">Select a contract</option>
            {contracts.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select>
        </Field>
        <button className="button" type="button" disabled={!contract || busy || Boolean(active)}
          onClick={() => void propose()}>Compute proposal</button>
      </div>}
      {job && <p role="status"><Badge value={job.status} /> {job.message}{job.error && ` · ${job.error}`}</p>}
      {job && outcome && <div role="status">
        <p>Formal outcome: <Badge value={outcome.label} /> {outcome.detail}</p>
        {jobTieText && <p>{jobTieText}</p>}
        {job.result?.rejected && job.result.rejected.length > 0 && <ul>
          {job.result.rejected.map((entry, index) => <li key={index}>
            {rejectionCause(entry)} · {witnessLabel(entry)}
          </li>)}
        </ul>}
        {job.result?.unknown_candidates && job.result.unknown_candidates.length > 0 && <p>
          {job.result.unknown_candidates.length} candidate{job.result.unknown_candidates.length === 1 ? '' : 's'} left unknown
        </p>}
      </div>}
      {page.loading && <Spinner text="Reading proposals" />}
      {!page.loading && page.items.length === 0 && <p role="status">No recorded proposals</p>}
      {page.items.length > 0 && <div className="table-wrap">
        <table className="data-table" aria-label="Recorded policy proposals">
          <thead><tr><th scope="col">Recorded at</th><th scope="col">Recorded outcome</th>
            <th scope="col">Verification</th>
            <th scope="col">Advisories closed</th><th scope="col">Evidence</th></tr></thead>
          <tbody>{page.items.map(row => <tr key={row.id}>
            <td>{date(row.created_at)}</td><td><Badge value={row.status} /></td>
            <td><Badge value={row.verification ?? 'unknown'} /></td>
            <td>{row.advisories_closed.length}</td>
            <td><button className="text-button" type="button" disabled={opening}
              onClick={() => void open(row)}>Check proposal</button></td>
          </tr>)}</tbody>
        </table>
      </div>}
      <PageControls page={page} />
      {opening && <Spinner text="Checking proposal evidence" />}
      {selected && <div role="status">
        <p>Proposal: <Badge value={selected.status} /></p>
        <p>Verification: <Badge value={selected.verification ?? 'unknown'} /></p>
        {selectedTieText && <p>{selectedTieText}</p>}
        <p>Validity: <Badge value={selected.validity?.state ?? 'unknown'} /></p>
        {selected.validity?.reasons.map(reason => <p key={reason}>{reason}</p>)}
        {selected.unknown_reasons && selected.unknown_reasons.length > 0 && <div>
          <p>Unknown because:</p>
          <ul>{selected.unknown_reasons.map(reason => <li key={reason}>{reason}</li>)}</ul>
        </div>}
        <JsonView value={{ controls: selected.cut_ids, verdicts: selected.verdicts }} title="Recorded controls and verification" />
      </div>}
    </div>
  </Panel>;
}
