import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Download, FileCheck2, RefreshCw, ShieldAlert } from 'lucide-react';
import { api, collection } from './api';
import { Badge, date, Empty, ErrorBanner, Field, JsonView, Panel, Spinner, Values } from './components';
import type { Snapshot } from './types';

export interface EvidenceReview {
  id: string;
  analysis_id: string;
  comparison_snapshot_id: string;
  contract_version: number;
  checked_at: string;
  status: 'evidence_matches' | 'reanalysis_required' | 'unknown';
  report: {
    status?: string;
    reasons?: string[];
    reason_codes?: string[];
    freshness?: Record<string, unknown>;
    max_snapshot_age_seconds?: number;
    original_timing?: Record<string, unknown>;
    input_fingerprints?: Record<string, unknown>;
    independent_verification?: { status?: string; [key: string]: unknown } | null;
    drift?: Record<string, unknown> | null;
    [key: string]: unknown;
  };
}

export function evidenceReviewRequest(comparisonSnapshotId: string, age: string) {
  if (!comparisonSnapshotId.trim()) throw new Error('Select the inventory to compare with the saved assessment.');
  if (!/^[1-9]\d*$/.test(age.trim()) || !Number.isSafeInteger(Number(age)) || Number(age) > 31536000) {
    throw new Error('Maximum inventory age needs a whole number between 1 and 31536000 seconds.');
  }
  return { comparison_snapshot_id: comparisonSnapshotId, max_snapshot_age_seconds: Number(age) };
}

function downloadReview(review: EvidenceReview) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(review, null, 2)], { type: 'application/json' }));
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = `cloudsentinel-evidence-review-${review.id}.json`;
  anchor.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function EvidenceReviewResult({ review }: { review: EvidenceReview }) {
  const status = ['evidence_matches', 'reanalysis_required', 'unknown'].includes(review.status) ? review.status : 'unknown';
  const reasons = Array.isArray(review.report.reasons) ? review.report.reasons.filter(value => typeof value === 'string') : [];
  const reasonCodes = Array.isArray(review.report.reason_codes) ? review.report.reason_codes.filter(value => typeof value === 'string') : [];
  return <section className="form-section">
    <div className="evidence-heading"><div><Badge value={status} /><h3>Saved review · {date(review.checked_at)}</h3></div><div className="heading-actions"><button type="button" className="button small-button" onClick={() => downloadReview(review)}><Download size={15} />Download evidence review</button><a className="button small-button" href={`/api/analyses/${encodeURIComponent(review.analysis_id)}/evidence-reviews/${encodeURIComponent(review.id)}/export`}><Download size={15} />Download review with inputs</a></div></div>
    <p className="muted small">This is a frozen review of recorded evidence. It does not approve cloud execution or establish the current live state. The original deadline is not reset.</p>
    <Values value={{ review_id: review.id, comparison_inventory: review.comparison_snapshot_id, recorded_contract_version: review.contract_version, maximum_inventory_age_seconds: review.report.max_snapshot_age_seconds }} />
    {reasons.length > 0 && <><h4>Recorded conclusions</h4><ul>{reasons.map((reason, index) => <li key={index}>{reason}</li>)}</ul></>}
    {reasonCodes.length > 0 && <JsonView title="Recorded reason codes" value={reasonCodes} />}
    {review.report.freshness && <><h4>Inventory age at review time</h4><Values value={review.report.freshness} /></>}
    {review.report.original_timing && <><h4>Original assessment window</h4><Values value={review.report.original_timing} /></>}
    {review.report.drift && <JsonView title="Recorded changes and comparison coverage" value={review.report.drift} />}
    {review.report.independent_verification && <><h4>Independent model replay</h4>{review.report.independent_verification.status && <Badge value={review.report.independent_verification.status} />}<JsonView title="Independent replay evidence" value={review.report.independent_verification} /></>}
    {review.report.input_fingerprints && <JsonView title="Recorded input fingerprints" value={review.report.input_fingerprints} />}
    <JsonView title="Full saved review" value={review} />
  </section>;
}

// A new assessment gets a new instance immediately, so neither loaded history nor
// an in-flight save from the previous assessment can appear under its identifier.
export function EvidenceReviews({ analysisId, readOnly = false }: { analysisId: string; readOnly?: boolean }) {
  return <EvidenceReviewWorkspace key={analysisId} analysisId={analysisId} readOnly={readOnly} />;
}

function EvidenceReviewWorkspace({ analysisId, readOnly = false }: { analysisId: string; readOnly?: boolean }) {
  const [inventories, setInventories] = useState<Snapshot[]>([]);
  const [reviews, setReviews] = useState<EvidenceReview[]>([]);
  const [selected, setSelected] = useState('');
  const [age, setAge] = useState('');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [error, setError] = useState('');
  const requests = useRef(new Set<AbortController>());
  const loadGeneration = useRef(0);
  const historyPath = `/analyses/${encodeURIComponent(analysisId)}/evidence-reviews`;

  const load = useCallback(async () => {
    const controller = new AbortController();
    requests.current.add(controller);
    const generation = ++loadGeneration.current;
    setLoading(true); setLoadError('');
    try {
      const [inventoryData, reviewData] = await Promise.all([
        collection<Snapshot>('/inventories', { signal: controller.signal }),
        collection<EvidenceReview>(historyPath, { signal: controller.signal }),
      ]);
      if (!controller.signal.aborted && generation === loadGeneration.current) {
        setInventories(inventoryData.items); setReviews(reviewData.items); setError('');
      }
    } catch (failure) {
      if (!controller.signal.aborted && generation === loadGeneration.current) setLoadError((failure as Error).message);
    } finally {
      requests.current.delete(controller);
      if (!controller.signal.aborted && generation === loadGeneration.current) setLoading(false);
    }
  }, [historyPath]);

  useEffect(() => {
    void load();
    const controllers = requests.current;
    return () => { ++loadGeneration.current; for (const controller of controllers) controller.abort(); controllers.clear(); };
  }, [load]);

  async function submit(event: FormEvent) {
    event.preventDefault(); setError('');
    let request: ReturnType<typeof evidenceReviewRequest>;
    try { request = evidenceReviewRequest(selected, age); }
    catch (failure) { setError((failure as Error).message); return; }
    const controller = new AbortController();
    requests.current.add(controller);
    setBusy(true);
    let saved = false;
    try {
      await api<EvidenceReview>(historyPath, { method: 'POST', body: JSON.stringify(request), signal: controller.signal });
      saved = true;
      if (controller.signal.aborted) return;
      const history = await collection<EvidenceReview>(historyPath, { signal: controller.signal });
      if (!controller.signal.aborted) setReviews(history.items);
    } catch (failure) {
      if (!controller.signal.aborted) setError(saved ? `The review was saved, but its updated history could not be loaded. Refresh saved reviews. ${(failure as Error).message}` : (failure as Error).message);
    } finally {
      requests.current.delete(controller);
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return <Panel title="Saved evidence reviews" subtitle="Compare a selected inventory and current contract with this assessment's recorded inputs.">
    <div className="panel-padding">
      <div className="notice compact"><ShieldAlert size={18} /><p>The comparison inventory and maximum age policy are your declarations. A review checks saved evidence and preserves the original deadline; it does not reset the clock, approve cloud execution, or verify the current live state.</p></div>
      <form className="form-section" onSubmit={submit}>
        <ErrorBanner message={error} />
        <div className="form-grid">
          <Field label="Comparison inventory" hint="Choose the saved inventory to compare. No inventory is selected automatically."><select required value={selected} disabled={loading || busy || !!loadError} onChange={event => setSelected(event.target.value)}><option value="">Select a comparison inventory</option>{inventories.map(snapshot => <option key={snapshot.id} value={snapshot.id}>{snapshot.name} · {date(snapshot.created_at)} · {snapshot.account_id}</option>)}</select></Field>
          <Field label="Maximum inventory age (seconds)" hint="Declare the maximum age accepted for this review. No age policy is assumed."><input type="number" required min="1" max="31536000" step="1" value={age} disabled={busy} onChange={event => setAge(event.target.value)} /></Field>
        </div>
        <button className="button primary" disabled={loading || busy || !!loadError || !inventories.length || readOnly}>{busy ? <Spinner text="Saving evidence review" /> : <><FileCheck2 size={16} />Save evidence review</>}</button>
      </form>
      <div className="evidence-heading"><h3>Review history</h3><button type="button" className="button small-button" disabled={loading || busy} onClick={() => void load()}><RefreshCw size={15} />Refresh saved reviews</button></div>
      <ErrorBanner message={loadError} onRetry={() => void load()} />
      {loading ? <Spinner text="Loading complete review history and inventories" /> : !loadError && !reviews.length ? <Empty title="No saved evidence reviews" description="Choose a comparison inventory and declare an age policy to save the first review. Existing assessment conclusions stay recorded." /> : reviews.map(review => <EvidenceReviewResult key={review.id} review={review} />)}
    </div>
  </Panel>;
}
