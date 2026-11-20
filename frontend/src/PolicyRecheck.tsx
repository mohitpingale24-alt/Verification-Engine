import { useEffect, useRef, useState } from 'react';
import RecheckEvidence from './RecheckEvidence';
import ModelEditor from './ModelEditor';
import ModelChanges from './ModelChanges';
import { api, send } from './api';
import { ErrorBanner, JsonView, Spinner } from './components';

export function parseRecheckInputs(draft: string): Record<string, unknown> {
  const input = JSON.parse(draft);
  if (!input || Array.isArray(input) || Object.keys(input).sort().join(',') !== 'bounds,contract,snapshot') throw new Error('Provide exactly snapshot, contract and bounds.');
  for (const key of ['snapshot', 'contract', 'bounds']) if (!input[key] || typeof input[key] !== 'object' || Array.isArray(input[key])) throw new Error(`${key} must be an object.`);
  return input;
}

export default function PolicyRecheck({ analysisId }: { analysisId: string }) {
  const [draft, setDraft] = useState(''), [mode, setMode] = useState('complete');
  const [busy, setBusy] = useState(false), [error, setError] = useState('');
  const [original, setOriginal] = useState<unknown>();
  const [result, setResult] = useState<Record<string, unknown>>();
  const revision = useRef(0);
  useEffect(() => { revision.current++; setDraft(''); setOriginal(undefined); setResult(undefined); setError(''); setBusy(false); return () => { revision.current++; }; }, [analysisId]);
  async function load() {
    const version = ++revision.current; setBusy(true); setError(''); setResult(undefined);
    try {
      const bundle = await api<{ expected_inputs: unknown }>(`/analyses/${analysisId}/certificate/bundle`);
      if (version === revision.current) { setOriginal(bundle.expected_inputs); setDraft(JSON.stringify(bundle.expected_inputs, null, 2)); }
    } catch (e) { if (version === revision.current) setError((e as Error).message); }
    finally { if (version === revision.current) setBusy(false); }
  }
  async function check() {
    const version = ++revision.current; setBusy(true); setError(''); setResult(undefined);
    try {
      const input = parseRecheckInputs(draft);
      const checked = await send<Record<string, unknown>>(`/analyses/${analysisId}/certificate/recheck`, 'POST', { ...input, dependency_mode: mode });
      if (version === revision.current) setResult(checked);
    } catch (e) { if (version === revision.current) setError((e as Error).message); }
    finally { if (version === revision.current) setBusy(false); }
  }
  async function loadFile(file?: File) {
    if (!file) return;
    const version = ++revision.current; setBusy(true); setResult(undefined); setError('');
    try {
      if (file.size > 25 * 1024 * 1024) throw new Error('Choose a JSON file no larger than 25 MB.');
      const text = await file.text();
      parseRecheckInputs(text);
      const bundle = await api<{ expected_inputs: unknown }>(`/analyses/${analysisId}/certificate/bundle`);
      if (version === revision.current) { setOriginal(bundle.expected_inputs); setDraft(text); }
    } catch (e) { if (version === revision.current) setError((e as Error).message); }
    finally { if (version === revision.current) setBusy(false); }
  }
  function downloadInputs() {
    const url = URL.createObjectURL(new Blob([draft], { type: 'application/json' }));
    const anchor = document.createElement('a'); anchor.href = url; anchor.download = 'updated-model-inputs.json'; anchor.click(); URL.revokeObjectURL(url);
  }
  function download() {
    const url = URL.createObjectURL(new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' }));
    const anchor = document.createElement('a'); anchor.href = url; anchor.download = 'policy-recheck.json'; anchor.click(); URL.revokeObjectURL(url);
  }
  return <section className="form-section"><h4>Recheck a changed model</h4>
    <p>This is a hypothetical review. Your saved inventory and assessment remain unchanged. A passing result does not refresh evidence, restart the recovery deadline or authorize an action.</p>
    <button type="button" className="button" disabled={busy} onClick={load}>Load original inputs</button>
    <label className="field">Open updated model file<input type="file" accept=".json,application/json" disabled={busy} onChange={e => { void loadFile(e.target.files?.[0]); e.target.value = ''; }} /></label>
    {original !== undefined && <button type="button" className="button" disabled={busy} onClick={() => { revision.current++; setDraft(JSON.stringify(original, null, 2)); setResult(undefined); setError(''); }}>Reset to original</button>}
    <button type="button" className="button" disabled={busy || !draft.trim()} onClick={downloadInputs}>Save input draft</button>
    <ModelEditor draft={draft} disabled={busy} onChange={text => { revision.current++; setDraft(text); setResult(undefined); setError(''); }} />
    <details><summary>Edit complete model JSON</summary><label className="field">Updated model inputs<textarea rows={12} value={draft} disabled={busy} onChange={e => { revision.current++; setDraft(e.target.value); setResult(undefined); setError(''); }} /></label></details>
    {original !== undefined && <ModelChanges original={original} draft={draft} />}
    <label className="field">Checking method<select value={mode} disabled={busy} onChange={e => { revision.current++; setMode(e.target.value); setResult(undefined); }}><option value="complete">Complete dependency checking</option><option value="physical_predicates">Experimental selective reuse</option></select></label>
    <p className="muted small">Both methods replay every policy branch. Selective reuse has not demonstrated a speed advantage.</p>
    <button type="button" className="button primary" disabled={busy || !draft.trim()} onClick={check}>{busy ? <Spinner text="Checking model" /> : 'Recheck policy'}</button>
    {error && <ErrorBanner message={error} />}
    {result && <div aria-live="polite"><h4>{({ verified: 'The saved policy still works within this model', invalid: 'The saved policy does not pass this model check', unsupported: 'These inputs exceed the supported model', unknown: 'The check could not reach a conclusion', reanalysis_required: 'Run a new assessment for the changed time window', baseline_unverified: 'The original policy could not be verified' } as Record<string, string>)[String(result.status)] ?? 'Review required'}</h4><p>Model result: {String(result.status)}. No cloud action was performed and evidence freshness was not renewed.</p><p>{String(result.reason ?? 'Review the complete model-check result below.')}</p><button type="button" className="button" onClick={download}>Download recheck result</button><RecheckEvidence result={result} /><JsonView value={result} /></div>}
  </section>;
}
