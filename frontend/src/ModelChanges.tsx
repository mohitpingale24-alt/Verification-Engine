import { useMemo, useState } from 'react';
import { JsonView } from './components';
export type ModelChange = { path: string; before: unknown; after: unknown; kind: string };
export function modelChanges(before: unknown, after: unknown): ModelChange[] {
  const result: ModelChange[] = [];
  function visit(a: unknown, b: unknown, path: string, depth: number) {
    if (Object.is(a, b)) return;
    if (depth < 40 && a && b && typeof a === 'object' && typeof b === 'object' && Array.isArray(a) === Array.isArray(b)) {
      const left = a as Record<string, unknown>, right = b as Record<string, unknown>;
      for (const key of new Set([...Object.keys(left), ...Object.keys(right)])) visit(left[key], right[key], `${path}/${key.replace(/~/g, '~0').replace(/\//g, '~1')}`, depth + 1);
    } else result.push({ path: path || '/', before: a, after: b, kind: a === undefined ? 'Added' : b === undefined ? 'Removed' : 'Changed' });
  }
  visit(before, after, '', 0); return result;
}
export default function ModelChanges({ original, draft }: { original: unknown; draft: string }) {
  const [query, setQuery] = useState(''), [page, setPage] = useState(0);
  const parsed = useMemo(() => { try { return { changes: modelChanges(original, JSON.parse(draft)), error: '' }; } catch { return { changes: [], error: 'Enter valid JSON to preview changes.' }; } }, [original, draft]);
  const clockPaths = new Set(['/snapshot/collected_at', '/contract/incident_at', '/bounds/containment_timing/tick_seconds', '/bounds/containment_timing/horizon_ticks', '/bounds/containment_timing/recovery/deadline_ticks', '/bounds/containment_timing/recovery/sessions_valid_through_tick']);
  const clockChanged = parsed.changes.some(change => clockPaths.has(change.path));
  const authorityChanged = parsed.changes.some(change => /\/(identity_policies|trust_policy|permissions_boundary|principals)(\/|$)/.test(change.path));
  const filtered = parsed.changes.filter(c => c.path.toLowerCase().includes(query.toLowerCase()));
  const current = Math.min(page, Math.max(0, Math.ceil(filtered.length / 20) - 1));
  return <section className="form-section"><h4>Changes from the saved model</h4><p>Field comparison only; this does not decide whether a change is safe. Array entries are compared by position.</p>
    {clockChanged && <p className="inline-warning" role="status">The original time window changed. This recheck will require a new assessment; it cannot extend or restart the old recovery deadline.</p>}
    {authorityChanged && <p className="muted">Principal or permission fields changed. Previously verified authority calculations cannot be assumed valid; the checker will validate the updated model.</p>}
    {parsed.error ? <p role="status">{parsed.error}</p> : <><p role="status">{parsed.changes.length} changed fields. {filtered.length} match your filter.</p>
    <label className="field">Find a changed field<input value={query} onChange={e => { setQuery(e.target.value); setPage(0); }} placeholder="For example: identity_policies or deadline" /></label>
    {filtered.slice(current * 20, (current + 1) * 20).map(change => <details key={change.path}><summary>{change.kind}: {change.path}</summary><JsonView title="Original value" value={change.before === undefined ? '(absent)' : change.before} /><JsonView title="Updated value" value={change.after === undefined ? '(absent)' : change.after} /></details>)}
    <button className="button" disabled={current === 0} onClick={() => setPage(current - 1)}>Previous changes</button> <span>Page {current + 1} of {Math.max(1, Math.ceil(filtered.length / 20))}</span> <button className="button" disabled={(current + 1) * 20 >= filtered.length} onClick={() => setPage(current + 1)}>Next changes</button></>}
  </section>;
}
