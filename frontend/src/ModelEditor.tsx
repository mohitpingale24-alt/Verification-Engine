import { useMemo } from 'react';

type RecordValue = Record<string, unknown>;
const object = (v: unknown): v is RecordValue => !!v && typeof v === 'object' && !Array.isArray(v);
export function editModelField(text: string, path: string[], value: unknown): string {
  const model = JSON.parse(text);
  let target = model;
  for (const key of path.slice(0, -1)) {
    if (!target || typeof target !== 'object' || !(key in target)) throw new Error('The selected field no longer exists.');
    target = target[key];
  }
  const key = path[path.length - 1];
  if (!target || typeof target !== 'object' || !(key in target)) throw new Error('The selected field no longer exists.');
  target[key] = value;
  return JSON.stringify(model, null, 2);
}
export default function ModelEditor({ draft, disabled, onChange }: { draft: string; disabled: boolean; onChange: (text: string) => void }) {
  const model = useMemo(() => { try { const value = JSON.parse(draft); return object(value) ? value : undefined; } catch { return undefined; } }, [draft]);
  if (!model) return null;
  const snapshot = object(model.snapshot) ? model.snapshot : {};
  const contract = object(model.contract) ? model.contract : {};
  const bounds = object(model.bounds) ? model.bounds : {};
  const timing = object(bounds.containment_timing) ? bounds.containment_timing : {};
  const recovery = object(timing.recovery) ? timing.recovery : {};
  const resources = Array.isArray(snapshot.resources) ? snapshot.resources : [];
  const update = (path: string[], value: unknown) => onChange(editModelField(draft, path, value));
  return <section className="form-section"><h4>Edit common model inputs</h4><p>These edits affect this hypothetical draft only. Use the complete JSON editor for permissions, relationships and other fields.</p>
    {typeof contract.name === 'string' && <label className="field">Contract name<input disabled={disabled} value={contract.name} onChange={e => update(['contract', 'name'], e.target.value)} /></label>}
    {typeof snapshot.collected_at === 'string' && <label className="field">Inventory collection time<input disabled={disabled} value={snapshot.collected_at} onChange={e => update(['snapshot', 'collected_at'], e.target.value)} /><small>Changing the original time requires a new assessment.</small></label>}
    {typeof recovery.deadline_ticks === 'number' && <label className="field">Recovery deadline in ticks<input type="number" min={1} step={1} disabled={disabled} value={recovery.deadline_ticks} onChange={e => { const n = e.target.valueAsNumber; if (Number.isSafeInteger(n) && n > 0) update(['bounds', 'containment_timing', 'recovery', 'deadline_ticks'], n); }} /><small>This preserves no old deadline approval; changed windows require reanalysis.</small></label>}
    {Array.isArray(recovery.validation_outcomes) && <label className="check-row"><input type="checkbox" disabled={disabled} checked={recovery.validation_outcomes.includes('failed')} onChange={e => update(['bounds', 'containment_timing', 'recovery', 'validation_outcomes'], e.target.checked ? [...new Set([...(recovery.validation_outcomes as unknown[]), 'failed'])] : (recovery.validation_outcomes as unknown[]).filter(x => x !== 'failed'))} /><span>Include application validation failure as a possible outcome</span></label>}
    {resources.map((resource, index) => {
      if (!object(resource) || resource.type !== 'kms_key' || !object(resource.properties) || typeof resource.properties.state !== 'string') return null;
      const states = ['Enabled', 'Disabled', 'PendingDeletion', 'Deleted'];
      return <label className="field" key={index}>Key state: {String(resource.name || resource.id || index)}<select disabled={disabled} value={resource.properties.state} onChange={e => update(['snapshot', 'resources', String(index), 'properties', 'state'], e.target.value)}>{!states.includes(resource.properties.state) && <option value={resource.properties.state}>{resource.properties.state}</option>}{states.map(state => <option key={state} value={state}>{state}</option>)}</select></label>;
    })}
  </section>;
}
