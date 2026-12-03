import { useEffect, useReducer, useRef, useState, type FormEvent } from 'react';
import { CheckCircle2, Download, FileJson, ShieldAlert, Upload } from 'lucide-react';
import { api, send } from './api';
import { ErrorBanner, Field, Modal, Spinner, Values } from './components';
import type { Snapshot } from './types';

export interface ImportValidation {
  valid: boolean;
  errors: { path: string; message: string; code: string }[];
  error_count: number;
  summary: { resources: number; principals: number; relationships: number; gaps: number } | null;
  scope: string;
}
export interface ImportDraft {
  name: string; source: string; revision: number; validating: boolean; error: string;
  validation?: { revision: number; report: ImportValidation };
}
type ImportAction = { type: 'edit'; name?: string; source?: string }
  | { type: 'checking'; revision: number }
  | { type: 'checked'; revision: number; report: ImportValidation }
  | { type: 'error'; revision: number; message: string };
export const initialImportDraft: ImportDraft = { name: '', source: '', revision: 0, validating: false, error: '' };

export function inventoryImportReducer(state: ImportDraft, action: ImportAction): ImportDraft {
  if (action.type === 'edit') return { name: action.name ?? state.name, source: action.source ?? state.source, revision: state.revision + 1, validating: false, error: '' };
  if (action.revision !== state.revision) return state;
  if (action.type === 'checking') return { ...state, validating: true, validation: undefined, error: '' };
  if (action.type === 'checked') return { ...state, validating: false, validation: { revision: action.revision, report: action.report }, error: '' };
  return { ...state, validating: false, validation: undefined, error: action.message };
}
export function canImportDraft(state: ImportDraft) {
  return !state.validating && state.validation?.revision === state.revision && state.validation.report.valid;
}
export function parseInventoryImport(name: string, source: string) {
  let parsed: unknown;
  try { parsed = JSON.parse(source); } catch { throw new Error('The JSON is invalid. Check the export and try again.'); }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Use an inventory JSON object or an exported snapshot with a payload field.');
  return { name: name.trim(), payload: Object.hasOwn(parsed, 'payload') ? (parsed as Record<string, unknown>).payload : parsed };
}
export function checkedImportValidation(value: unknown): ImportValidation {
  const item = value as ImportValidation | null;
  const counts = item?.summary;
  if (!item || typeof item.valid !== 'boolean' || typeof item.scope !== 'string' || !item.scope.trim()
    || !Array.isArray(item.errors) || !Number.isSafeInteger(item.error_count) || item.error_count < item.errors.length
    || !item.errors.every(error => error && typeof error.path === 'string' && typeof error.message === 'string' && typeof error.code === 'string')
    || (item.valid && (item.error_count !== 0 || !counts || !['resources', 'principals', 'relationships', 'gaps'].every(key => Number.isSafeInteger(counts[key as keyof typeof counts]) && counts[key as keyof typeof counts] >= 0)))
    || (!item.valid && (item.error_count < 1 || counts !== null))) throw new Error('The server returned an incomplete validation result. Validate the inventory again.');
  return item;
}

function downloadJson(value: unknown, filename: string) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' }));
  const link = document.createElement('a'); link.href = url; link.download = filename; link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function ImportValidationResult({ report }: { report: ImportValidation }) {
  return <section className="form-section" aria-live="polite">
    <div className={report.valid ? 'success-banner' : 'notice'}>{report.valid ? <CheckCircle2 size={18} /> : <ShieldAlert size={18} />}<div><strong>{report.valid ? 'Inventory structure accepted' : `${report.error_count} input ${report.error_count === 1 ? 'issue' : 'issues'} to resolve`}</strong><p>{report.valid ? 'The current draft can be imported. Nothing has been saved yet.' : 'Correct the listed fields, then validate again.'}</p></div></div>
    {report.summary && <Values value={{ resources: report.summary.resources, principals: report.summary.principals, relationships: report.summary.relationships, recorded_gaps: report.summary.gaps }} />}
    {report.errors.length > 0 && <div className="table-scroll"><table><thead><tr><th>Field</th><th>What to correct</th></tr></thead><tbody>{report.errors.map((error, index) => <tr key={`${error.path}-${index}`}><td className="mono break-word">{error.path || 'Input'}</td><td>{error.message}</td></tr>)}</tbody></table></div>}
    {report.error_count > report.errors.length && <p className="muted small">Showing {report.errors.length} of {report.error_count} issues. Correct these and validate again to see remaining issues.</p>}
    <p className="muted small">{report.scope}</p>
  </section>;
}

export default function ImportDialog({ onClose, onCreated }: { onClose: () => void; onCreated: (snapshot: Snapshot) => Promise<void> }) {
  const [draft, dispatch] = useReducer(inventoryImportReducer, initialImportDraft);
  const [busy, setBusy] = useState(false), [reading, setReading] = useState(false);
  const [schema, setSchema] = useState<Record<string, unknown>>(), [schemaError, setSchemaError] = useState('');
  const file = useRef<HTMLInputElement>(null), request = useRef<AbortController>(), fileGeneration = useRef(0);
  useEffect(() => {
    const controller = new AbortController();
    void api<{ version: number; input_schemas: Record<string, unknown> }>('/capabilities', { signal: controller.signal }).then(value => {
      const actual = value.input_schemas?.InventoryPayload;
      if (value.version !== 1 || !actual || typeof actual !== 'object' || Array.isArray(actual) || (actual as Record<string, unknown>).type !== 'object') throw new Error('The inventory schema is unavailable from this server.');
      if (!controller.signal.aborted) setSchema(actual as Record<string, unknown>);
    }).catch(error => { if (!controller.signal.aborted) setSchemaError((error as Error).message); });
    return () => { controller.abort(); request.current?.abort(); ++fileGeneration.current; };
  }, []);
  function edit(value: { name?: string; source?: string }) { request.current?.abort(); dispatch({ type: 'edit', ...value }); }
  async function readFile(selected?: File) {
    if (!selected) return;
    const generation = ++fileGeneration.current, revision = draft.revision + 1;
    edit({});
    if (selected.size > 20 * 1024 * 1024) { dispatch({ type: 'error', revision, message: 'Select a JSON export smaller than 20 MB.' }); return; }
    setReading(true);
    try {
      const source = await selected.text();
      if (generation === fileGeneration.current) dispatch({ type: 'edit', source, ...(!draft.name.trim() ? { name: selected.name.replace(/\.json$/i, '') } : {}) });
    } catch { if (generation === fileGeneration.current) dispatch({ type: 'error', revision, message: 'The file could not be read.' }); }
    finally { if (generation === fileGeneration.current) setReading(false); }
  }
  async function validate() {
    const revision = draft.revision;
    request.current?.abort();
    const controller = new AbortController(); request.current = controller;
    dispatch({ type: 'checking', revision });
    try {
      const body = parseInventoryImport(draft.name, draft.source);
      const report = checkedImportValidation(await api<unknown>('/inventories/validate', { method: 'POST', body: JSON.stringify(body), signal: controller.signal }));
      if (!controller.signal.aborted) dispatch({ type: 'checked', revision, report });
    } catch (error) { if (!controller.signal.aborted) dispatch({ type: 'error', revision, message: (error as Error).message }); }
  }
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!canImportDraft(draft) || busy || reading) return;
    setBusy(true);
    try { await onCreated(await send<Snapshot>('/inventories/import', 'POST', parseInventoryImport(draft.name, draft.source))); }
    catch (error) { dispatch({ type: 'error', revision: draft.revision, message: (error as Error).message }); }
    finally { setBusy(false); }
  }
  return <Modal title="Import a cloud inventory" subtitle="Check your exported configuration before saving it to this local workspace." onClose={onClose} wide><form onSubmit={submit} className="modal-body">
    <p className="muted small">Use an inventory JSON object or an exported snapshot containing a payload field. Download the current input schema to see required fields and accepted values. Validation checks structure and supported input constraints; it does not establish factual completeness, provider behavior, or a successful restore.</p>
    <button type="button" className="button small-button" disabled={!schema} onClick={() => downloadJson(schema, 'cloudsentinel-inventory-schema.json')}><Download size={15} />Download inventory schema</button>
    {schemaError && <p className="inline-warning">Schema download unavailable: {schemaError}</p>}
    <ErrorBanner message={draft.error} />
    <Field label="Snapshot name"><input required value={draft.name} maxLength={160} disabled={busy || reading} onChange={event => edit({ name: event.target.value })} placeholder="A descriptive name for this collection" /></Field>
    <input type="file" className="sr-only" ref={file} accept=".json,application/json" disabled={busy || reading} aria-label="Choose an inventory export file" onChange={event => { void readFile(event.target.files?.[0]); event.target.value = ''; }} />
    <button type="button" className="upload-zone" disabled={busy || reading} onClick={() => file.current?.click()}><FileJson size={28} /><strong>{reading ? 'Reading your file' : 'Choose an inventory export'}</strong><span>JSON · up to 20 MB</span></button>
    <Field label="Inventory JSON" hint="Edits to the name or JSON require a fresh validation before import."><textarea className="code-input" value={draft.source} required rows={12} disabled={busy || reading} onChange={event => edit({ source: event.target.value })} spellCheck={false} placeholder="Paste your inventory JSON or choose a file above." /></Field>
    {draft.validation && <ImportValidationResult report={draft.validation.report} />}
    {!draft.validation && !draft.validating && <p className="muted small">Validate the current draft to see its record counts and any input issues. Validation does not save an inventory.</p>}
    <div className="modal-actions sticky-actions"><button type="button" className="button" onClick={onClose}>Cancel</button><button type="button" className="button" disabled={busy || reading || draft.validating || !draft.source.trim()} onClick={() => void validate()}>{draft.validating ? <Spinner text="Validating inventory" /> : <><CheckCircle2 size={16} />Validate inventory</>}</button><button className="button primary" disabled={busy || reading || !canImportDraft(draft)}>{busy ? <Spinner text="Importing inventory" /> : <><Upload size={16} />Import inventory</>}</button></div>
  </form></Modal>;
}
