import { useState, type FormEvent } from 'react';
import { AlertTriangle, Plus } from 'lucide-react';
import { send } from './api';
import { useCollectionPage, PageControls } from './pagination';
import { Badge, DataTable, date, Empty, ErrorBanner, Field, Modal, PageHeading, Panel, short, Spinner, label } from './components';
import type { IncidentRow } from './types';

export const INCIDENT_STATUSES = ['open', 'investigating', 'contained', 'resolved'] as const;
export function incidentReportRequest(kind: string, severity: string, title: string, message: string) {
  if (!title.trim()) throw new Error('Enter a title for the incident.');
  if (!severity) throw new Error('Choose a severity for the incident.');
  return { kind: kind.trim() || 'manual', severity, title: title.trim(), message: message.trim() };
}
export function incidentStatusRequest(status: string) {
  if (!(INCIDENT_STATUSES as readonly string[]).includes(status)) throw new Error(`Unknown incident status: ${status}`);
  return { status };
}
export function incidentEvidenceRequest(kind: string, reference: string, note: string) {
  if (!kind) throw new Error('Choose the kind of evidence to attach.');
  if (kind !== 'note' && !reference.trim()) throw new Error('Enter the id of the evidence record to attach.');
  return { kind, reference: reference.trim(), note: note.trim() };
}
export function incidentRecoveryDecisionRequest(alternativeId: string, rationale: string, source: string) {
  if (!alternativeId.trim()) throw new Error('Choose the recovery alternative this decision records.');
  if (!rationale.trim()) throw new Error('Record the rationale for this recovery decision.');
  return { alternative_id: alternativeId.trim(), rationale: rationale.trim(), source };
}

const EVIDENCE_KINDS = ['telemetry', 'sbom_scan', 'analysis', 'inventory', 'data_source', 'note'] as const;

export default function Incidents({ readOnly = false }: { readOnly?: boolean }) {
  const [query, setQuery] = useState('');
  const [status, setStatus] = useState('');
  const path = `/incidents${status ? `?status=${encodeURIComponent(status)}` : ''}`;
  const page = useCollectionPage<IncidentRow>(path, query);
  const [busy, setBusy] = useState(''), [error, setError] = useState(''), [notice, setNotice] = useState('');
  const [reporting, setReporting] = useState(false);
  const [kind, setKind] = useState('manual'), [severity, setSeverity] = useState('medium'), [title, setTitle] = useState(''), [message, setMessage] = useState('');
  const [attaching, setAttaching] = useState<IncidentRow | null>(null);
  const [evidenceKind, setEvidenceKind] = useState<string>('telemetry'), [reference, setReference] = useState(''), [evidenceNote, setEvidenceNote] = useState('');
  const [deciding, setDeciding] = useState<IncidentRow | null>(null);
  const [alternativeId, setAlternativeId] = useState(''), [rationale, setRationale] = useState(''), [decisionSource, setDecisionSource] = useState('analysis');
  async function report(e: FormEvent) {
    e.preventDefault();
    setBusy('report'); setError(''); setNotice('');
    try {
      await send('/incidents', 'POST', incidentReportRequest(kind, severity, title, message));
      setNotice('Incident reported.');
      setReporting(false); setTitle(''); setMessage('');
      page.refresh();
    } catch (err) { setError((err as Error).message); } finally { setBusy(''); }
  }
  async function changeStatus(incident: IncidentRow, next: string) {
    setBusy(`status:${incident.id}`); setError(''); setNotice('');
    try {
      await send(`/incidents/${encodeURIComponent(incident.id)}/status`, 'POST', incidentStatusRequest(next));
      setNotice(`Incident moved to ${label(next)}.`);
      page.refresh();
    } catch (err) { setError((err as Error).message); } finally { setBusy(''); }
  }
  async function attach(e: FormEvent) {
    e.preventDefault();
    if (!attaching) return;
    setBusy(`evidence:${attaching.id}`); setError(''); setNotice('');
    try {
      await send(`/incidents/${encodeURIComponent(attaching.id)}/evidence`, 'POST', incidentEvidenceRequest(evidenceKind, reference, evidenceNote));
      setNotice('Evidence attached to the incident.');
      setAttaching(null); setReference(''); setEvidenceNote('');
      page.refresh();
    } catch (err) { setError((err as Error).message); } finally { setBusy(''); }
  }
  async function decide(e: FormEvent) {
    e.preventDefault();
    if (!deciding) return;
    setBusy(`decision:${deciding.id}`); setError(''); setNotice('');
    try {
      await send(`/incidents/${encodeURIComponent(deciding.id)}/recovery-decision`, 'POST', incidentRecoveryDecisionRequest(alternativeId, rationale, decisionSource));
      setNotice('Recovery decision recorded on the incident.');
      setDeciding(null); setAlternativeId(''); setRationale('');
      page.refresh();
    } catch (err) { setError((err as Error).message); } finally { setBusy(''); }
  }
  const decision = (incident: IncidentRow) => (incident.details?.recovery_decision ?? null) as { alternative_id?: string; source?: string; selection_status?: string; rationale?: string } | null;
  const evidenceLinks = (incident: IncidentRow) => (Array.isArray(incident.details?.evidence_links) ? incident.details.evidence_links : []) as { kind?: string; reference?: string; note?: string }[];
  return <>
    <PageHeading title="Incidents" action={<button className="button primary" onClick={() => setReporting(true)} disabled={readOnly}><Plus size={16} />Report incident</button>} />
    <ErrorBanner message={error || page.error} />
    {notice && <div className="success-banner" role="status"><span>{notice}</span></div>}
    <Panel>
      <div className="panel-padding"><div className="table-toolbar">
        <div className="search-field"><input aria-label="Search incidents" placeholder="Search title, kind, or id" maxLength={200} value={query} onChange={e => setQuery(e.target.value)} /></div>
        <label className="inline-select"><span>Status</span><select aria-label="Filter status" value={status} onChange={e => setStatus(e.target.value)}><option value="">All statuses</option>{INCIDENT_STATUSES.map(s => <option key={s} value={s}>{label(s)}</option>)}</select></label>
      </div></div>
      {page.loading ? <div className="panel-padding"><Spinner text="Loading incidents" /></div> : !page.items.length && !query && !status ? <Empty title="No incidents recorded" description="Report an incident, or link a vulnerability finding to one. Scan failures are also recorded here automatically." icon={<AlertTriangle size={28} />} action={<button className="button primary" onClick={() => setReporting(true)} disabled={readOnly}><Plus size={16} />Report your first incident</button>} /> : !page.items.length ? <Empty title="No matching incidents" description="Try a different search or status filter." /> : <DataTable<IncidentRow> columns={[
        { key: 'title', header: 'Incident', render: i => <><strong>{i.title}</strong><small>{label(i.kind)} · {i.severity}</small>{i.finding_id && <small className="mono">Finding {short(i.finding_id, 12)}</small>}</>, sortValue: i => i.title },
        { key: 'status', header: 'Status', render: i => <span className="row-actions"><Badge value={i.status} /><select aria-label={`Change status for ${i.title}`} value={i.status} disabled={readOnly || busy === `status:${i.id}`} onChange={e => void changeStatus(i, e.target.value)}>{INCIDENT_STATUSES.map(s => <option key={s} value={s}>{label(s)}</option>)}</select></span> },
        { key: 'decision', header: 'Recovery decision', render: i => { const d = decision(i); return d ? <><strong className="mono">{short(d.alternative_id ?? '', 32)}</strong><small>{d.source} · {d.selection_status ?? ''}</small></> : '—'; } },
        { key: 'evidence', header: 'Evidence', render: i => evidenceLinks(i).length ? `${evidenceLinks(i).length} attached` : '—' },
        { key: 'created', header: 'Reported', render: i => date(i.created_at), sortValue: i => i.created_at },
        { key: 'actions', header: 'Actions', render: i => <span className="row-actions" onClick={e => e.stopPropagation()}>
          <button className="button small-button" disabled={readOnly} onClick={() => { setAttaching(i); setEvidenceKind('telemetry'); setReference(''); setEvidenceNote(''); }}>Attach evidence</button>
          <button className="button small-button" disabled={readOnly} onClick={() => { setDeciding(i); setAlternativeId(decision(i)?.alternative_id ?? ''); setRationale(decision(i)?.rationale ?? ''); setDecisionSource(decision(i)?.source ?? 'analysis'); }}>Recovery decision</button>
        </span> },
      ]} rows={page.items} emptyTitle="No incidents recorded" emptyDescription="Report an incident, or link a vulnerability finding to one." />}
      <PageControls page={page} />
    </Panel>
    {reporting && <Modal title="Report an incident" subtitle="A titled, triaged event. Scan failures are recorded here automatically; use this for operator reports." onClose={() => setReporting(false)}>
      <form onSubmit={report} className="modal-body"><ErrorBanner message={error} />
        <Field label="Kind"><input value={kind} maxLength={32} onChange={e => setKind(e.target.value)} /></Field>
        <Field label="Severity"><select value={severity} onChange={e => setSeverity(e.target.value)}>{['low', 'medium', 'high', 'critical'].map(s => <option key={s} value={s}>{s}</option>)}</select></Field>
        <Field label="Title"><input required value={title} maxLength={500} onChange={e => setTitle(e.target.value)} placeholder="What happened." /></Field>
        <Field label="Message"><textarea rows={3} value={message} onChange={e => setMessage(e.target.value)} placeholder="What is known so far." /></Field>
        <div className="modal-actions"><button type="button" className="button" onClick={() => setReporting(false)}>Cancel</button><button className="button primary" disabled={busy === 'report'}>{busy === 'report' ? <Spinner text="Reporting" /> : 'Report incident'}</button></div>
      </form>
    </Modal>}
    {attaching && <Modal title={`Attach evidence · ${attaching.title}`} subtitle="The referenced record must already exist — a reference is verified, never a free-text claim." onClose={() => setAttaching(null)}>
      <form onSubmit={attach} className="modal-body"><ErrorBanner message={error} />
        <Field label="Evidence kind"><select value={evidenceKind} onChange={e => setEvidenceKind(e.target.value)}>{EVIDENCE_KINDS.map(k => <option key={k} value={k}>{label(k)}</option>)}</select></Field>
        {evidenceKind !== 'note' && <Field label="Record id" hint="The id of the existing telemetry event, SBOM scan, analysis, inventory, or data source."><input required value={reference} maxLength={1024} onChange={e => setReference(e.target.value)} placeholder="Record id" /></Field>}
        <Field label="Note"><textarea rows={3} value={evidenceNote} onChange={e => setEvidenceNote(e.target.value)} placeholder="Why this record matters for the investigation." /></Field>
        <div className="modal-actions"><button type="button" className="button" onClick={() => setAttaching(null)}>Cancel</button><button className="button primary" disabled={busy === `evidence:${attaching.id}`}>{busy === `evidence:${attaching.id}` ? <Spinner text="Attaching" /> : 'Attach evidence'}</button></div>
      </form>
    </Modal>}
    {deciding && <Modal title={`Recovery decision · ${deciding.title}`} subtitle="The alternative must already be selected on the Recovery Selection page — an incident cannot invent or approve one." onClose={() => setDeciding(null)}>
      <form onSubmit={decide} className="modal-body"><ErrorBanner message={error} />
        <Field label="Source"><select value={decisionSource} onChange={e => setDecisionSource(e.target.value)}><option value="analysis">Analysis plan</option><option value="lab">Lab selection pair</option></select></Field>
        <Field label="Recovery alternative" hint="Analysis: the plan's backup id. Lab: release@point."><input required value={alternativeId} maxLength={500} onChange={e => setAlternativeId(e.target.value)} placeholder={decisionSource === 'lab' ? '1.0@point-a' : 'backup id'} /></Field>
        <Field label="Rationale"><textarea required rows={3} value={rationale} onChange={e => setRationale(e.target.value)} placeholder="Why this alternative was chosen for this incident." /></Field>
        <div className="modal-actions"><button type="button" className="button" onClick={() => setDeciding(null)}>Cancel</button><button className="button primary" disabled={busy === `decision:${deciding.id}`}>{busy === `decision:${deciding.id}` ? <Spinner text="Recording" /> : 'Record decision'}</button></div>
      </form>
    </Modal>}
  </>;
}
