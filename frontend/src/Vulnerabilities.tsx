import { useEffect, useState, type FormEvent } from 'react';
import { Bug, RefreshCw } from 'lucide-react';
import { api, send } from './api';
import { useCollectionPage, PageControls } from './pagination';
import { Badge, DataTable, date, Empty, ErrorBanner, Field, Modal, PageHeading, Panel, short, Spinner } from './components';
import type { SbomFinding, SbomScan, VulnerabilityRow } from './types';

export function vulnerabilityReviewRequest(note: string) {
  return { note: note.trim() };
}
export function vulnerabilityIncidentRequest(title: string, severity: string, message: string) {
  if (!severity) throw new Error('Choose a severity for the incident.');
  return { title: title.trim(), severity, message: message.trim() };
}

type ScanComparison = {
  status: 'waiting' | 'complete' | 'unknown';
  rows: { finding: SbomFinding; observation: string }[];
};

export function compareRescan(before: SbomScan, after: SbomScan): ScanComparison {
  if (after.status === 'queued' || after.status === 'running') return { status: 'waiting', rows: [] };
  if (before.target !== after.target || [before, after].some(scan =>
    scan.status !== 'completed' || scan.advisory_stale || !scan.advisory_fetched_at ||
    !Array.isArray(scan.findings) || scan.findings.length !== scan.finding_count)) {
    return { status: 'unknown', rows: [] };
  }
  const index = (scan: SbomScan) => new Map(scan.findings?.map(finding => [
    JSON.stringify([finding.advisory_id, finding.component_name, finding.component_version]), finding,
  ]));
  const original = index(before), current = index(after);
  const keys = [...new Set([...original.keys(), ...current.keys()])].sort();
  const rows = keys.flatMap(key => {
    const previous = original.get(key), latest = current.get(key);
    if (latest) return [{ finding: latest, observation: previous ? 'Still observed' : 'New observation' }];
    return previous ? [{ finding: previous, observation: 'Not observed in rescan' }] : [];
  });
  return { status: 'complete', rows };
}

export default function Vulnerabilities({ readOnly = false, onOpenIncidents }: { readOnly?: boolean; onOpenIncidents?: () => void }) {
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState('');
  const [reviewed, setReviewed] = useState('');
  const path = `/vulnerabilities${severity ? `?severity=${encodeURIComponent(severity.toLowerCase())}` : ''}${reviewed ? `${severity ? '&' : '?'}reviewed=${reviewed}` : ''}`;
  const page = useCollectionPage<VulnerabilityRow>(path, query);
  const [busy, setBusy] = useState(''), [error, setError] = useState(''), [notice, setNotice] = useState('');
  const [rescanIds, setRescanIds] = useState<{ before: string; after: string } | null>(null);
  const [comparison, setComparison] = useState<ScanComparison | null>(null);
  const [reviewing, setReviewing] = useState<VulnerabilityRow | null>(null);
  const [note, setNote] = useState('');
  const [linking, setLinking] = useState<VulnerabilityRow | null>(null);
  const [title, setTitle] = useState(''), [linkSeverity, setLinkSeverity] = useState('medium'), [message, setMessage] = useState('');
  useEffect(() => {
    if (!rescanIds) return;
    const { before, after } = rescanIds;
    const controller = new AbortController();
    let timer: number | undefined;
    const read = (id: string) => api<SbomScan>(`/sbom-scans/${encodeURIComponent(id)}`, { signal: controller.signal });
    async function pollRescan() {
      try {
        const current = await read(after);
        if (controller.signal.aborted) return;
        if (current.status === 'queued' || current.status === 'running') {
          timer = window.setTimeout(() => void pollRescan(), 1000);
          return;
        }
        const original = await read(before);
        if (controller.signal.aborted) return;
        setComparison(compareRescan(original, current));
        page.refresh();
      } catch (err) {
        if (!controller.signal.aborted) {
          setError((err as Error).message);
          setComparison({ status: 'unknown', rows: [] });
        }
      }
    }
    void pollRescan();
    return () => {
      controller.abort();
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [rescanIds, page.refresh]);

  async function rescan(finding: VulnerabilityRow) {
    setBusy(`rescan:${finding.id}`); setError(''); setNotice('');
    try {
      const scan = await send<{ id: string; target: string }>(`/sbom-scans/${encodeURIComponent(finding.scan_id)}/rescan`, 'POST');
      setNotice(`Rescan queued: ${short(scan.id, 12)}`);
      setComparison({ status: 'waiting', rows: [] });
      setRescanIds({ before: finding.scan_id, after: scan.id });
      page.refresh();
    } catch (e) { setError((e as Error).message); } finally { setBusy(''); }
  }
  async function review(e: FormEvent) {
    e.preventDefault();
    if (!reviewing) return;
    setBusy(`review:${reviewing.id}`); setError(''); setNotice('');
    try {
      await send(`/vulnerabilities/${encodeURIComponent(reviewing.id)}/review`, 'POST', vulnerabilityReviewRequest(note));
      setNotice(`${reviewing.advisory_id} marked reviewed.`);
      setReviewing(null); setNote('');
      page.refresh();
    } catch (err) { setError((err as Error).message); } finally { setBusy(''); }
  }
  async function linkIncident(e: FormEvent) {
    e.preventDefault();
    if (!linking) return;
    setBusy(`link:${linking.id}`); setError(''); setNotice('');
    try {
      const incident = await send<{ id: string }>(`/vulnerabilities/${encodeURIComponent(linking.id)}/incidents`, 'POST',
        vulnerabilityIncidentRequest(title, linkSeverity, message));
      setNotice(`Incident ${short(incident.id, 12)} created from ${linking.advisory_id}.`);
      setLinking(null); setTitle(''); setMessage('');
      page.refresh();
    } catch (err) { setError((err as Error).message); } finally { setBusy(''); }
  }
  return <>
    <PageHeading title="Vulnerabilities" />
    <ErrorBanner message={error || page.error} />
    {notice && <div className="success-banner" role="status"><span>{notice}</span></div>}
    <Panel title="Findings" subtitle={`${page.items.length} on this page`}>
      <div className="panel-padding"><div className="table-toolbar">
        <div className="search-field"><input aria-label="Search findings" placeholder="Search advisory, component, or version" maxLength={200} value={query} onChange={e => setQuery(e.target.value)} /></div>
        <label className="inline-select"><span>Severity</span><select aria-label="Filter severity" value={severity} onChange={e => setSeverity(e.target.value)}><option value="">All severities</option>{['Critical', 'High', 'Medium', 'Low', 'Negligible', 'Unknown'].map(s => <option key={s} value={s}>{s}</option>)}</select></label>
        <label className="inline-select"><span>Review</span><select aria-label="Filter review state" value={reviewed} onChange={e => setReviewed(e.target.value)}><option value="">All findings</option><option value="true">Reviewed</option><option value="false">Unreviewed</option></select></label>
      </div></div>
      {page.loading ? <div className="panel-padding"><Spinner text="Loading findings" /></div> : !page.items.length && !query && !severity && !reviewed ? <Empty title="No vulnerability findings recorded" description="Run an SBOM scan with advisory lookup to record findings. A scan with unavailable advisory data is not reported as clean." icon={<Bug size={28} />} /> : !page.items.length ? <Empty title="No matching findings" description="Try a different search or filter." /> : <DataTable<VulnerabilityRow> columns={[
        { key: 'advisory', header: 'Advisory', render: f => <strong>{f.advisory_id}</strong>, sortValue: f => f.advisory_id },
        { key: 'scan', header: 'Scan', render: f => <><span className="mono" title={f.scan_id}>{short(f.scan_id, 12)}</span><small className="mono" title={f.scan_target ?? ''}>{short(f.scan_target ?? '', 36)}</small><small>{f.scan_status ?? '—'}</small></> },
        { key: 'severity', header: 'Severity', render: f => <Badge value={f.severity} /> },
        { key: 'component', header: 'Component', render: f => <>{f.component_name} <small>{f.component_version}</small></> },
        { key: 'fixed', header: 'Reported fix', render: f => f.fixed_version ?? 'Unknown' },
        { key: 'review', header: 'Review', render: f => f.reviewed_at ? <><Badge value="reviewed" /><small>{date(f.reviewed_at)}</small></> : <Badge value="unreviewed" /> },
        { key: 'incidents', header: 'Incidents', render: f => f.incident_ids.length ? <button className="table-link" onClick={() => onOpenIncidents?.()}>{f.incident_ids.length} linked</button> : '—' },
        { key: 'actions', header: 'Actions', render: f => <span className="row-actions" onClick={e => e.stopPropagation()}>
          <button className="button small-button" disabled={readOnly || busy === `rescan:${f.id}`} onClick={() => void rescan(f)}>{busy === `rescan:${f.id}` ? <Spinner text="Queuing" /> : <><RefreshCw size={13} />Rescan</>}</button>
          <button className="button small-button" disabled={readOnly || busy === `review:${f.id}`} onClick={() => { setReviewing(f); setNote(f.review_note ?? ''); }}>{f.reviewed_at ? 'Re-review' : 'Mark reviewed'}</button>
          <button className="button small-button" disabled={readOnly || busy === `link:${f.id}`} onClick={() => { setLinking(f); setTitle(''); setLinkSeverity(f.severity.toLowerCase() === 'critical' || f.severity.toLowerCase() === 'high' ? f.severity.toLowerCase() : 'medium'); setMessage(''); }}>Link to incident</button>
        </span> },
      ]} rows={page.items} emptyTitle="No vulnerability findings recorded" emptyDescription="Run an SBOM scan with advisory lookup to record findings." />}
      <PageControls page={page} />
    </Panel>
    {comparison && <Panel title="Scan comparison">
      {comparison.status === 'waiting' && <div className="panel-padding"><Spinner text="Comparing after the rescan completes" /></div>}
      {comparison.status === 'unknown' && <p className="panel-padding" role="status">Comparison unavailable. Both scans need complete advisory evidence.</p>}
      {comparison.status === 'complete' && <DataTable columns={[
        { key: 'advisory', header: 'Advisory', render: row => row.finding.advisory_id },
        { key: 'component', header: 'Component', render: row => `${row.finding.component_name} ${row.finding.component_version}` },
        { key: 'observation', header: 'Observation', render: row => row.observation },
      ]} rows={comparison.rows.map((row, id) => ({ ...row, id: String(id) }))}
          emptyTitle="No advisory findings in either scan" emptyDescription="" />}
    </Panel>}
    {reviewing && <Modal title={`Review ${reviewing.advisory_id}`} subtitle={`${reviewing.component_name} ${reviewing.component_version} · ${reviewing.severity}`} onClose={() => setReviewing(null)}>
      <form onSubmit={review} className="modal-body"><ErrorBanner message={error} />
        <Field label="Review note" hint="Persisted with the reviewer and time. Re-reviewing replaces the note."><textarea rows={3} value={note} onChange={e => setNote(e.target.value)} placeholder="What was checked, and what happens next." /></Field>
        <div className="modal-actions"><button type="button" className="button" onClick={() => setReviewing(null)}>Cancel</button><button className="button primary" disabled={busy === `review:${reviewing.id}`}>{busy === `review:${reviewing.id}` ? <Spinner text="Saving" /> : 'Save review'}</button></div>
      </form>
    </Modal>}
    {linking && <Modal title={`Link ${linking.advisory_id} to an incident`} subtitle={`${linking.component_name} ${linking.component_version} · found by scan ${short(linking.scan_id, 12)}`} onClose={() => setLinking(null)}>
      <form onSubmit={linkIncident} className="modal-body"><ErrorBanner message={error} />
        <Field label="Incident title" hint="Leave blank to use the advisory and component as the title."><input value={title} maxLength={500} onChange={e => setTitle(e.target.value)} placeholder={`${linking.advisory_id} in ${linking.component_name} ${linking.component_version}`} /></Field>
        <Field label="Severity"><select value={linkSeverity} onChange={e => setLinkSeverity(e.target.value)}>{['low', 'medium', 'high', 'critical'].map(s => <option key={s} value={s}>{s}</option>)}</select></Field>
        <Field label="Message"><textarea rows={3} value={message} onChange={e => setMessage(e.target.value)} placeholder="What is known so far." /></Field>
        <div className="modal-actions"><button type="button" className="button" onClick={() => setLinking(null)}>Cancel</button><button className="button primary" disabled={busy === `link:${linking.id}`}>{busy === `link:${linking.id}` ? <Spinner text="Creating" /> : 'Create incident'}</button></div>
      </form>
    </Modal>}
  </>;
}
