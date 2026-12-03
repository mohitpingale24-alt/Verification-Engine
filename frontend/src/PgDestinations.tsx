import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Plus, ShieldAlert } from 'lucide-react';
import { api, send } from './api';
import { DataTable, date, EmptyState, ErrorBanner, Field, Modal, Panel, Spinner, StatusBadge, Toolbar, label } from './components';
import { safeShort, safeText } from './DataSources';
import type { PgDestination, PgDestinationAudit } from './types';

export const PG_DESTINATION_POLICY = 'Only listed destinations are authorized; unlisted destinations are rejected.';
export const PG_DESTINATION_OWNER_NOTE = 'Only the workspace owner can approve or revoke PostgreSQL destinations.';

/** Compact destination list. Pure render of fetched rows; the panel owns fetching. */
export function PgDestinationTable({ destinations, isOwner, onAudit, onRevoke }: {
  destinations: PgDestination[]; isOwner: boolean;
  onAudit: (destination: PgDestination) => void;
  onRevoke: (destination: PgDestination) => void;
}) {
  const [filter, setFilter] = useState('');
  const needle = filter.trim().toLowerCase();
  const rows = needle
    ? destinations.filter(d => `${d.host}:${d.port} ${d.kind} ${d.label ?? ''}`.toLowerCase().includes(needle))
    : destinations;
  return <>
    <div className="panel-padding"><Toolbar search={{ value: filter, onChange: setFilter, placeholder: 'Filter by host, port, kind, or label' }} searchLabel="Filter destinations" resultCount={`${rows.length} of ${destinations.length} shown`} /></div>
    {!rows.length
      ? <EmptyState title={destinations.length ? 'No destinations match this filter' : 'No PostgreSQL destinations approved'} description={destinations.length ? 'Try a different filter.' : 'Approve a destination below to authorize a PostgreSQL host and port.'} />
      : <DataTable<PgDestination> columns={[
        { key: 'host', header: 'Destination', render: d => <><span className="mono">{safeText(d.host)}:{d.port}</span>{d.label ? <small>{d.label}</small> : null}</>, sortValue: d => `${safeText(d.host)}:${d.port}` },
        { key: 'kind', header: 'Kind', render: d => safeText(d.kind), sortValue: d => safeText(d.kind, '') },
        { key: 'addresses', header: 'Resolved addresses', render: d => Array.isArray(d.resolved_addresses) && d.resolved_addresses.length ? <span className="mono" title={d.resolved_addresses.join(', ')}>{safeShort(d.resolved_addresses.join(', '), 42)}</span> : '—', sortValue: d => d.resolved_address_count ?? 0 },
        { key: 'status', header: 'Status', render: d => d.revoked_at ? <StatusBadge value="denied" label="Revoked" /> : <StatusBadge value="allowed" label="Active" /> },
        { key: 'approved', header: 'Approved', render: d => date(d.approved_at), sortValue: d => d.approved_at ?? '' },
        { key: 'actions', header: 'Actions', render: d => <span className="row-actions" onClick={e => e.stopPropagation()}>
          {isOwner && <button className="button small-button" onClick={() => onAudit(d)}>Audit</button>}
          {isOwner && !d.revoked_at && <button className="button small-button danger-quiet" onClick={() => onRevoke(d)}>Revoke</button>}
        </span> },
      ]} rows={rows} emptyTitle="No PostgreSQL destinations approved" emptyDescription="Approve a destination below to authorize a PostgreSQL host and port." />}
  </>;
}

/** Approve form. Host/port/label/notes only — the server derives kind from DNS. */
export function ApproveDestinationForm({ busy, onApprove }: { busy: boolean; onApprove: (values: { host: string; port: number; label?: string; notes?: string }) => Promise<void> }) {
  const [host, setHost] = useState(''), [port, setPort] = useState('5432');
  const [labelValue, setLabelValue] = useState(''), [notes, setNotes] = useState('');
  const [error, setError] = useState('');
  async function submit(e: FormEvent) {
    e.preventDefault(); setError('');
    const trimmedHost = host.trim();
    if (!trimmedHost) { setError('Enter a host for this destination.'); return; }
    if (trimmedHost.length > 253) { setError('Host must be 253 characters or fewer.'); return; }
    const parsedPort = Number(port);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) { setError('Port must be a whole number between 1 and 65535.'); return; }
    if (labelValue.length > 160) { setError('Label must be 160 characters or fewer.'); return; }
    if (notes.length > 1000) { setError('Notes must be 1000 characters or fewer.'); return; }
    await onApprove({ host: trimmedHost, port: parsedPort, ...(labelValue.trim() ? { label: labelValue.trim() } : {}), ...(notes.trim() ? { notes: notes.trim() } : {}) });
  }
  return <form onSubmit={submit}><ErrorBanner message={error} />
    <div className="table-toolbar">
      <Field label="Host"><input value={host} required maxLength={253} placeholder="db.example.com or 10.0.0.4" onChange={e => setHost(e.target.value)} disabled={busy} aria-label="Host" /></Field>
      <Field label="Port"><input type="number" min={1} max={65535} value={port} required onChange={e => setPort(e.target.value)} disabled={busy} aria-label="Port" /></Field>
      <Field label="Label (optional)"><input value={labelValue} maxLength={160} placeholder="Primary warehouse" onChange={e => setLabelValue(e.target.value)} disabled={busy} aria-label="Label" /></Field>
      <button className="button primary" disabled={busy}>{busy ? <Spinner text="Approving" /> : <><Plus size={16} />Approve destination</>}</button>
    </div>
    <Field label="Notes (optional)"><input value={notes} maxLength={1000} placeholder="Why this destination is approved" onChange={e => setNotes(e.target.value)} disabled={busy} aria-label="Notes" /></Field>
  </form>;
}

export function RevokeDestinationDialog({ destination, busy, onClose, onConfirm }: {
  destination: PgDestination; busy: boolean; onClose: () => void; onConfirm: () => void;
}) {
  return <Modal title="Revoke this destination?" subtitle={`${destination.host}:${destination.port}${destination.label ? ` · ${destination.label}` : ''}`} onClose={onClose}>
    <div className="modal-body">
      <p>PostgreSQL sources using this destination will refuse test, sync, and connect until it is approved again. The destination stays listed as revoked, with its audit trail kept.</p>
      <div className="modal-actions">
        <button type="button" className="button" onClick={onClose}>Keep destination</button>
        <button type="button" className="button danger" onClick={onConfirm} disabled={busy}>{busy ? <Spinner text="Revoking" /> : 'Revoke destination'}</button>
      </div>
    </div>
  </Modal>;
}

export function PgDestinationAuditDialog({ destination, onClose }: { destination: PgDestination; onClose: () => void }) {
  const [audit, setAudit] = useState<PgDestinationAudit[]>([]);
  const [loading, setLoading] = useState(true), [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    api<{ items: PgDestinationAudit[] }>(`/pg-destinations/${destination.id}/audit`, { signal: controller.signal })
      .then(result => { if (!controller.signal.aborted) { setAudit(result.items); setLoading(false); } })
      .catch(e => { if (!controller.signal.aborted && (e as Error).name !== 'AbortError') { setError((e as Error).message); setLoading(false); } });
    return () => controller.abort();
  }, [destination.id]);
  return <Modal title="Destination audit" subtitle={`${destination.host}:${destination.port}${destination.label ? ` · ${destination.label}` : ''}`} onClose={onClose} wide>
    <div className="modal-body"><ErrorBanner message={error} />
      {loading ? <Spinner text="Loading audit history" /> : !audit.length
        ? <p className="muted small">No audit events recorded for this destination.</p>
        : <DataTable<PgDestinationAudit> columns={[
          { key: 'action', header: 'Action', render: a => label(safeText(a.action, 'unknown')), sortValue: a => safeText(a.action, '') },
          { key: 'actor', header: 'Actor', render: a => <span className="mono">{safeShort(a.actor ?? '', 18)}</span>, sortValue: a => a.actor ?? '' },
          { key: 'created', header: 'When', render: a => date(a.created_at), sortValue: a => a.created_at ?? '' },
          { key: 'detail', header: 'Detail', render: a => <span className="mono" title={JSON.stringify(a.detail ?? {})}>{safeShort(JSON.stringify(a.detail ?? {}), 80)}</span> },
        ]} rows={audit} emptyTitle="No audit events" emptyDescription="No audit events recorded for this destination." />}
    </div>
  </Modal>;
}

export default function PgDestinationsPanel() {
  const [destinations, setDestinations] = useState<PgDestination[]>([]);
  const [isOwner, setIsOwner] = useState(false);
  const [loading, setLoading] = useState(true), [error, setError] = useState('');
  const [approveBusy, setApproveBusy] = useState(false), [approveError, setApproveError] = useState('');
  const [revokeTarget, setRevokeTarget] = useState<PgDestination | null>(null);
  const [revoking, setRevoking] = useState(false);
  const [auditTarget, setAuditTarget] = useState<PgDestination | null>(null);
  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true); setError('');
    try { setDestinations((await api<{ items: PgDestination[] }>('/pg-destinations', { signal })).items); }
    catch (e) { if ((e as Error).name !== 'AbortError') setError((e as Error).message); }
    finally { setLoading(false); }
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    void api<{ can_manage_team: boolean }>('/team/access').then(a => setIsOwner(a.can_manage_team)).catch(() => undefined);
    return () => controller.abort();
  }, [load]);
  async function approve(values: { host: string; port: number; label?: string; notes?: string }) {
    setApproveBusy(true); setApproveError('');
    try { await send<PgDestination>('/pg-destinations', 'POST', values); await load(); }
    catch (e) { setApproveError((e as Error).message); }
    finally { setApproveBusy(false); }
  }
  async function revoke(destination: PgDestination) {
    setRevoking(true);
    try { await send(`/pg-destinations/${destination.id}/revoke`, 'POST'); setRevokeTarget(null); await load(); }
    catch (e) { setError((e as Error).message); }
    finally { setRevoking(false); }
  }
  return <Panel title="PostgreSQL destinations" subtitle={PG_DESTINATION_POLICY}>
    <div className="panel-padding"><ErrorBanner message={error} />
      {loading ? <Spinner text="Loading PostgreSQL destinations" /> : <>
        <PgDestinationTable destinations={destinations} isOwner={isOwner} onAudit={setAuditTarget} onRevoke={setRevokeTarget} />
        <div className="section-divider" />
        {isOwner
          ? <><ErrorBanner message={approveError} /><ApproveDestinationForm busy={approveBusy} onApprove={approve} /></>
          : <p className="muted small"><ShieldAlert size={14} /> {PG_DESTINATION_OWNER_NOTE}</p>}
      </>}
    </div>
    {revokeTarget && <RevokeDestinationDialog destination={revokeTarget} busy={revoking} onClose={() => setRevokeTarget(null)} onConfirm={() => void revoke(revokeTarget)} />}
    {auditTarget && <PgDestinationAuditDialog destination={auditTarget} onClose={() => setAuditTarget(null)} />}
  </Panel>;
}
