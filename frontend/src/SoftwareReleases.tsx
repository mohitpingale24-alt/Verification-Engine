import { useEffect, useState, type FormEvent } from 'react';
import { Package, RefreshCw } from 'lucide-react';
import { api, send } from './api';
import { useCollectionPage, PageControls } from './pagination';
import { Badge, DataTable, date, Empty, ErrorBanner, Field, Modal, PageHeading, Panel, short, Spinner } from './components';
import type { LabReleaseRow, ReleaseRebuildRow } from './types';

export function releaseRejectRequest(reason: string) {
  if (!reason.trim()) throw new Error('Enter a reason for rejecting the rebuilt artifact.');
  return { reason: reason.trim() };
}

function ReleaseRebuilds({ version }: { version: string }) {
  const page = useCollectionPage<ReleaseRebuildRow>(`/lab/releases/${encodeURIComponent(version)}/rebuilds`);
  if (page.loading) return <div className="panel-padding"><Spinner text="Loading rebuilds" /></div>;
  if (page.error) return <div className="panel-padding"><ErrorBanner message={page.error} onRetry={page.refresh} /></div>;
  if (!page.items.length) return <p className="muted small">No rebuilds recorded for this release.</p>;
  return <>
    <DataTable<ReleaseRebuildRow> columns={[
      { key: 'created', header: 'Started', render: r => date(r.created_at), sortValue: r => r.created_at },
      { key: 'status', header: 'Status', render: r => <Badge value={r.status} /> },
      { key: 'approved', header: 'Approval', render: r => r.approved ? <Badge value="approved" /> : (r.detail as Record<string, unknown>)?.rejected ? <Badge value="rejected" /> : '—' },
      { key: 'artifact', header: 'Artifact digest', render: r => r.artifact_digest ? <span className="mono" title={r.artifact_digest}>{short(r.artifact_digest, 18)}</span> : '—' },
      { key: 'scan', header: 'SBOM scan', render: r => r.sbom_scan_id ? <span className="mono">{short(r.sbom_scan_id, 18)}</span> : '—' },
      { key: 'error', header: 'Error', render: r => r.error ? <span title={r.error}>{short(r.error, 60)}</span> : '—' },
    ]} rows={page.items} emptyTitle="No rebuilds recorded" emptyDescription="Queue a rebuild to record the first attempt." />
    <PageControls page={page} />
  </>;
}

export default function SoftwareReleases({ readOnly = false }: { readOnly?: boolean }) {
  const [software, setSoftware] = useState<{ releases: LabReleaseRow[]; manifest_sha256: string; advisory_status: string }>();
  const [loading, setLoading] = useState(true), [error, setError] = useState('');
  const [selected, setSelected] = useState('');
  const [busy, setBusy] = useState(''), [notice, setNotice] = useState('');
  const [rejecting, setRejecting] = useState<LabReleaseRow | null>(null);
  const [reason, setReason] = useState('');
  const load = async () => {
    setLoading(true); setError('');
    try { setSoftware(await api<{ releases: LabReleaseRow[]; manifest_sha256: string; advisory_status: string }>('/lab/releases')); }
    catch (e) { setError((e as Error).message); }
    finally { setLoading(false); }
  };
  useEffect(() => { void load(); }, []);
  const releases = (software?.releases ?? []).map(r => ({ ...r, id: r.version }));
  useEffect(() => { if (!releases.some(r => r.version === selected) && releases.length) setSelected(releases[0].version); }, [releases, selected]);
  async function rebuild(release: LabReleaseRow) {
    setBusy(`rebuild:${release.version}`); setError(''); setNotice('');
    try {
      await send(`/lab/releases/${encodeURIComponent(release.version)}/rebuild`, 'POST');
      setNotice(`Rebuild queued for ${release.version}. Where Docker is unavailable the attempt records "unsupported" — nothing is faked as succeeded.`);
      setSelected(release.version);
    } catch (e) { setError((e as Error).message); } finally { setBusy(''); }
  }
  async function approve(release: LabReleaseRow) {
    setBusy(`approve:${release.version}`); setError(''); setNotice('');
    try {
      await send(`/lab/releases/${encodeURIComponent(release.version)}/approve`, 'POST');
      setNotice(`Rebuilt artifact approved for ${release.version}. Approval is independent from the build and records the owner review of this exact artifact.`);
    } catch (e) { setError((e as Error).message); } finally { setBusy(''); }
  }
  async function reject(e: FormEvent) {
    e.preventDefault();
    if (!rejecting) return;
    setBusy(`reject:${rejecting.version}`); setError(''); setNotice('');
    try {
      await send(`/lab/releases/${encodeURIComponent(rejecting.version)}/reject`, 'POST', releaseRejectRequest(reason));
      setNotice(`Rebuilt artifact rejected for ${rejecting.version}. The rejection is recorded; a new rebuild is needed to replace it.`);
      setRejecting(null); setReason('');
    } catch (err) { setError((err as Error).message); } finally { setBusy(''); }
  }
  const current = releases.find(r => r.version === selected);
  return <>
    <PageHeading title="Software Releases" description="Approval never implies an artifact is vulnerability-free." />
    <ErrorBanner message={error} />
    {notice && <div className="success-banner" role="status"><span>{notice}</span></div>}
    {loading ? <div className="page-loading"><Spinner text="Loading releases" /></div> : !releases.length ? <Empty title="No releases recorded" description="Lab releases come from the packaged payments manifest. No release has been recorded yet." icon={<Package size={28} />} /> : <>
      <Panel title="Releases" subtitle={`Advisory coverage: ${software?.advisory_status ?? 'unknown'}`}>
        <DataTable columns={[
          { key: 'version', header: 'Version', render: r => <strong>{r.version}</strong> },
          { key: 'integrity', header: 'Artifact integrity', render: r => <Badge value={r.integrity} /> },
          { key: 'schemas', header: 'Approved schema', render: r => r.schemas.join(', ') },
          { key: 'findings', header: 'Advisory findings', render: r => String(r.advisory?.findings.length ?? 0) },
          { key: 'observed', header: 'Observed digest', render: r => <span className="mono" title={r.observed}>{short(r.observed, 18)}</span> },
          { key: 'actions', header: 'Actions', render: r => <span className="row-actions" onClick={e => e.stopPropagation()}>
            <button className="button small-button" disabled={readOnly || busy === `rebuild:${r.version}`} onClick={() => void rebuild(r)}>{busy === `rebuild:${r.version}` ? <Spinner text="Queuing" /> : <><RefreshCw size={13} />Rebuild &amp; rescan</>}</button>
            <button className="button small-button" disabled={readOnly || busy === `approve:${r.version}`} onClick={() => void approve(r)}>{busy === `approve:${r.version}` ? <Spinner text="Approving" /> : 'Approve'}</button>
            <button className="button small-button danger-quiet" disabled={readOnly || busy === `reject:${r.version}`} onClick={() => { setRejecting(r); setReason(''); }}>Reject</button>
          </span> },
        ]} rows={releases} onRowClick={r => setSelected(r.version)} emptyTitle="No releases recorded" emptyDescription="Lab releases come from the packaged payments manifest." />
        <div className="panel-padding"><small className="break-word">Manifest SHA-256 {software?.manifest_sha256}</small></div>
      </Panel>
      {current && <Panel title={`Rebuilds · ${current.version}`} subtitle="Latest rebuild first. Approval is set only by the explicit approve action, never by the build itself.">
        <div className="panel-padding"><p className="muted small">Expected digest {current.expected ?? 'unknown'} · Observed {current.observed} · Imports {current.imports.join(', ') || 'none recorded'}</p></div>
        <ReleaseRebuilds key={current.version} version={current.version} />
      </Panel>}
    </>}
    {rejecting && <Modal title={`Reject rebuilt artifact ${rejecting.version}?`} subtitle="Rejection is recorded with reviewer, time and reason. A rejected artifact cannot be approved afterwards; run a new rebuild to replace it." onClose={() => setRejecting(null)}>
      <form onSubmit={reject} className="modal-body"><ErrorBanner message={error} />
        <Field label="Reason for rejection" hint="Recorded in the rebuild row and the audit trail."><textarea rows={3} value={reason} onChange={e => setReason(e.target.value)} placeholder="For example: advisory findings unresolved in this artifact." /></Field>
        <div className="modal-actions"><button type="button" className="button" onClick={() => setRejecting(null)}>Cancel</button><button className="button danger" disabled={busy === `reject:${rejecting.version}`}>{busy === `reject:${rejecting.version}` ? <Spinner text="Rejecting" /> : 'Reject artifact'}</button></div>
      </form>
    </Modal>}
  </>;
}
