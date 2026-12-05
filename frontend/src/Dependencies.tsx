import { useState } from 'react';
import { Boxes, RefreshCw } from 'lucide-react';
import { send } from './api';
import { useCollectionPage, PageControls } from './pagination';
import { Badge, DataTable, Empty, ErrorBanner, PageHeading, Panel, short, Spinner, label } from './components';
import type { SbomComponentRow } from './types';

export default function Dependencies({ readOnly = false }: { readOnly?: boolean }) {
  const [query, setQuery] = useState('');
  const [ecosystem, setEcosystem] = useState('');
  const [staleOnly, setStaleOnly] = useState(false);
  const path = `/components${staleOnly ? '?stale=true' : ''}${ecosystem ? `${staleOnly ? '&' : '?'}ecosystem=${encodeURIComponent(ecosystem)}` : ''}`;
  const page = useCollectionPage<SbomComponentRow>(path, query);
  const [busy, setBusy] = useState(''), [error, setError] = useState(''), [notice, setNotice] = useState('');
  async function rederive(component: SbomComponentRow) {
    setBusy(`rederive:${component.scan_id}`); setError(''); setNotice('');
    try {
      const result = await send<{ scan_id: string; components: number; edges: number; skipped_advisories: string[] }>(`/sbom-scans/${encodeURIComponent(component.scan_id)}/rederive`, 'POST');
      setNotice(`Re-derived ${result.components} components and ${result.edges} dependency edges for scan ${short(component.scan_id, 12)} from its stored SBOM.`);
      page.refresh();
    } catch (e) { setError((e as Error).message); } finally { setBusy(''); }
  }
  async function flagStale(component: SbomComponentRow) {
    setBusy(`stale:${component.id}`); setError(''); setNotice('');
    try {
      const result = await send<{ component_id: string; canonical_id: string; invalidated_edges: number; flagged_analyses: string[] }>(`/sbom-scans/${encodeURIComponent(component.scan_id)}/components/${encodeURIComponent(component.id)}/flag-stale`, 'POST');
      setNotice(`${component.name} ${component.version} flagged stale: ${result.invalidated_edges} advisory edge(s) invalidated${result.flagged_analyses.length ? `, ${result.flagged_analyses.length} assessment(s) flagged for reassessment` : ', no dependent assessments to flag'}.`);
      page.refresh();
    } catch (e) { setError((e as Error).message); } finally { setBusy(''); }
  }
  return <>
    <PageHeading title="Dependencies" />
    <ErrorBanner message={error || page.error} />
    {notice && <div className="success-banner" role="status"><span>{notice}</span></div>}
    <Panel title="Components" subtitle={`${page.items.length} on this page`}>
      <div className="panel-padding"><div className="table-toolbar">
        <div className="search-field"><input aria-label="Search components" placeholder="Search name, version, ecosystem, or purl" maxLength={200} value={query} onChange={e => setQuery(e.target.value)} /></div>
        <label className="inline-select"><span>Ecosystem</span><select aria-label="Filter ecosystem" value={ecosystem} onChange={e => setEcosystem(e.target.value)}><option value="">All ecosystems</option>{['PyPI', 'npm', 'generic'].map(x => <option key={x} value={x}>{x}</option>)}</select></label>
        <label className="check-row"><input type="checkbox" checked={staleOnly} onChange={e => setStaleOnly(e.target.checked)} /><span>Stale only</span></label>
      </div></div>
      {page.loading ? <div className="panel-padding"><Spinner text="Loading components" /></div> : !page.items.length && !query && !ecosystem && !staleOnly ? <Empty title="No components recorded" description="Run an SBOM scan from a data source to record components and their advisory findings." icon={<Boxes size={28} />} /> : !page.items.length ? <Empty title="No matching components" description="Try a different search or filter." /> : <DataTable<SbomComponentRow> columns={[
        { key: 'name', header: 'Component', render: c => <><strong>{c.name}</strong><small className="mono" title={c.canonical_id ?? ''}>{short(c.canonical_id ?? '', 48)}</small></>, sortValue: c => c.name },
        { key: 'version', header: 'Version', render: c => c.version },
        { key: 'ecosystem', header: 'Ecosystem', render: c => label(c.ecosystem) },
        { key: 'findings', header: 'Findings', render: c => String(c.finding_count), sortValue: c => c.finding_count },
        { key: 'stale', header: 'State', render: c => c.stale ? <Badge value="stale" /> : <Badge value="current" /> },
        { key: 'scan', header: 'Scan', render: c => <><span className="mono" title={c.scan_id}>{short(c.scan_id, 12)}</span><small className="mono" title={c.scan_target ?? ''}>{short(c.scan_target ?? '', 36)}</small><small>{c.scan_status ?? '—'}</small></> },
        { key: 'actions', header: 'Actions', render: c => <span className="row-actions" onClick={e => e.stopPropagation()}>
          <button className="button small-button" disabled={readOnly || busy === `rederive:${c.scan_id}`} onClick={() => void rederive(c)}>{busy === `rederive:${c.scan_id}` ? <Spinner text="Re-deriving" /> : <><RefreshCw size={13} />Re-derive scan</>}</button>
          <button className="button small-button danger-quiet" disabled={readOnly || c.stale || busy === `stale:${c.id}`} onClick={() => void flagStale(c)}>{busy === `stale:${c.id}` ? <Spinner text="Flagging" /> : c.stale ? 'Flagged stale' : 'Flag stale'}</button>
        </span> },
      ]} rows={page.items} emptyTitle="No matching components" emptyDescription="Try a different search or filter." />}
      <PageControls page={page} />
    </Panel>
    <p className="muted small">Re-derive re-parses the scan's stored SBOM document and rewrites its component rows and CONTAINS / AFFECTS edges. It runs no external scanner and never invents a component: anything the stored SBOM no longer lists has its edges superseded.</p>
  </>;
}
