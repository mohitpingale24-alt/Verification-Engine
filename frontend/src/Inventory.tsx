import { useCollectionPage, PageControls } from './pagination';
import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { ArrowLeft, Cloud, Filter, Plus, Search, ShieldAlert, Trash2, Upload } from 'lucide-react';
import { api, send } from './api';
import { Badge, date, Empty, ErrorBanner, ErrorState, Field, JsonView, label, Modal, PageHeading, Panel, short, Spinner, Tabs, Values } from './components';
import type { Job, Principal, Resource, Snapshot } from './types';
import ImportDialog from './InventoryImport';

export type CloudCostPolicy = { id: string; allowed_services: string[]; blocked_services: string[] };
type AwsProfiles = { profiles: string[]; default_region?: string | null; cloud_access_enabled: boolean; cloud_cost_policy?: CloudCostPolicy };
export const isFreeMetadataPolicy = (policy?: CloudCostPolicy) => policy?.id === 'documented_free_metadata_v1';
const cloudServiceNames: Record<string, string> = { iam: 'Identity and access (IAM)', sts: 'Identity and session checks (STS)', ec2: 'Compute and networking (EC2)', backup: 'Backups (AWS Backup)', kms: 'Encryption keys (KMS)' };
export function CloudCostSummary({ policy }: { policy: CloudCostPolicy }) {
  return <div className="muted small"><p><strong>Allowed collection:</strong> {policy.allowed_services.map(service => cloudServiceNames[service] ?? label(service)).join(', ') || 'None reported'}. Approved checks have no additional AWS API fee.</p><p><strong>Blocked collection:</strong> {policy.blocked_services.map(service => cloudServiceNames[service] ?? label(service)).join(', ') || 'None reported'}.</p><p>Existing account resources and separately enabled logging can still be billed by AWS.</p></div>;
}

export function Inventories({ onRefresh, onOpen, onJob, notify }: { snapshots: Snapshot[]; loading: boolean; onRefresh: () => Promise<void>; onOpen: (id: string) => void; onJob: (job: Job) => void; notify: (message: string) => void }) {
  const [dialog, setDialog] = useState<'scan' | 'import' | null>(null);
  const [isOwner, setIsOwner] = useState(false);
  useEffect(() => { void api<{ can_manage_team: boolean }>('/team/access').then(a => setIsOwner(a.can_manage_team)).catch(() => undefined); }, []);
  const close = useCallback(() => setDialog(null), []);
  const [query, setQuery] = useState('');
  const page = useCollectionPage<Snapshot>('/inventories', query);
  const snapshots = page.items, loading = page.loading;
  const [cloudEnabled, setCloudEnabled] = useState(false), [connectionLoading, setConnectionLoading] = useState(true), [connectionError, setConnectionError] = useState('');
  const [costPolicy, setCostPolicy] = useState<CloudCostPolicy>();
  useEffect(() => { const controller = new AbortController(); api<AwsProfiles>('/aws/profiles', { signal: controller.signal }).then(x => { setCloudEnabled(x.cloud_access_enabled === true); setCostPolicy(x.cloud_cost_policy); }).catch(e => { if (e.name !== 'AbortError') setConnectionError(e.message); }).finally(() => setConnectionLoading(false)); return () => controller.abort(); }, []);
  const freeMetadata = cloudEnabled && isFreeMetadataPolicy(costPolicy);
  const items = snapshots;
  return <><PageHeading title="Cloud inventories" action={<><button className="button primary" onClick={() => setDialog('import')} disabled={!isOwner}><Upload size={16} />Import inventory</button><button className="button" onClick={() => setDialog('scan')} disabled={!cloudEnabled || connectionLoading} title={connectionLoading ? 'Checking collection availability' : connectionError ? 'Collection availability could not be confirmed' : freeMetadata ? 'Collect approved AWS identity metadata using existing server-side credentials' : cloudEnabled ? 'Read cloud configuration using your existing server-side credentials' : 'Live cloud collection is disabled in free local mode'}><Cloud size={16} />Collect from AWS</button></>} /><div className="notice"><ShieldAlert size={18} /><p>{connectionLoading ? 'Checking the local workspace connection mode.' : connectionError ? 'Live collection is unavailable because the server connection mode could not be confirmed. Existing inventory exports can still be imported.' : freeMetadata ? 'Free AWS metadata only. Only approved identity and access checks can contact AWS. Resource collection and paid or unverified-cost operations are blocked.' : cloudEnabled ? 'Live collection is enabled by server configuration. Collection is read-only and preserves missing evidence as gaps.' : 'Free local mode: live cloud collection is disabled. Import an existing inventory.'}</p></div>{freeMetadata && costPolicy && <CloudCostSummary policy={costPolicy} />}<Panel title="Inventory snapshots" subtitle={`${snapshots.length} on this page ${snapshots.length === 1 ? 'snapshot' : 'snapshots'}`}><div className="table-toolbar"><div className="search-field"><Search size={17} /><input aria-label="Search inventories" placeholder="Search all names, IDs, or accounts" maxLength={200} value={query} onChange={e => setQuery(e.target.value)} /></div><span className="muted small">Configuration at collection time</span></div>{loading ? <div className="panel-padding"><Spinner text="Loading inventories" /></div> : page.error && !snapshots.length ? <ErrorState message={page.error} onRetry={page.refresh} /> : !snapshots.length && !query ? <Empty title="Start with your cloud evidence" description="Import an existing inventory export. Your first saved snapshot becomes the foundation for local recovery contracts and assessments." action={<button className="button primary" onClick={() => setDialog('import')} disabled={!isOwner}><Upload size={16} />Import your first inventory</button>} icon={<Cloud size={28} />} /> : !items.length ? <Empty title="No matching snapshots" description="Try another name, account ID, or region." /> : <div className="table-scroll"><table><thead><tr><th>Snapshot</th><th>Account / regions</th><th>Resources</th><th>Evidence gaps</th><th>Collected</th><th><span className="sr-only">Open snapshot</span></th></tr></thead><tbody>{items.map(x => <tr key={x.id}><td><button className="table-link" onClick={() => onOpen(x.id)}>{x.name}</button><small>{label(x.source)}</small></td><td><span className="mono">{x.account_id}</span><small>{x.regions.join(', ') || 'No regions recorded'}</small></td><td>{x.resource_count}</td><td><Badge value={x.gap_count ? 'partial' : 'complete'} /><small>{x.gap_count} recorded gaps</small></td><td>{date(x.created_at)}</td><td><button className="button small-button" onClick={() => onOpen(x.id)}>Inspect</button></td></tr>)}</tbody></table></div>}</Panel><PageControls page={page} />{dialog === 'scan' && <ScanDialog onClose={close} onCreated={job => { close(); onJob(job); notify('AWS inventory collection queued.'); }} />}{dialog === 'import' && <ImportDialog onClose={close} onCreated={async snapshot => { close(); await onRefresh(); notify('Inventory imported successfully.'); onOpen(snapshot.id); }} />}</>;
}

function ScanDialog({ onClose, onCreated }: { onClose: () => void; onCreated: (job: Job) => void }) {
  const [profiles, setProfiles] = useState<string[]>([]), [profile, setProfile] = useState(''), [cloudEnabled, setCloudEnabled] = useState(false);
  const [costPolicy, setCostPolicy] = useState<CloudCostPolicy>();
  const freeMetadata = cloudEnabled && isFreeMetadataPolicy(costPolicy);
  const [regions, setRegions] = useState(''), [role, setRole] = useState(''), [externalId, setExternalId] = useState('');
  const [busy, setBusy] = useState(false), [loading, setLoading] = useState(true), [error, setError] = useState('');
  useEffect(() => { const controller = new AbortController(); api<AwsProfiles>('/aws/profiles', { signal: controller.signal }).then(x => { setProfiles(x.profiles); setRegions(x.default_region ?? ''); setCloudEnabled(x.cloud_access_enabled === true); setCostPolicy(x.cloud_cost_policy); }).catch(e => { if (e.name !== 'AbortError') setError(e.message); }).finally(() => setLoading(false)); return () => controller.abort(); }, []);
  async function submit(e: FormEvent) {
    e.preventDefault(); setError('');
    if (!cloudEnabled) { setError('Free local mode: live cloud collection is disabled. Import an existing inventory.'); return; }
    setBusy(true);
    const regionList = [...new Set(regions.split(/[\s,]+/).filter(Boolean))];
    if (!regionList.length) { setError('Enter at least one AWS region.'); setBusy(false); return; }
    if (regionList.length > 8) { setError('A collection can include up to 8 AWS regions.'); setBusy(false); return; }
    if (externalId.trim() && !role.trim()) { setError('An external ID requires an assumed collection role.'); setBusy(false); return; }
    try { onCreated(await send<Job>('/jobs/scan', 'POST', { regions: regionList, ...(profile ? { profile } : {}), ...(role.trim() ? { role_arn: role.trim() } : {}), ...(externalId.trim() ? { external_id: externalId.trim() } : {}) })); } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  }
  return <Modal title={freeMetadata ? 'Collect free AWS metadata' : 'Collect an AWS inventory'} subtitle={loading ? 'Checking collection availability.' : freeMetadata ? 'Read approved identity metadata using existing AWS credentials on the server.' : cloudEnabled ? 'Uses your existing AWS SDK credentials on the server.' : 'Live cloud collection is disabled in this workspace.'} onClose={onClose}><form onSubmit={submit} className="modal-body"><ErrorBanner message={error} />{!loading && !cloudEnabled && <div className="notice compact"><ShieldAlert size={17} /><p>Free local mode: live cloud collection is disabled. Import an existing inventory.</p></div>}{freeMetadata && costPolicy && <div className="notice compact"><ShieldAlert size={17} /><div><p>Only approved identity and access checks can contact AWS. Resource collection and paid or unverified-cost operations are blocked. Excluded areas are recorded as evidence gaps.</p><CloudCostSummary policy={costPolicy} /></div></div>}<Field label="AWS profile" hint="Choose an existing profile with supported saved credentials. Automatic sign-in and credential programs are not used."><select value={profile} onChange={e => setProfile(e.target.value)} disabled={loading}><option value="">Default saved credentials</option>{profiles.map(x => <option key={x}>{x}</option>)}</select></Field><Field label="AWS regions" hint={freeMetadata ? 'Use a region configured for your AWS account as the connection endpoint. IAM metadata is global; regional resource collection is blocked.' : 'Separate multiple regions with commas. Global IAM resources are collected alongside regional services.'}><input value={regions} required placeholder="Region names from your AWS account" onChange={e => setRegions(e.target.value)} /></Field><details className="advanced"><summary>Assume a collection role</summary><Field label="Role ARN"><input value={role} onChange={e => setRole(e.target.value)} placeholder="arn:aws:iam::…:role/…" /></Field><Field label="External ID (optional)"><input value={externalId} onChange={e => setExternalId(e.target.value)} /></Field></details><div className="notice compact"><Cloud size={17} /><p>Collection is read-only. Access keys are never entered or stored in this browser.</p></div><div className="modal-actions"><button type="button" className="button" onClick={onClose}>Cancel</button><button className="button primary" disabled={busy || loading || !cloudEnabled}>{busy ? <Spinner text="Queuing collection" /> : <><Cloud size={16} />{freeMetadata ? 'Collect metadata' : 'Start collection'}</>}</button></div></form></Modal>;
}

const INVENTORY_PAGE_SIZE = 100;

function InventoryPagination({ page, count, total, kind, onPage }: { page: number; count: number; total: number; kind: string; onPage: (page: number) => void }) {
  const pages = Math.max(1, Math.ceil(count / INVENTORY_PAGE_SIZE));
  const start = count ? (page - 1) * INVENTORY_PAGE_SIZE + 1 : 0;
  const end = Math.min(page * INVENTORY_PAGE_SIZE, count);
  return <div className="inventory-pagination">
    <p aria-live="polite"><strong>{start.toLocaleString()}–{end.toLocaleString()}</strong> of <strong>{count.toLocaleString()}</strong> {kind}{count !== total && <span> · {total.toLocaleString()} total</span>}</p>
    <div><span>Page {page.toLocaleString()} of {pages.toLocaleString()}</span><button className="button small-button" disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</button><button className="button small-button" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button></div>
  </div>;
}

function PrincipalEvidence({ principal }: { principal: Principal }) {
  const [expanded, setExpanded] = useState(false);
  return <details className="evidence-card" onToggle={e => setExpanded(e.currentTarget.open)}>
    <summary><div><strong>{principal.name || principal.arn}</strong><small className="mono">{principal.arn}</small></div><span className="muted small">{principal.identity_policies.length} identity policies</span></summary>
    {expanded && <div className="evidence-body"><Values value={{ account_id: principal.account_id, coverage: principal.coverage }} /><JsonView title="Identity policies" value={principal.identity_policies} /><JsonView title="Permissions boundary" value={principal.permissions_boundary} /><JsonView title="Trust policy" value={principal.trust_policy} /><JsonView title="Session policies" value={principal.session_policies} /></div>}
  </details>;
}

export function InventoryDetail({ id, onBack, onContract, onDeleted }: { id: string; onBack: () => void; onContract: (snapshotId: string) => void; onDeleted: () => Promise<void> }) {
  const [snapshot, setSnapshot] = useState<Snapshot>(), [error, setError] = useState(''), [loading, setLoading] = useState(true);
  const [tab, setTab] = useState<'resources' | 'principals' | 'relationships' | 'gaps'>('resources');
  const [query, setQuery] = useState(''), [kind, setKind] = useState(''), [selected, setSelected] = useState<Resource>();
  const [page, setPage] = useState(1);
  const [confirmDelete, setConfirmDelete] = useState(false), [deleting, setDeleting] = useState(false);
  const [isOwner, setIsOwner] = useState(false);
  useEffect(() => { void api<{ can_manage_team: boolean }>('/team/access').then(a => setIsOwner(a.can_manage_team)).catch(() => undefined); }, []);
  const closeResource = useCallback(() => setSelected(undefined), []), closeDelete = useCallback(() => setConfirmDelete(false), []);
  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true); setError('');
    try { setSnapshot(await api<Snapshot>(`/inventories/${id}`, { signal })); }
    catch (e) { if ((e as Error).name !== 'AbortError') setError((e as Error).message); }
    finally { setLoading(false); }
  }, [id]);
  useEffect(() => { const controller = new AbortController(); void load(controller.signal); return () => controller.abort(); }, [load]);
  const resourceKinds = useMemo(() => [...new Set((snapshot?.payload?.resources ?? []).map(x => x.type).filter((t): t is string => typeof t === 'string'))].sort(), [snapshot]);
  const resources = useMemo(() => tab === 'resources' ? (snapshot?.payload?.resources ?? []).filter(r => (!kind || r.type === kind) && `${r.name} ${r.id} ${r.type} ${r.region}`.toLowerCase().includes(query.trim().toLowerCase())) : [], [tab, snapshot, query, kind]);
  const principals = useMemo(() => tab === 'principals' ? (snapshot?.payload?.principals ?? []).filter(p => `${p.name} ${p.arn} ${p.account_id}`.toLowerCase().includes(query.trim().toLowerCase())) : [], [tab, snapshot, query]);
  const relationships = useMemo(() => tab === 'relationships' ? (snapshot?.payload?.relationships ?? []).filter(r => `${r.source} ${r.target} ${r.kind}`.toLowerCase().includes(query.trim().toLowerCase())) : [], [tab, snapshot, query]);
  const gaps = useMemo(() => tab === 'gaps' ? (snapshot?.payload?.gaps ?? []).filter(g => `${g.service} ${g.region ?? ''} ${g.operation} ${g.message} ${g.resource_id ?? ''}`.toLowerCase().includes(query.trim().toLowerCase())) : [], [tab, snapshot, query]);
  const filteredCount = { resources: resources.length, principals: principals.length, relationships: relationships.length, gaps: gaps.length }[tab];
  const totalPages = Math.max(1, Math.ceil(filteredCount / INVENTORY_PAGE_SIZE));
  const currentPage = Math.min(page, totalPages);
  const start = (currentPage - 1) * INVENTORY_PAGE_SIZE;
  useEffect(() => { setPage(1); }, [tab, query, kind]);
  useEffect(() => { setPage(p => Math.min(p, totalPages)); }, [totalPages]);
  async function remove() { setDeleting(true); try { await send(`/inventories/${id}`, 'DELETE'); await onDeleted(); onBack(); } catch (e) { setError((e as Error).message); setConfirmDelete(false); } finally { setDeleting(false); } }
  if (loading) return <div className="page-loading"><Spinner text="Opening inventory" /></div>;
  if (!snapshot || !snapshot.payload) return <><button className="back-button" onClick={onBack}><ArrowLeft size={16} />Inventories</button><ErrorBanner message={error || 'This inventory has no payload.'} onRetry={() => void load()} /></>;
  // A partial/malformed payload may carry null arrays; coerce once so every
  // `.length` / tab count below renders instead of throwing (G1 hardening).
  const configuration = snapshot.payload_view === 'configuration';
  const payload = {
    ...snapshot.payload,
    regions: Array.isArray(snapshot.payload.regions) ? snapshot.payload.regions : [],
    resources: Array.isArray(snapshot.payload.resources) ? snapshot.payload.resources : [],
    principals: Array.isArray(snapshot.payload.principals) ? snapshot.payload.principals : [],
    relationships: Array.isArray(snapshot.payload.relationships) ? snapshot.payload.relationships : [],
    gaps: Array.isArray(snapshot.payload.gaps) ? snapshot.payload.gaps : [],
  };
  const placeholders = { resources: 'Search resource name, ID, or region', principals: 'Search principal name, ARN, or account', relationships: 'Search source, target, or relationship', gaps: 'Search service, operation, message, or resource' };
  return <>
    <button className="back-button" onClick={onBack}><ArrowLeft size={16} />Cloud inventories</button>
    <PageHeading title={snapshot.name} description={`${payload.account_id} · ${payload.regions.join(', ') || 'Global resources'} · collected ${date(payload.collected_at || snapshot.created_at)}`} action={<><button className="button danger-quiet" onClick={() => setConfirmDelete(true)} disabled={!isOwner}><Trash2 size={16} />Delete</button><button className="button primary" onClick={() => onContract(id)} disabled={!isOwner}><Plus size={16} />Define recovery contract</button></>} />
    <ErrorBanner message={error} />
    <div className="metrics compact-metrics">
      <div className="metric"><span>Resources</span><strong>{payload.resources.length.toLocaleString()}</strong></div>
      <div className="metric"><span>Principals</span><strong>{payload.principals.length.toLocaleString()}</strong></div>
      <div className="metric"><span>Relationships</span><strong>{payload.relationships.length.toLocaleString()}</strong></div>
      <div className={`metric ${payload.gaps.length ? 'metric-warn' : ''}`}><span>Evidence gaps</span><strong>{payload.gaps.length.toLocaleString()}</strong></div>
    </div>
    <Panel>
      <Tabs tabs={(['resources', 'principals', 'relationships', 'gaps'] as const).map(t => ({ key: t, name: label(t), count: payload[t].length }))} active={tab} onChange={k => { setTab(k as typeof tab); setQuery(''); setPage(1); }} />
      <div className="table-toolbar">
        <div className="search-field"><Search size={17} /><input aria-label={`Search ${tab}`} placeholder={placeholders[tab]} value={query} onChange={e => { setQuery(e.target.value); setPage(1); }} /></div>
        {tab === 'resources' && <label className="inline-select"><Filter size={15} /><select aria-label="Filter resource type" value={kind} onChange={e => { setKind(e.target.value); setPage(1); }}><option value="">All resource types</option>{resourceKinds.map(x => <option key={x} value={x}>{label(x)}</option>)}</select></label>}
      </div>
      {tab === 'resources' && (!resources.length ? <Empty title="No resources to display" description={payload.resources.length ? 'Try a different search or resource filter.' : 'This snapshot does not contain resources. Review its evidence gaps before an assessment.'} /> : <div className="table-scroll"><table><thead><tr><th>Resource</th><th>Type</th><th>Region</th><th>Evidence</th><th></th></tr></thead><tbody>{resources.slice(start, start + INVENTORY_PAGE_SIZE).map(r => <tr key={r.id}><td><button className="table-link" onClick={() => setSelected(r)}>{r.name || short(r.id)}</button><small className="mono" title={r.id}>{short(r.id, 70)}</small></td><td><span className="resource-kind">{label(r.type)}</span></td><td>{r.region || 'Global'}</td><td>{!configuration ? 'Owner access required' : r.evidence && typeof r.evidence === 'object' && Object.keys(r.evidence).length > 0 ? 'Recorded' : 'No evidence recorded'}</td><td><button className="button small-button" onClick={() => setSelected(r)}>Details</button></td></tr>)}</tbody></table></div>)}
      {tab === 'principals' && (!principals.length ? <Empty title={payload.principals.length ? 'No matching principals' : 'No principals collected'} description={payload.principals.length ? 'Try a different principal name, ARN, or account.' : 'Authority checks require principal policy and trust evidence. Review the collection gaps.'} /> : <div className="stack panel-padding">{principals.slice(start, start + INVENTORY_PAGE_SIZE).map(p => configuration ? <PrincipalEvidence key={p.arn} principal={p} /> : <Values key={p.arn} value={{
        principal: p.name, arn: p.arn, account_id: p.account_id,
      }} />)}</div>)}
      {tab === 'principals' && !configuration && principals.length > 0 && <p className="panel-padding muted small">Policy details require workspace owner access.</p>}
      {tab === 'relationships' && (!relationships.length ? <Empty title={payload.relationships.length ? 'No matching relationships' : 'No relationships recorded'} description={payload.relationships.length ? 'Try another source, target, or relationship.' : 'Encryption, backup, storage, and attachment associations appear here when present in the inventory.'} /> : <div className="table-scroll"><table><thead><tr><th>Source resource</th><th>Relationship</th><th>Target resource</th></tr></thead><tbody>{relationships.slice(start, start + INVENTORY_PAGE_SIZE).map((r, i) => <tr key={start + i}><td className="mono break-word">{r.source}</td><td><span className="resource-kind">{label(r.kind)}</span></td><td className="mono break-word">{r.target}</td></tr>)}</tbody></table></div>)}
      {tab === 'gaps' && (!gaps.length ? <Empty title={payload.gaps.length ? 'No matching evidence gaps' : 'No collection gaps recorded'} description={payload.gaps.length ? 'Try another service, operation, message, or resource ID.' : 'The collector did not report missing evidence. Analysis coverage is still assessed separately.'} icon={<ShieldAlert size={26} />} /> : <div className="stack panel-padding">{gaps.slice(start, start + INVENTORY_PAGE_SIZE).map((g, i) => <div className="gap-card" key={start + i}><ShieldAlert size={19} /><div><strong>{g.service} · {g.operation}</strong><p>{g.message}</p><small>{g.region ?? 'Global'}{g.resource_id ? ` · ${g.resource_id}` : ''}</small></div></div>)}</div>)}
      <InventoryPagination page={currentPage} count={filteredCount} total={payload[tab].length} kind={tab === 'gaps' ? 'evidence gaps' : tab} onPage={setPage} />
    </Panel>
    {selected && <Modal title={selected.name || 'Resource details'} subtitle={label(selected.type)} onClose={closeResource} wide><div className="modal-body"><Values value={{ id: selected.id, account_id: selected.account_id, region: selected.region }} />{configuration ? <><h3 className="section-title">Configuration</h3><Values value={selected.properties} /><JsonView title="Collection evidence" value={selected.evidence} /><JsonView title="Tags" value={selected.tags} /></> : <p>Configuration and collection evidence require workspace owner access.</p>}<div className="modal-actions"><button className="button" onClick={closeResource}>Close</button></div></div></Modal>}
    {confirmDelete && <Modal title="Delete this snapshot?" subtitle="Snapshots referenced by a recovery contract or analysis cannot be deleted." onClose={closeDelete}><div className="modal-body"><p>The collected configuration for <strong>{snapshot.name}</strong> will be removed from this workspace.</p><div className="modal-actions"><button className="button" onClick={closeDelete}>Keep snapshot</button><button className="button danger" onClick={() => void remove()} disabled={deleting}>{deleting ? <Spinner text="Deleting" /> : 'Delete snapshot'}</button></div></div></Modal>}
  </>;
}
