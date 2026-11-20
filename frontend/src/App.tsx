import { useCollectionPage, PageControls } from './pagination';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Activity, ArrowRight, ClipboardCheck, Cloud, FileCheck2, LayoutDashboard, LogOut, Menu, RefreshCw, Settings2, ShieldCheck, X } from 'lucide-react';
import { api, collection, onUnauthorized, send, setSession } from './api';
import Auth from './Auth';
import TeamAccess from './TeamAccess';
import PasswordSettings from './PasswordSettings';
import { Badge, date, Empty, ErrorBanner, JsonView, label, LinkButton, PageHeading, Panel, Spinner, Values } from './components';
import { CloudCostSummary, Inventories, InventoryDetail, isFreeMetadataPolicy, type CloudCostPolicy } from './Inventory';
import { ContractDetail, ContractEditor, Contracts } from './Contracts';
import { AnalyzeDialog, AnalysisDetail, Assessments, JobTable } from './Assessments';
import type { Analysis, Audit, Contract, Job, Overview, Session, Snapshot } from './types';

const navigation = [
  { key: 'overview', name: 'Overview', icon: LayoutDashboard },
  { key: 'inventories', name: 'Cloud inventories', icon: Cloud },
  { key: 'contracts', name: 'Recovery contracts', icon: ClipboardCheck },
  { key: 'assessments', name: 'Assessments', icon: FileCheck2 },
  { key: 'activity', name: 'Activity log', icon: Activity },
  { key: 'settings', name: 'Workspace settings', icon: Settings2 },
];
type Route = { page: string; id?: string; tab?: string };
export function WorkspaceSkipLink() {
  return <a className="skip-link" href="#workspace-content" onClick={event => {
    event.preventDefault();
    document.getElementById('workspace-content')?.focus();
  }}>Skip to workspace</a>;
}
function currentRoute(): Route {
  const hash = window.location.hash.slice(1) || '/overview';
  const [path, query] = hash.split('?'), parts = path.split('/').filter(Boolean);
  return { page: navigation.some(x => x.key === parts[0]) ? parts[0] : 'overview', id: parts[1], tab: new URLSearchParams(query).get('tab') ?? undefined };
}

export default function App() {
  const [session, setSessionState] = useState<Session>(), [sessionError, setSessionError] = useState('');
  const [route, setRoute] = useState<Route>(currentRoute), [mobileNav, setMobileNav] = useState(false);
  const mobileNavOpener = useRef<HTMLButtonElement>(null), mobileNavCloser = useRef<HTMLButtonElement>(null);
  const closeMobileNav = useCallback(() => {
    setMobileNav(false);
    mobileNavOpener.current?.focus();
  }, []);
  useEffect(() => {
    if (!mobileNav) return;
    mobileNavCloser.current?.focus({ preventScroll: true });
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') closeMobileNav();
    }
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [mobileNav, closeMobileNav]);
  const [overview, setOverview] = useState<Overview>({}), [snapshots, setSnapshots] = useState<Snapshot[]>([]), [contracts, setContracts] = useState<Contract[]>([]), [analyses, setAnalyses] = useState<Analysis[]>([]), [jobs, setJobs] = useState<Job[]>([]);
  const [ready, setReady] = useState(false);
  const [loading, setLoading] = useState(true), [refreshing, setRefreshing] = useState(false), [loadError, setLoadError] = useState(''), [updated, setUpdated] = useState(''), [notice, setNotice] = useState('');
  const [editor, setEditor] = useState<{ initial?: Contract; snapshotId?: string }>(), [analyze, setAnalyze] = useState<{ contractId?: string }>();
  const [detailVersion, setDetailVersion] = useState(0), [loggingOut, setLoggingOut] = useState(false);
  const requestActive = useRef(false), noticeTimeout = useRef<ReturnType<typeof window.setTimeout>>();
  const closeEditor = useCallback(() => setEditor(undefined), []), closeAnalyze = useCallback(() => setAnalyze(undefined), []);
  const navigate = useCallback((page: string, id?: string, tab?: string) => {
    window.location.hash = `/${page}${id ? `/${encodeURIComponent(id)}` : ''}${tab ? `?tab=${encodeURIComponent(tab)}` : ''}`;
    setMobileNav(false); window.scrollTo({ top: 0 });
  }, []);
  const notify = useCallback((message: string) => { setNotice(message); if (noticeTimeout.current) window.clearTimeout(noticeTimeout.current); noticeTimeout.current = window.setTimeout(() => setNotice(''), 6500); }, []);
  const loadSession = useCallback(async () => { setSessionError(''); try { const value = await api<Session>('/auth/session'); setSession(value); setSessionState(value); } catch (e) { setSessionError((e as Error).message); } }, []);
  useEffect(() => { void loadSession(); onUnauthorized(() => { setSession({ authenticated: false, setup_required: false }); setSessionState({ authenticated: false, setup_required: false }); setLoadError('Your session expired. Sign in again to continue.'); }); }, [loadSession]);
  useEffect(() => { const listener = () => setRoute(currentRoute()); window.addEventListener('hashchange', listener); return () => window.removeEventListener('hashchange', listener); }, []);
  useEffect(() => { document.title = `${navigation.find(x => x.key === route.page)?.name ?? 'Overview'} | CloudSentinel-X`; }, [route.page]);
  const refresh = useCallback(async () => {
    if (!session?.authenticated || requestActive.current) return;
    requestActive.current = true; setRefreshing(true);
    const responses = await Promise.allSettled([api<Overview>('/overview'), api<{items: Snapshot[]}>('/inventories?limit=50'), api<{items: Contract[]}>('/contracts?limit=50'), api<{items: Analysis[]}>('/analyses?limit=50'), api<{items: Job[]}>('/jobs?limit=50')]);
    const failure = responses.find(x => x.status === 'rejected');
    if (failure?.status === 'rejected') setLoadError(failure.reason.message ?? 'Workspace data could not be loaded.');
    else setLoadError('');
    if (responses[0].status === 'fulfilled') setOverview(responses[0].value);
    if (responses[1].status === 'fulfilled') setSnapshots((responses[1].value as { items: Snapshot[] }).items);
    if (responses[2].status === 'fulfilled') setContracts((responses[2].value as { items: Contract[] }).items);
    if (responses[3].status === 'fulfilled') setAnalyses((responses[3].value as { items: Analysis[] }).items);
    if (responses[4].status === 'fulfilled') setJobs((responses[4].value as { items: Job[] }).items);
    if (!failure) { setUpdated(new Date().toISOString()); setReady(true); }
    setLoading(false); setRefreshing(false); requestActive.current = false;
  }, [session?.authenticated]);
  useEffect(() => {
    if (!session?.authenticated) return;
    setLoading(true); setReady(false); void refresh();
    const timer = window.setInterval(() => { if (document.visibilityState === 'visible') void refresh(); }, 5000);
    const focus = () => void refresh(); window.addEventListener('focus', focus);
    return () => { window.clearInterval(timer); window.removeEventListener('focus', focus); };
  }, [session?.authenticated, refresh]);
  async function logout() {
    setLoggingOut(true);
    try { await send('/auth/logout', 'POST'); setSession({ authenticated: false, setup_required: false }); setSessionState({ authenticated: false, setup_required: false }); setSnapshots([]); setContracts([]); setAnalyses([]); setJobs([]); setOverview({}); setReady(false); setLoadError(''); navigate('overview'); } catch (e) { notify((e as Error).message); } finally { setLoggingOut(false); }
  }
  async function cancelJob(id: string) { try { await send(`/jobs/${id}/cancel`, 'POST'); await refresh(); notify('Cancellation requested. The job status will update when acknowledged.'); } catch (e) { notify((e as Error).message); } }
  const onJob = useCallback((job: Job) => { setJobs(xs => [job, ...xs.filter(x => x.id !== job.id)]); closeAnalyze(); navigate('assessments', undefined, 'jobs'); void refresh(); }, [navigate, refresh, closeAnalyze]);
  function jobResult(job: Job) { if (!job.result_id) return; if (job.kind === 'evidence_review') { if (job.analysis_id) navigate('assessments', job.analysis_id, 'reviews'); return; } navigate(job.kind === 'scan' ? 'inventories' : 'assessments', job.result_id); }
  async function saveContract(contract: Contract) { closeEditor(); await refresh(); setDetailVersion(x => x + 1); navigate('contracts', contract.id); notify('Recovery contract saved.'); }
  if (!session) return <div className="startup"><span className="brand-symbol"><ShieldCheck size={26} /></span><h1>CloudSentinel-X</h1>{sessionError ? <div className="startup-error"><ErrorBanner message={sessionError} onRetry={() => void loadSession()} /></div> : <Spinner text="Opening your workspace" />}</div>;
  if (!session.authenticated) return <Auth session={session} onLogin={s => { setSessionState(s); setLoadError(''); }} />;
  const activeJobs = overview.counts?.active_jobs ?? 0;
  const user = session.user;
  return <div className="app-shell"><WorkspaceSkipLink />{mobileNav && <div className="nav-scrim" onClick={closeMobileNav} />}<aside id="workspace-navigation" className={`sidebar ${mobileNav ? 'open' : ''}`}><div className="brand"><span className="brand-symbol"><ShieldCheck size={24} /></span><span>CloudSentinel<span className="brand-x">-X</span><small>RECOVERY WORKBENCH</small></span><button className="icon-button mobile-only" aria-label="Close navigation" ref={mobileNavCloser} onClick={closeMobileNav}><X size={20} /></button></div><p className="nav-label">WORKSPACE</p><nav aria-label="Main navigation">{navigation.map(item => <a href={`#/${item.key}`} className={`nav-item ${route.page === item.key ? 'active' : ''}`} aria-current={route.page === item.key ? 'page' : undefined} key={item.key} onClick={() => { if (mobileNav) closeMobileNav(); }}><item.icon size={19} /><span>{item.name}</span>{item.key === 'assessments' && activeJobs > 0 && <span className="nav-counter">{activeJobs}</span>}</a>)}</nav><div className="sidebar-bottom"><div className="workspace-tag"><span className="workspace-dot" /><div><strong>Local workspace</strong><small>Evidence stays in your workspace</small></div></div><div className="profile-card"><span className="avatar">{(user?.name || user?.email || 'A').slice(0, 2).toUpperCase()}</span><div><strong>{user?.name || 'Administrator'}</strong><small>{user?.email}</small></div><button className="icon-button" onClick={() => void logout()} disabled={loggingOut} aria-label="Sign out">{loggingOut ? <RefreshCw size={17} className="spin" /> : <LogOut size={17} />}</button></div></div></aside><div className="workspace"><header className="topbar"><div className="topbar-path"><button className="icon-button mobile-only" aria-label="Open navigation" aria-controls="workspace-navigation" aria-expanded={mobileNav} ref={mobileNavOpener} onClick={() => setMobileNav(true)}><Menu size={21} /></button><span>Workspace</span><span className="path-divider">/</span><strong>{navigation.find(x => x.key === route.page)?.name}</strong></div><div className="topbar-actions">{activeJobs > 0 && <button className="jobs-indicator" onClick={() => navigate('assessments', undefined, 'jobs')}><span className="pulse-dot" />{activeJobs} active {activeJobs === 1 ? 'job' : 'jobs'}</button>}<button className="icon-button refresh-button" onClick={() => void refresh()} disabled={refreshing} aria-label="Refresh workspace" title={updated ? `Last refreshed ${date(updated)}` : 'Refresh workspace'}><RefreshCw size={17} className={refreshing ? 'spin' : ''} /></button><span className="topbar-avatar">{(user?.name || 'A').slice(0, 1).toUpperCase()}</span></div></header><main id="workspace-content" className="workspace-content" tabIndex={-1}>{user?.role === 'reviewer' && <p role="status">Read-only reviewer access. You can inspect and download saved evidence. Shared changes and new jobs are not permitted.</p>}<ErrorBanner message={loadError} onRetry={() => void refresh()} />{!ready ? (loading ? <div className="page-loading"><Spinner text="Loading your workspace" /></div> : <Empty title="Workspace data is unavailable" description="The application could not load your saved cloud evidence. Retry when the server is available." action={<button className="button" onClick={() => void refresh()} disabled={refreshing}><RefreshCw size={16} />Reload workspace</button>} />) : <>{route.page === 'overview' && <OverviewPage overview={overview} snapshots={snapshots} contracts={contracts} analyses={analyses} jobs={jobs} loading={loading} navigate={navigate} onCancel={cancelJob} onJobResult={jobResult} />}{route.page === 'inventories' && (route.id ? <InventoryDetail key={route.id} id={route.id} onBack={() => navigate('inventories')} onContract={snapshotId => setEditor({ snapshotId })} onDeleted={refresh} /> : <Inventories snapshots={snapshots} loading={loading} onRefresh={refresh} onOpen={id => navigate('inventories', id)} onJob={onJob} notify={notify} />)}{route.page === 'contracts' && (route.id ? <ContractDetail key={`${route.id}-${detailVersion}`} id={route.id} snapshots={snapshots} onBack={() => navigate('contracts')} onEdit={initial => setEditor({ initial })} onAnalyze={contractId => setAnalyze({ contractId })} onDeleted={refresh} /> : <Contracts contracts={contracts} snapshots={snapshots} loading={loading} onCreate={() => setEditor({})} onOpen={id => navigate('contracts', id)} />)}{route.page === 'assessments' && (route.id ? <AnalysisDetail key={`${route.id}-${route.tab ?? ''}`} id={route.id} initialTab={route.tab} contracts={contracts} snapshots={snapshots} onBack={() => navigate('assessments')} onCreated={onJob} /> : <Assessments analyses={analyses} contracts={contracts} snapshots={snapshots} jobs={jobs} loading={loading} initialTab={route.tab} onAnalyze={() => setAnalyze({})} onOpen={id => navigate('assessments', id)} onCancel={cancelJob} onJobResult={jobResult} />)}{route.page === 'activity' && <ActivityPage />}{route.page === 'settings' && <SettingsPage session={session} onLogout={logout} loggingOut={loggingOut} />}</>}</main><footer className="workspace-footer"><span>CloudSentinel-X</span><span>Recovery-aware containment · evidence-led decisions</span></footer></div>{editor && <EditorCatalog path="/inventories" onClose={closeEditor}>{items => <ContractEditor snapshots={items as Snapshot[]} initial={editor.initial} snapshotId={editor.snapshotId} onClose={closeEditor} onSaved={saveContract} />}</EditorCatalog>}{analyze && <EditorCatalog path="/contracts" onClose={closeAnalyze}>{items => <AnalyzeDialog contracts={items as Contract[]} contractId={analyze.contractId} onClose={closeAnalyze} onCreated={job => { onJob(job); notify('Assessment queued. Results will be saved when the job completes.'); }} />}</EditorCatalog>}{notice && <div className="toast" role="status"><ShieldCheck size={18} /><span>{notice}</span><button className="icon-button" aria-label="Dismiss notification" onClick={() => setNotice('')}><X size={16} /></button></div>}</div>;
}

function OverviewPage({ overview, snapshots, contracts, analyses, jobs, loading, navigate, onCancel, onJobResult }: { overview: Overview; snapshots: Snapshot[]; contracts: Contract[]; analyses: Analysis[]; jobs: Job[]; loading: boolean; navigate: (page: string, id?: string, tab?: string) => void; onCancel: (id: string) => Promise<void>; onJobResult: (job: Job) => void }) {
  const counts = overview.counts ?? {};
  const coverage = Array.isArray(overview.coverage_summary) ? overview.coverage_summary as { component: string; status: string; details: unknown }[] : [];
  const metrics = [ { name: 'Inventory snapshots', value: counts.inventories ?? snapshots.length, detail: snapshots.length ? 'Collected configuration' : 'Awaiting your first collection', icon: Cloud }, { name: 'Cloud resources', value: counts.resources ?? snapshots.reduce((a, s) => a + s.resource_count, 0), detail: 'Across saved snapshots', icon: LayoutDashboard }, { name: 'Recovery contracts', value: counts.contracts ?? contracts.length, detail: 'Explicit restoration requirements', icon: ClipboardCheck }, { name: 'Saved assessments', value: counts.analyses ?? analyses.length, detail: 'Persisted evidence reports', icon: FileCheck2 } ];
  if (loading) return <div className="page-loading"><Spinner text="Loading your security workspace" /></div>;
  return <><PageHeading eyebrow="CLOUD SECURITY, WITH A WAY BACK" title="Recovery-aware containment" description="A clear view of your cloud evidence, recovery requirements, and containment decisions." action={<button className="button" onClick={() => navigate('inventories')}><Cloud size={16} />Open cloud inventories</button>} /><div className="metrics">{metrics.map(m => <div className="metric" key={m.name}><div className="metric-top"><span>{m.name}</span><m.icon size={18} /></div><strong>{m.value.toLocaleString()}</strong><p>{m.detail}</p></div>)}</div>{!analyses.length && <section className="journey-panel"><div className="journey-intro"><span className="journey-mark"><ShieldCheck size={29} /></span><p className="eyebrow">BUILD YOUR RECOVERY PICTURE</p><h2>Contain the attacker.<br />Keep recovery executable.</h2><p>Start with configuration evidence, make recovery requirements explicit, then evaluate how authority changes during an incident.</p></div><div className="journey-steps">{[{ n: '01', title: 'Collect or import cloud evidence', body: 'Collect approved identity metadata with existing AWS access or import an exported inventory.', ready: snapshots.length > 0, action: 'Open inventories', page: 'inventories' }, { n: '02', title: 'Define recovery requirements', body: 'Record workloads, recovery authority, timing, and validation evidence.', ready: contracts.length > 0, action: 'Open contracts', page: 'contracts' }, { n: '03', title: 'Evaluate containment', body: 'Explore attack paths and review executable repair and restore plans.', ready: analyses.length > 0, action: 'Open assessments', page: 'assessments' }].map(step => <div className="journey-step" key={step.n}><span className={`journey-number ${step.ready ? 'ready' : ''}`}>{step.n}</span><div><h3>{step.title}{step.ready && <span className="small-ready">Evidence recorded</span>}</h3><p>{step.body}</p><LinkButton onClick={() => navigate(step.page)}>{step.action}</LinkButton></div></div>)}</div></section>}<div className="overview-grid"><Panel title="Recent inventories" subtitle="Timestamped cloud configuration" action={<LinkButton onClick={() => navigate('inventories')}>View all</LinkButton>}>{!snapshots.length ? <Empty title="No cloud evidence yet" description="Collect approved identity metadata using existing AWS access, or import a configuration export." icon={<Cloud size={26} />} /> : <div className="recent-list">{snapshots.slice(0, 4).map(s => <button className="recent-item" key={s.id} onClick={() => navigate('inventories', s.id)}><span className="item-icon"><Cloud size={19} /></span><span><strong>{s.name}</strong><small>{s.account_id} · {s.resource_count} resources · {s.gap_count} gaps</small><small>{date(s.created_at)}</small></span><ArrowRight size={17} /></button>)}</div>}</Panel><Panel title="Assessment coverage" subtitle="Evidence from the latest saved analysis">{!coverage.length ? <Empty title="Coverage awaits an assessment" description="Provider semantics, authority, application dependencies, and search bounds are reported here after analysis." icon={<ShieldCheck size={26} />} /> : <div className="coverage-list panel-padding">{coverage.map((c, i) => <div className="coverage-item" key={i}><div><strong>{label(c.component)}</strong><Values value={c.details} /></div><Badge value={c.status} /></div>)}</div>}</Panel></div>{analyses.length > 0 && <Panel title="Recent assessments" subtitle="Containment and recovery conclusions" action={<LinkButton onClick={() => navigate('assessments')}>View all</LinkButton>}><div className="recent-list">{analyses.slice(0, 4).map(a => <button className="recent-item" key={a.id} onClick={() => navigate('assessments', a.id)}><span className="item-icon"><FileCheck2 size={19} /></span><span><strong>{contracts.find(c => c.id === a.contract_id)?.name ?? 'Recovery assessment'}</strong><small>{date(a.created_at)}</small></span><Badge value={a.status} /><ArrowRight size={17} /></button>)}</div></Panel>}{jobs.some(j => ['queued', 'running', 'failed'].includes(j.status)) && <Panel title="Jobs requiring attention" subtitle="Collection and analysis progress" action={<LinkButton onClick={() => navigate('assessments', undefined, 'jobs')}>All jobs</LinkButton>}><JobTable jobs={jobs.filter(j => ['queued', 'running', 'failed'].includes(j.status)).slice(0, 5)} compact onCancel={onCancel} onResult={onJobResult} /></Panel>}</>;
}

function ActivityPage() {
  const [query, setQuery] = useState('');
  const page = useCollectionPage<Audit>('/audit', query);
  return <><PageHeading eyebrow="WORKSPACE HISTORY" title="Activity log" description="Saved workspace actions and their audit evidence." />
    <Panel><div className="panel-padding"><input aria-label="Search all activity" maxLength={200} placeholder="Search action or target ID" value={query} onChange={e => setQuery(e.target.value)} /></div>
      {page.loading ? <Spinner text="Loading activity" /> : <div className="table-scroll"><table><thead><tr><th>Action</th><th>Target</th><th>Time</th><th>Evidence</th></tr></thead><tbody>{page.items.map(item => <tr key={item.id}><td>{label(item.action)}</td><td>{String(item.target_id ?? 'Workspace')}</td><td>{date(item.created_at)}</td><td><JsonView value={item.details} title="Details" /></td></tr>)}</tbody></table></div>}
      <PageControls page={page} /></Panel></>;
}

function EditorCatalog({path, onClose, children}: {path: string; onClose: () => void; children: (items: (Snapshot | Contract)[]) => React.ReactNode}) {
  const [items, setItems] = useState<(Snapshot | Contract)[]>(), [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    void collection<Snapshot | Contract>(path, {signal: controller.signal}).then(result => {if (!controller.signal.aborted) setItems(result.items);})
      .catch(e => {if (!controller.signal.aborted) setError(e.message);});
    return () => controller.abort();
  }, [path]);
  return items ? children(items) : <div className="modal-backdrop"><div className="modal panel-padding" role="dialog" aria-modal="true" aria-label="Load available records"><ErrorBanner message={error} />{!error && <Spinner text="Loading all available choices" />}<button className="button" onClick={onClose}>Cancel</button></div></div>;
}

function SettingsPage({ session, onLogout, loggingOut }: { session: Session; onLogout: () => Promise<void>; loggingOut: boolean }) {
  const [health, setHealth] = useState<{ status: string; version: string; mode: 'free_local' | 'free_aws_metadata' | 'local_read_only'; cloud_cost_policy?: CloudCostPolicy }>(), [error, setError] = useState(''), [loading, setLoading] = useState(true);
  const check = useCallback(async (signal?: AbortSignal) => { setLoading(true); setError(''); try { setHealth(await api('/health', { signal })); } catch (e) { if ((e as Error).name !== 'AbortError') setError((e as Error).message); } finally { setLoading(false); } }, []);
  useEffect(() => { const c = new AbortController(); void check(c.signal); return () => c.abort(); }, [check]);
  const freeMetadata = health?.mode === 'free_aws_metadata' && isFreeMetadataPolicy(health.cloud_cost_policy);
  return <><PageHeading eyebrow="LOCAL WORKSPACE" title="Workspace settings" description="Your administrator session, server health, and cloud connection model." /><div className="detail-grid">{session.user?.role === 'reviewer' && <Panel title="Read-only reviewer"><p className="panel-padding">You can inspect shared assessments and download evidence. Shared changes and new analysis jobs require collaborator access.</p></Panel>}<TeamAccess /><PasswordSettings /><Panel title="Your account"><div className="panel-padding"><Values value={{ name: session.user?.name, email: session.user?.email, role: session.user?.role, created_at: session.user?.created_at ? date(session.user.created_at) : undefined }} /><div className="section-divider" /><button className="button" onClick={() => void onLogout()} disabled={loggingOut}>{loggingOut ? <Spinner text="Signing out" /> : <><LogOut size={16} />Sign out of workspace</>}</button></div></Panel><Panel title="Application health" action={<button className="icon-button" aria-label="Check server health" onClick={() => void check()} disabled={loading}><RefreshCw size={16} className={loading ? 'spin' : ''} /></button>}><div className="panel-padding"><ErrorBanner message={error} />{loading ? <Spinner text="Checking server" /> : health && <Values value={{ status: health.status, version: health.version, mode: health.mode === 'free_aws_metadata' ? 'Free AWS metadata only' : health.mode ? label(health.mode) : 'Not reported by server' }} />}<p className="muted small">Health confirms the application is reachable. AWS collection coverage is recorded separately for each snapshot.</p></div></Panel><Panel title="Cloud connections"><div className="panel-padding"><div className="settings-feature"><Cloud size={22} /><div><h3>{freeMetadata ? 'Free AWS metadata only' : health?.mode === 'free_local' ? 'Free local mode' : health?.mode === 'local_read_only' ? 'Local analysis with optional AWS collection' : 'Cloud connection mode'}</h3><p>{freeMetadata ? 'Only approved identity and access checks can contact AWS. Resource collection and paid or unverified-cost operations are blocked.' : health?.mode === 'free_local' ? 'Live cloud collection is disabled. Import existing inventories to assess recovery and hardening locally.' : health?.mode === 'local_read_only' ? 'Analysis runs locally. Optional read-only AWS collection uses your existing server-side credentials; account access and evidence coverage are checked when collection runs.' : 'Check application health to confirm whether live cloud collection is enabled.'}</p>{freeMetadata && health?.cloud_cost_policy && <CloudCostSummary policy={health.cloud_cost_policy} />}</div></div><div className="settings-feature"><ShieldCheck size={22} /><div><h3>Local analysis without a subscription</h3><p>Import inventories and assess recovery and hardening locally. Collection only reads approved provider configuration; assessments propose controls without modifying cloud resources.</p></div></div></div></Panel><Panel title="Session and storage"><div className="panel-padding"><div className="settings-feature"><ClipboardCheck size={22} /><div><h3>Durable evidence</h3><p>Inventories, recovery contracts, jobs, assessment reports, and audit events are stored by the application backend.</p></div></div><div className="settings-feature"><ShieldCheck size={22} /><div><h3>Cookie session protection</h3><p>Sign-in uses a server-managed HttpOnly session cookie. Authenticated changes require a session-bound CSRF token.</p></div></div></div></Panel></div></>;
}
