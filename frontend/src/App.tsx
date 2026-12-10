import { useCollectionPage, PageControls } from './pagination';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Activity, AlertTriangle, ArrowRight, Bell, Boxes, Bug, ChevronDown, ChevronRight, ChevronsLeft, ChevronsRight, ClipboardCheck, Cloud, Crosshair, Database, FileCheck2, FileText, FlaskConical, Gauge, KeyRound, LayoutDashboard, Layers, LifeBuoy, LogOut, Menu, Moon, Network, Package, RefreshCw, ScrollText, Search, Settings2, Share2, ShieldAlert, ShieldCheck, Sun, Target, Wrench, X } from 'lucide-react';
import { api, collection, onUnauthorized, send, setSession } from './api';
import Auth from './Auth';
import ResilienceLab from './ResilienceLab';
import TeamAccess from './TeamAccess';
import PasswordSettings from './PasswordSettings';
import { Badge, Breadcrumbs, DataTable, date, DependencyGraph, Empty, ErrorBanner, JsonView, label, LinkButton, PageHeading, Panel, Spinner, Stat, Values, type GraphEdge, type GraphNode } from './components';
import DataSources from './DataSources';
import PgDestinationsPanel from './PgDestinations';
import { RecoveryDependencies } from './RecoveryDependencies';
import SoftwareReleases from './SoftwareReleases';
import Dependencies from './Dependencies';
import Vulnerabilities from './Vulnerabilities';
import ExposureManagement from './ExposureManagement';
import ExposureChains from './ExposureChains';
import NetworkTopology from './NetworkTopology';
import Microsegmentation from './Microsegmentation';
import SecurityPosture from './SecurityPosture';
import BlastRadius from './BlastRadius';
import IdentitySecurity from './IdentitySecurity';
import FormalVerification from './FormalVerification';
import ThreatIntelligence from './ThreatIntelligence';
import Incidents from './Incidents';
import RecoverySelection from './RecoverySelection';
import { CloudCostSummary, Inventories, InventoryDetail, isFreeMetadataPolicy, type CloudCostPolicy } from './Inventory';
import { ContractDetail, ContractEditor, Contracts } from './Contracts';
import { AnalyzeDialog, AnalysisDetail, Assessments, JobTable } from './Assessments';
import { EvidenceMonitoring } from './EvidenceMonitoring';
import { EvidenceReviews } from './EvidenceReviews';
import type { Analysis, Audit, Contract, Job, Overview, Session, Snapshot } from './types';

type NavItem = { key: string; name: string; icon: typeof LayoutDashboard };
export const NAV_GROUPS: { name: string; items: NavItem[] }[] = [
  { name: 'Operate', items: [
    { key: 'overview', name: 'Overview', icon: LayoutDashboard },
    { key: 'inventories', name: 'Inventory', icon: Cloud },
    { key: 'twin', name: 'Digital Twin', icon: Network },
    { key: 'assessments', name: 'Assessments', icon: FileCheck2 },
    { key: 'lab', name: 'Resilience Lab', icon: FlaskConical },
    { key: 'data-sources', name: 'Data Sources', icon: Database },
    { key: 'releases', name: 'Software Releases', icon: Package },
    { key: 'dependencies', name: 'Dependencies', icon: Boxes },
    { key: 'vulnerabilities', name: 'Vulnerabilities', icon: Bug },
    { key: 'exposure', name: 'Exposure Management', icon: ShieldAlert },
    { key: 'exposure-chains', name: 'Exposure Chains', icon: Share2 },
    { key: 'topology', name: 'Network Topology', icon: Share2 },
    { key: 'microsegmentation', name: 'Microsegmentation', icon: Layers },
    { key: 'security-posture', name: 'Security Posture', icon: Gauge },
    { key: 'blast-radius', name: 'Blast Radius', icon: Target },
    { key: 'threat-intel', name: 'Threat Intelligence', icon: Crosshair },
    { key: 'identity', name: 'Identity Security', icon: KeyRound },
  ] },
  { name: 'Recovery', items: [
    { key: 'contracts', name: 'Recovery Contracts', icon: ClipboardCheck },
    { key: 'recovery', name: 'Recovery Selection', icon: LifeBuoy },
  ] },
  { name: 'Containment', items: [
    { key: 'containment', name: 'Containment', icon: ShieldCheck },
    { key: 'hardening', name: 'Hardening', icon: Wrench },
  ] },
  { name: 'Assurance', items: [
    { key: 'monitoring', name: 'Monitoring', icon: Activity },
    { key: 'formal-verification', name: 'Formal Verification', icon: FileCheck2 },
    { key: 'evidence', name: 'Evidence', icon: FileText },
    { key: 'incidents', name: 'Incidents', icon: AlertTriangle },
    { key: 'activity', name: 'Audit Logs', icon: ScrollText },
  ] },
  { name: 'Admin', items: [
    { key: 'settings', name: 'Settings', icon: Settings2 },
  ] },
];
const NAV_ITEMS = NAV_GROUPS.flatMap(g => g.items);
const NAV_BY_KEY = new Map(NAV_ITEMS.map(x => [x.key, x]));

type Route = { page: string; id?: string; tab?: string };
// Final-gaps (worker C): server-backed notification centre + search.
type NotificationItem = { id: string; kind: string; title: string; body: string; link: string; record_id: string | null; is_read: boolean; created_at: string };
type SearchResultItem = { type: string; title: string; link: string; snippet: string };
const NOTIFICATION_KINDS = ['job_failed', 'reassessment_completed', 'reassessment_failed', 'recovery_failed', 'scan_completed', 'vulnerability_new', 'analysis_invalidated', 'collector_stale', 'live_env_unhealthy', 'destination_revoked'];
function parseLink(link: string): Route {
  const hash = link.startsWith('#/') ? link.slice(2) : link.replace(/^#/, '');
  const [path, query] = hash.split('?'), parts = path.split('/').filter(Boolean);
  return { page: parts[0] || 'overview', id: parts[1], tab: new URLSearchParams(query).get('tab') ?? undefined };
}
export function WorkspaceSkipLink() {
  return <a className="skip-link" href="#workspace-content" onClick={event => {
    event.preventDefault();
    document.getElementById('workspace-content')?.focus();
  }}>Skip to workspace</a>;
}
function currentRoute(): Route {
  const hash = window.location.hash.slice(1) || '/overview';
  const [path, query] = hash.split('?'), parts = path.split('/').filter(Boolean);
  const page = parts[0] === 'audit' ? 'activity' : parts[0];
  return { page: NAV_BY_KEY.has(page) ? page : 'overview', id: parts[1], tab: new URLSearchParams(query).get('tab') ?? undefined };
}
function themeInitial(): 'light' | 'dark' {
  try { return window.localStorage.getItem('csx-theme') === 'dark' ? 'dark' : 'light'; } catch { return 'light'; }
}

export default function App() {
  const [session, setSessionState] = useState<Session>(), [sessionError, setSessionError] = useState('');
  const [route, setRoute] = useState<Route>(currentRoute), [mobileNav, setMobileNav] = useState(false);
  const [theme, setTheme] = useState<'light' | 'dark'>(themeInitial);
  const [collapsed, setCollapsed] = useState(() => { try { return window.localStorage.getItem('csx-nav-collapsed') === '1'; } catch { return false; } });
  const [closedGroups, setClosedGroups] = useState<string[]>(() => { try { return JSON.parse(window.localStorage.getItem('csx-nav-groups') ?? '[]') as string[]; } catch { return []; } });
  const [accountOpen, setAccountOpen] = useState(false);
  const [canManageTeam, setCanManageTeam] = useState(false);
  const [palette, setPalette] = useState('');
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteActive, setPaletteActive] = useState(0);
  // Final-gaps (worker C): notification centre + server search results.
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [bellOpen, setBellOpen] = useState(false);
  const [bellFilter, setBellFilter] = useState('all');
  const [serverResults, setServerResults] = useState<SearchResultItem[]>([]);
  const unreadCount = notifications.filter(n => !n.is_read).length;
  const bellButton = useRef<HTMLButtonElement>(null);
  const mobileNavOpener = useRef<HTMLButtonElement>(null), mobileNavCloser = useRef<HTMLButtonElement>(null);
  const accountButton = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!accountOpen) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') { setAccountOpen(false); accountButton.current?.focus(); }
    }
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [accountOpen]);
  useEffect(() => {
    if (!bellOpen) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') { setBellOpen(false); bellButton.current?.focus(); }
    }
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [bellOpen]);
  const closeMobileNav = useCallback(() => { setMobileNav(false); mobileNavOpener.current?.focus(); }, []);
  useEffect(() => {
    if (!mobileNav) return;
    mobileNavCloser.current?.focus({ preventScroll: true });
    function onKeyDown(event: KeyboardEvent) { if (event.key === 'Escape') closeMobileNav(); }
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [mobileNav, closeMobileNav]);
  useEffect(() => { document.documentElement.dataset.theme = theme; try { window.localStorage.setItem('csx-theme', theme); } catch { /* theme preference is best-effort */ } }, [theme]);
  useEffect(() => { try { window.localStorage.setItem('csx-nav-collapsed', collapsed ? '1' : '0'); } catch { /* best-effort */ } }, [collapsed]);
  useEffect(() => { try { window.localStorage.setItem('csx-nav-groups', JSON.stringify(closedGroups)); } catch { /* best-effort */ } }, [closedGroups]);
  const [overview, setOverview] = useState<Overview>({}), [snapshots, setSnapshots] = useState<Snapshot[]>([]), [contracts, setContracts] = useState<Contract[]>([]), [analyses, setAnalyses] = useState<Analysis[]>([]), [jobs, setJobs] = useState<Job[]>([]);
  const [ready, setReady] = useState(false);
  const [loading, setLoading] = useState(true), [refreshing, setRefreshing] = useState(false), [loadError, setLoadError] = useState(''), [updated, setUpdated] = useState(''), [notice, setNotice] = useState(''), [sessionExpired, setSessionExpired] = useState(false);
  const [editor, setEditor] = useState<{ initial?: Contract; snapshotId?: string }>(), [analyze, setAnalyze] = useState<{ contractId?: string }>();
  const [detailVersion, setDetailVersion] = useState(0), [loggingOut, setLoggingOut] = useState(false);
  const requestActive = useRef(false), noticeTimeout = useRef<ReturnType<typeof window.setTimeout>>();
  const closeEditor = useCallback(() => setEditor(undefined), []), closeAnalyze = useCallback(() => setAnalyze(undefined), []);
  const navigate = useCallback((page: string, id?: string, tab?: string) => {
    window.location.hash = `/${page}${id ? `/${encodeURIComponent(id)}` : ''}${tab ? `?tab=${encodeURIComponent(tab)}` : ''}`;
    setMobileNav(false); setPalette(''); setPaletteOpen(false); window.scrollTo({ top: 0 });
  }, []);
  const notify = useCallback((message: string) => { setNotice(message); if (noticeTimeout.current) window.clearTimeout(noticeTimeout.current); noticeTimeout.current = window.setTimeout(() => setNotice(''), 6500); }, []);
  // Final-gaps (worker C): the notification centre polls with the
  // workspace refresh; a failure here must never block the load, so
  // it is fetched apart from the refresh's all-or-nothing batch.
  const loadNotifications = useCallback(async () => {
    try { const value = await api<{ items: NotificationItem[] }>('/notifications?limit=50'); setNotifications(value.items); } catch { /* bell keeps its last list; opening it retries */ }
  }, []);
  const navigateLink = useCallback((link: string) => { const r = parseLink(link); navigate(r.page, r.id, r.tab); }, [navigate]);
  async function openNotification(item: NotificationItem) {
    if (!item.is_read) {
      try { await send(`/notifications/${encodeURIComponent(item.id)}/read`, 'POST'); } catch { /* opening still navigates; the row stays unread */ }
      setNotifications(xs => xs.map(n => n.id === item.id ? { ...n, is_read: true } : n));
    }
    setBellOpen(false);
    if (item.link) navigateLink(item.link);
  }
  async function markAllNotificationsRead() {
    try { await send('/notifications/read-all', 'POST'); setNotifications(xs => xs.map(n => ({ ...n, is_read: true }))); } catch (e) { notify((e as Error).message); }
  }
  const loadSession = useCallback(async () => { setSessionError(''); try { const value = await api<Session>('/auth/session'); setSession(value); setSessionState(value); } catch (e) { setSessionError((e as Error).message); } }, []);
  useEffect(() => { void loadSession(); onUnauthorized(() => { setSession({ authenticated: false, setup_required: false }); setSessionState({ authenticated: false, setup_required: false }); setLoadError('Your session expired. Sign in again to continue.'); setSessionExpired(true); }); }, [loadSession]);
  useEffect(() => { if (!session?.authenticated) { setCanManageTeam(false); return; } void api<{ can_manage_team: boolean }>('/team/access').then(a => setCanManageTeam(a.can_manage_team)).catch(() => undefined); }, [session?.authenticated]);
  useEffect(() => { const listener = () => setRoute(currentRoute()); window.addEventListener('hashchange', listener); return () => window.removeEventListener('hashchange', listener); }, []);
  useEffect(() => { document.title = `${NAV_BY_KEY.get(route.page)?.name ?? 'Overview'} | CloudSentinel-X`; }, [route.page]);
  const refresh = useCallback(async () => {
    if (!session?.authenticated || requestActive.current) return;
    requestActive.current = true; setRefreshing(true);
    void loadNotifications();
    const responses = await Promise.allSettled([api<Overview>('/overview'), api<{ items: Snapshot[] }>('/inventories?limit=50'), api<{ items: Contract[] }>('/contracts?limit=50'), api<{ items: Analysis[] }>('/analyses?limit=50'), api<{ items: Job[] }>('/jobs?limit=50')]);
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
  }, [session?.authenticated, loadNotifications]);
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
  function jobResult(job: Job) { if (!job.result_id) return; if (job.kind === 'local_lab') { navigate('lab', job.result_id); return; } if (job.kind === 'evidence_review') { if (job.analysis_id) navigate('assessments', job.analysis_id, 'reviews'); return; } navigate(job.kind === 'scan' ? 'inventories' : 'assessments', job.result_id); }
  async function saveContract(contract: Contract) { closeEditor(); await refresh(); setDetailVersion(x => x + 1); navigate('contracts', contract.id); notify('Recovery contract saved.'); }
  // Final-gaps (worker C): server-side search backs the palette.
  // Debounced so typing does not fire a request per keystroke; a
  // failed search leaves the local results standing, never an error.
  useEffect(() => {
    const q = palette.trim();
    if (q.length < 2) { setServerResults([]); return; }
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      void api<{ results: { type: string; items: SearchResultItem[] }[] }>(`/search?q=${encodeURIComponent(q)}&limit=8`, { signal: controller.signal })
        .then(v => { if (!controller.signal.aborted) setServerResults(v.results.flatMap(g => g.items)); })
        .catch(() => { if (!controller.signal.aborted) setServerResults([]); });
    }, 250);
    return () => { window.clearTimeout(timer); controller.abort(); };
  }, [palette]);
  const goToResult = useCallback((r: { page: string; id: string; link?: string }) => {
    if (r.link) navigateLink(r.link);
    else navigate(r.page, r.id || undefined);
  }, [navigate, navigateLink]);
  const paletteResults = useMemo(() => {
    const q = palette.trim().toLowerCase();
    if (q.length < 2) return [];
    const out: { kind: string; label: string; detail: string; page: string; id: string; link?: string }[] = [];
    for (const s of snapshots) if ((s.name + s.account_id + s.id).toLowerCase().includes(q)) out.push({ kind: 'Inventory', label: s.name, detail: `${s.account_id} · ${s.resource_count} resources`, page: 'inventories', id: s.id });
    for (const c of contracts) if ((c.name + (c.id ?? '')).toLowerCase().includes(q)) out.push({ kind: 'Contract', label: c.name, detail: c.workload_id, page: 'contracts', id: c.id ?? '' });
    for (const a of analyses) { const name = contracts.find(c => c.id === a.contract_id)?.name ?? a.id; if ((name + a.id + a.status).toLowerCase().includes(q)) out.push({ kind: 'Assessment', label: name, detail: a.status, page: 'assessments', id: a.id }); }
    for (const j of jobs) if ((j.kind + j.id + j.status).toLowerCase().includes(q)) out.push({ kind: 'Job', label: label(j.kind), detail: j.status, page: 'assessments', id: '' });
    // Step 5: the palette only matched saved records, so typing a page name
    // ("vulnerabilities") returned nothing and Enter did nothing. Match
    // navigation pages too, after the more specific record matches.
    for (const g of NAV_GROUPS) for (const item of g.items) if (item.name.toLowerCase().includes(q)) out.push({ kind: 'Page', label: item.name, detail: g.name, page: item.key, id: '' });
    // Final-gaps (worker C): server results cover the records the
    // client-side lists cannot see (vulnerabilities, incidents, data
    // sources, releases, evidence, jobs beyond the recent 50). Local
    // results stay first; a server hit for a record already listed
    // locally is not repeated.
    const seen = new Set(out.map(r => `${r.page}/${r.id}`));
    for (const r of serverResults) {
      const target = parseLink(r.link);
      const key = `${target.page}/${target.id ?? ''}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ kind: label(r.type), label: r.title, detail: r.snippet, page: target.page, id: target.id ?? '', link: r.link });
    }
    return out.slice(0, 8);
  }, [palette, snapshots, contracts, analyses, jobs, serverResults]);
  if (!session) return <div className="startup"><span className="brand-symbol"><ShieldCheck size={26} /></span><h1>CloudSentinel-X</h1>{sessionError ? <div className="startup-error"><ErrorBanner message={sessionError} onRetry={() => void loadSession()} /></div> : <Spinner text="Opening your workspace" />}</div>;
  if (!session.authenticated) return <Auth session={session} notice={sessionExpired ? 'Your session expired. Sign in again to continue.' : ''} onLogin={s => { setSessionState(s); setLoadError(''); setSessionExpired(false); }} />;
  const activeJobs = overview.counts?.active_jobs ?? 0;
  const user = session.user;
  const currentName = NAV_BY_KEY.get(route.page)?.name ?? 'Overview';
  return <div className="app-shell"><WorkspaceSkipLink />{mobileNav && <div className="nav-scrim" onClick={closeMobileNav} />}<aside id="workspace-navigation" className={`sidebar ${collapsed ? 'collapsed' : ''} ${mobileNav ? 'open' : ''}`} aria-label="Main navigation"><div className="brand"><span className="brand-symbol"><ShieldCheck size={20} /></span><span>CloudSentinel-X<small>LOCAL WORKSPACE</small></span><button className="icon-button mobile-only" aria-label="Close navigation" ref={mobileNavCloser} onClick={closeMobileNav}><X size={20} /></button></div>
    {NAV_GROUPS.map(group => <div className="nav-group" key={group.name}>
      <button className="nav-group-toggle" aria-expanded={!closedGroups.includes(group.name)} onClick={() => setClosedGroups(xs => xs.includes(group.name) ? xs.filter(g => g !== group.name) : [...xs, group.name])}><span className="nav-group-name">{group.name}</span>{closedGroups.includes(group.name) ? <ChevronRight size={13} /> : <ChevronDown size={13} />}</button>
      {!closedGroups.includes(group.name) && <nav aria-label={group.name}>{group.items.map(item => <a href={`#/${item.key}`} className={`nav-item ${route.page === item.key ? 'active' : ''}`} aria-label={item.name} aria-current={route.page === item.key ? 'page' : undefined} key={item.key} onClick={() => { if (mobileNav) closeMobileNav(); }} title={collapsed ? item.name : undefined}><item.icon size={18} /><span>{item.name}</span>{item.key === 'assessments' && activeJobs > 0 && <span className="nav-counter">{activeJobs}</span>}</a>)}</nav>}
    </div>)}
    <div className="sidebar-bottom">
      <button className="sidebar-collapse" onClick={() => setCollapsed(c => !c)} aria-label={collapsed ? 'Expand navigation' : 'Collapse navigation'}>{collapsed ? <ChevronsRight size={16} /> : <ChevronsLeft size={16} />}<span className="sidebar-collapse-label">Collapse</span></button>
      <div className="profile-card"><span className="avatar">{(user?.name || user?.email || 'A').slice(0, 2).toUpperCase()}</span><div><strong>{user?.name || 'Administrator'}</strong><small>{user?.email}</small></div><button className="icon-button" onClick={() => void logout()} disabled={loggingOut} aria-label="Sign out">{loggingOut ? <RefreshCw size={17} className="spin" /> : <LogOut size={17} />}</button></div>
    </div></aside>
    <div className={`workspace ${collapsed ? 'wide' : ''}`}><header className="topbar">
      <button className="icon-button mobile-only" aria-label="Open navigation" aria-controls="workspace-navigation" aria-expanded={mobileNav} ref={mobileNavOpener} onClick={() => setMobileNav(true)}><Menu size={21} /></button>
      <Breadcrumbs items={[{ label: 'Workspace', onClick: () => navigate('overview') }, { label: currentName }]} />
      <div className="topbar-search"><Search size={15} /><input aria-label="Search workspace" placeholder="Search workspace" value={palette} onChange={e => { setPalette(e.target.value); setPaletteOpen(true); setPaletteActive(0); }} onFocus={() => setPaletteOpen(true)} onKeyDown={e => { if (e.key === 'Escape') { setPalette(''); setPaletteOpen(false); } if (e.key === 'ArrowDown' && paletteResults.length) { e.preventDefault(); setPaletteActive(a => Math.min(a + 1, paletteResults.length - 1)); } if (e.key === 'ArrowUp' && paletteResults.length) { e.preventDefault(); setPaletteActive(a => Math.max(a - 1, 0)); } if (e.key === 'Enter' && paletteResults.length) { const r = paletteResults[Math.min(paletteActive, paletteResults.length - 1)]; goToResult(r); } }} />
        {paletteOpen && paletteResults.length > 0 && <div className="account-menu-panel" role="listbox" aria-label="Search results" style={{ left: 0, right: 'auto', top: 40, minWidth: 320 }}>{paletteResults.map((r, i) => <button key={i} role="option" aria-selected={i === paletteActive} onFocus={() => setPaletteActive(i)} onClick={() => goToResult(r)}><span><strong>{r.label}</strong><small style={{ display: 'block', color: 'var(--muted)' }}>{r.kind} · {r.detail}</small></span></button>)}</div>}
      </div>
      <div className="topbar-actions">
        {activeJobs > 0 && <button className="jobs-indicator" onClick={() => navigate('assessments', undefined, 'jobs')}><span className="pulse-dot" />{activeJobs} active {activeJobs === 1 ? 'job' : 'jobs'}</button>}
        <div className="account-menu"><button className="icon-button bell-button" aria-label={unreadCount > 0 ? `Notifications, ${unreadCount} unread` : 'Notifications'} aria-expanded={bellOpen} ref={bellButton} onClick={() => { const opening = !bellOpen; setBellOpen(opening); if (opening) void loadNotifications(); }}><Bell size={17} />{unreadCount > 0 && <span className="bell-badge">{unreadCount > 99 ? '99+' : unreadCount}</span>}</button>
          {bellOpen && <div className="account-menu-panel bell-panel" role="dialog" aria-label="Notifications">
            <div className="bell-header"><strong>Notifications</strong><button className="text-button" onClick={() => void markAllNotificationsRead()}>Mark all read</button></div>
            <select aria-label="Filter notifications by kind" value={bellFilter} onChange={e => setBellFilter(e.target.value)}><option value="all">All kinds</option>{NOTIFICATION_KINDS.map(k => <option key={k} value={k}>{label(k)}</option>)}</select>
            {notifications.filter(n => bellFilter === 'all' || n.kind === bellFilter).length === 0 ? <p className="muted small bell-empty">No notifications yet. Job failures, scan results, reassessments, stale evidence and revocations will appear here.</p> : notifications.filter(n => bellFilter === 'all' || n.kind === bellFilter).map(n => <button key={n.id} className={`notification-item${n.is_read ? ' read' : ''}`} onClick={() => void openNotification(n)}><span><strong>{n.title}</strong><small>{n.body}</small><small>{date(n.created_at)} · {label(n.kind)}</small></span>{!n.is_read && <span className="notification-dot" aria-label="Unread" />}</button>)}
          </div>}
        </div>
        <button className="icon-button refresh-button" onClick={() => void refresh()} disabled={refreshing} aria-label="Refresh workspace" title={updated ? `Last refreshed ${date(updated)}` : 'Refresh workspace'}><RefreshCw size={17} className={refreshing ? 'spin' : ''} /></button>
        <button className="icon-button" onClick={() => setTheme(t => t === 'light' ? 'dark' : 'light')} aria-label={theme === 'light' ? 'Switch to dark theme' : 'Switch to light theme'} title={theme === 'light' ? 'Dark theme' : 'Light theme'}>{theme === 'light' ? <Moon size={17} /> : <Sun size={17} />}</button>
        <div className="account-menu"><button className="topbar-avatar" aria-label="Account menu" aria-expanded={accountOpen} ref={accountButton} onClick={() => setAccountOpen(o => !o)}>{(user?.name || 'A').slice(0, 1).toUpperCase()}</button>
          {accountOpen && <div className="account-menu-panel"><div className="account-id"><strong>{user?.name || 'Administrator'}</strong><small>{user?.email}{user?.role ? ` · ${label(canManageTeam ? 'owner' : user.role)}` : ''}</small></div><button onClick={() => { setAccountOpen(false); navigate('settings'); }}><Settings2 size={15} />Settings</button><button onClick={() => void logout()} disabled={loggingOut}><LogOut size={15} />Sign out</button></div>}
        </div>
      </div>
    </header><main id="workspace-content" className="workspace-content" tabIndex={-1}>{user?.role === 'reviewer' && <p role="status">Read-only reviewer access. You can inspect and download saved evidence. Shared changes and new jobs are not permitted.</p>}<ErrorBanner message={loadError} onRetry={() => void refresh()} />{!ready ? (loading ? <div className="page-loading"><Spinner text="Loading your workspace" /></div> : <Empty title="Workspace data is unavailable" description="The application could not load your saved cloud evidence. Retry when the server is available." action={<button className="button" onClick={() => void refresh()} disabled={refreshing}><RefreshCw size={16} />Reload workspace</button>} />) : <>{route.page === 'overview' && <OverviewPage overview={overview} snapshots={snapshots} contracts={contracts} analyses={analyses} jobs={jobs} loading={loading} navigate={navigate} onCancel={cancelJob} onJobResult={jobResult} />}
      {route.page === 'inventories' && (route.id ? <InventoryDetail key={route.id} id={route.id} onBack={() => navigate('inventories')} onContract={snapshotId => setEditor({ snapshotId })} onDeleted={refresh} /> : <Inventories snapshots={snapshots} loading={loading} onRefresh={refresh} onOpen={id => navigate('inventories', id)} onJob={onJob} notify={notify} />)}
      {route.page === 'twin' && <TwinPage snapshots={snapshots} />}
      {route.page === 'contracts' && (route.id ? <ContractDetail key={`${route.id}-${detailVersion}`} id={route.id} snapshots={snapshots} onBack={() => navigate('contracts')} onEdit={initial => setEditor({ initial })} onAnalyze={contractId => setAnalyze({ contractId })} onDeleted={refresh} /> : <Contracts contracts={contracts} snapshots={snapshots} loading={loading} onCreate={() => setEditor({})} onOpen={id => navigate('contracts', id)} />)}
      {route.page === 'assessments' && (route.id ? <AnalysisDetail key={`${route.id}-${route.tab ?? ''}`} id={route.id} initialTab={route.tab} contracts={contracts} snapshots={snapshots} onBack={() => navigate('assessments')} onCreated={onJob} jobs={jobs} onCancel={cancelJob} onJobResult={jobResult} /> : <Assessments analyses={analyses} contracts={contracts} snapshots={snapshots} jobs={jobs} loading={loading} initialTab={route.tab} onAnalyze={() => setAnalyze({})} onOpen={id => navigate('assessments', id)} onCancel={cancelJob} onJobResult={jobResult} />)}
      {route.page === 'containment' && <ContainmentPage analyses={analyses} contracts={contracts} snapshots={snapshots} navigate={navigate} />}
      {route.page === 'recovery' && <RecoverySelection readOnly={user?.role === 'reviewer'} />}
      {route.page === 'releases' && <SoftwareReleases readOnly={user?.role === 'reviewer'} />}
      {route.page === 'dependencies' && <Dependencies readOnly={user?.role === 'reviewer'} />}
      {route.page === 'vulnerabilities' && <Vulnerabilities readOnly={user?.role === 'reviewer'} onOpenIncidents={() => navigate('incidents')} />}
      {route.page === 'exposure' && <ExposureManagement id={route.id} notify={notify} />}
      {route.page === 'topology' && <NetworkTopology id={route.id} notify={notify} />}
      {route.page === 'microsegmentation' && <Microsegmentation id={route.id} notify={notify} readOnly={user?.role === 'reviewer'} />}
      {route.page === 'security-posture' && <SecurityPosture id={route.id} notify={notify} readOnly={user?.role === 'reviewer'} />}
      {route.page === 'exposure-chains' && <ExposureChains key={route.id} inventories={snapshots} initialInventory={route.id} owner={canManageTeam} />}
      {route.page === 'blast-radius' && <BlastRadius id={route.id} notify={notify} />}
      {route.page === 'formal-verification' && <FormalVerification readOnly={user?.role === 'reviewer'} />}
      {route.page === 'threat-intel' && <ThreatIntelligence id={route.id} notify={notify} readOnly={user?.role === 'reviewer'} />}
      {route.page === 'identity' && <IdentitySecurity id={route.id} notify={notify} />}
      {route.page === 'incidents' && <Incidents readOnly={user?.role === 'reviewer'} />}
      {route.page === 'hardening' && <HardeningPage analyses={analyses} contracts={contracts} snapshots={snapshots} navigate={navigate} />}
      {route.page === 'monitoring' && <MonitoringPage analyses={analyses} contracts={contracts} readOnly={user?.role === 'reviewer'} />}
      {route.page === 'evidence' && <EvidencePage analyses={analyses} contracts={contracts} readOnly={user?.role === 'reviewer'} />}
      {route.page === 'lab' && <ResilienceLab id={route.id} readOnly={user?.role === 'reviewer'} owner={canManageTeam} />}
      {route.page === 'data-sources' && <DataSources id={route.id} notify={notify} readOnly={user?.role === 'reviewer'} />}
      {route.page === 'activity' && <ActivityPage />}
      {route.page === 'settings' && <SettingsPage session={session} onLogout={logout} loggingOut={loggingOut} />}</>}</main><footer className="workspace-footer"><span>CloudSentinel-X</span><span>Local workspace</span></footer></div>{editor && <EditorCatalog path="/inventories" onClose={closeEditor}>{items => <ContractEditor snapshots={items as Snapshot[]} initial={editor.initial} snapshotId={editor.snapshotId} onClose={closeEditor} onSaved={saveContract} />}</EditorCatalog>}{analyze && <EditorCatalog path="/contracts" onClose={closeAnalyze}>{items => <AnalyzeDialog contracts={items as Contract[]} contractId={analyze.contractId} onClose={closeAnalyze} onCreated={job => { onJob(job); notify('Assessment queued. Results will be saved when the job completes.'); }} />}</EditorCatalog>}{notice && <div className="toast" role="status"><ShieldCheck size={18} /><span>{notice}</span><button className="icon-button" aria-label="Dismiss notification" onClick={() => setNotice('')}><X size={16} /></button></div>}</div>;
}

function OverviewPage({ overview, snapshots, contracts, analyses, jobs, loading, navigate, onCancel, onJobResult }: { overview: Overview; snapshots: Snapshot[]; contracts: Contract[]; analyses: Analysis[]; jobs: Job[]; loading: boolean; navigate: (page: string, id?: string, tab?: string) => void; onCancel: (id: string) => Promise<void>; onJobResult: (job: Job) => void }) {
  const counts = overview.counts ?? {};
  const coverage = Array.isArray(overview.coverage_summary) ? overview.coverage_summary as { component: string; status: string; details: unknown }[] : [];
  if (loading) return <div className="page-loading"><Spinner text="Loading your security workspace" /></div>;
  return <><PageHeading title="Overview" action={<button className="button" onClick={() => navigate('inventories')}><Cloud size={16} />Open inventories</button>} />
    <div className="metrics">
      <div className="metric"><div className="metric-top"><span>Inventory snapshots</span><Cloud size={18} /></div><strong>{(counts.inventories ?? snapshots.length).toLocaleString()}</strong></div>
      <div className="metric"><div className="metric-top"><span>Cloud resources</span><LayoutDashboard size={18} /></div><strong>{(counts.resources ?? snapshots.reduce((a, s) => a + s.resource_count, 0)).toLocaleString()}</strong></div>
      <div className="metric"><div className="metric-top"><span>Recovery contracts</span><ClipboardCheck size={18} /></div><strong>{(counts.contracts ?? contracts.length).toLocaleString()}</strong></div>
      <div className="metric"><div className="metric-top"><span>Saved assessments</span><FileCheck2 size={18} /></div><strong>{(counts.analyses ?? analyses.length).toLocaleString()}</strong></div>
    </div>
    <div className="metrics compact-metrics">
      {([
        ['Data sources', counts.data_sources],
        ['Telemetry events', counts.telemetry_events],
        ['SBOM findings', counts.sbom_findings],
        ['Live transactions', counts.live_transactions],
      ] as const).map(([name, value]) => <Stat key={name} name={name} value={value == null ? 'Unavailable' : value.toLocaleString()} />)}
    </div>
    <div className="overview-grid"><Panel title="Recent inventories" action={<LinkButton onClick={() => navigate('inventories')}>View all</LinkButton>}>{!snapshots.length ? <Empty title="No cloud evidence yet" description="Collect approved identity metadata using existing AWS access, or import a configuration export." icon={<Cloud size={26} />} /> : <div className="recent-list">{snapshots.slice(0, 4).map(s => <button className="recent-item" key={s.id} onClick={() => navigate('inventories', s.id)}><span className="item-icon"><Cloud size={19} /></span><span><strong>{s.name}</strong><small>{s.account_id} · {s.resource_count} resources · {s.gap_count} gaps</small><small>{date(s.created_at)}</small></span><ArrowRight size={17} /></button>)}</div>}</Panel><Panel title="Assessment coverage">{!coverage.length ? <Empty title="Coverage awaits an assessment" description="Provider semantics, authority, application dependencies, and search bounds are reported here after analysis." icon={<ShieldCheck size={26} />} /> : <div className="coverage-list panel-padding">{coverage.map((c, i) => <div className="coverage-item" key={i}><div><strong>{label(c.component)}</strong><Values value={c.details} /></div><Badge value={c.status} /></div>)}</div>}</Panel></div>
    {analyses.length > 0 && <Panel title="Recent assessments" action={<LinkButton onClick={() => navigate('assessments')}>View all</LinkButton>}><div className="recent-list">{analyses.slice(0, 4).map(a => <button className="recent-item" key={a.id} onClick={() => navigate('assessments', a.id)}><span className="item-icon"><FileCheck2 size={19} /></span><span><strong>{contracts.find(c => c.id === a.contract_id)?.name ?? 'Recovery assessment'}</strong><small>{date(a.created_at)}</small></span><Badge value={a.status} /><ArrowRight size={17} /></button>)}</div></Panel>}
    {jobs.some(j => ['queued', 'running', 'failed'].includes(j.status)) && <Panel title="Jobs requiring attention" action={<LinkButton onClick={() => navigate('assessments', undefined, 'jobs')}>All jobs</LinkButton>}><JobTable jobs={jobs.filter(j => ['queued', 'running', 'failed'].includes(j.status)).slice(0, 5)} compact onCancel={onCancel} onResult={onJobResult} /></Panel>}</>;
}

function certStatus(a: Analysis): string {
  const timed = (a.result?.strategy as unknown as Record<string, unknown> | undefined)?.timed_model as Record<string, unknown> | undefined;
  const cert = timed?.strategy_certificate as Record<string, unknown> | undefined;
  const verification = cert?.verification as Record<string, unknown> | undefined;
  return typeof verification?.status === 'string' ? verification.status : typeof cert?.status === 'string' ? cert.status : '—';
}
function hardeningStatus(a: Analysis): string {
  const h = a.result?.hardening as Record<string, unknown> | undefined;
  if (!h || !Object.keys(h).length) return 'Not evaluated';
  return typeof h.status === 'string' ? h.status : 'Evaluated';
}
function ContainmentPage({ analyses, contracts, snapshots, navigate }: { analyses: Analysis[]; contracts: Contract[]; snapshots: Snapshot[]; navigate: (page: string, id?: string, tab?: string) => void }) {
  return <><PageHeading title="Containment" />
    <Panel title="Containment strategies" subtitle={`${analyses.length} saved assessments`}>
      <DataTable<Analysis> columns={[
        { key: 'contract', header: 'Recovery contract', render: a => <><button className="table-link" onClick={() => navigate('assessments', a.id, 'strategy')}>{contracts.find(c => c.id === a.contract_id)?.name ?? a.contract_id}</button><small className="mono">{a.id.slice(0, 12)}</small></>, sortValue: a => contracts.find(c => c.id === a.contract_id)?.name ?? '' },
        { key: 'verdict', header: 'Assessment', render: a => <Badge value={a.status} /> },
        { key: 'cert', header: 'Certificate check', render: a => <Badge value={certStatus(a)} /> },
        { key: 'snapshot', header: 'Inventory', render: a => snapshots.find(s => s.id === a.snapshot_id)?.name ?? a.snapshot_id },
        { key: 'date', header: 'Completed', render: a => date(a.created_at), sortValue: a => a.created_at },
      ]} rows={analyses} emptyTitle="No containment strategies recorded" emptyDescription="Run an assessment with a timed containment model to record a selected-policy certificate." onRowClick={a => navigate('assessments', a.id, 'strategy')} />
    </Panel></>;
}

function HardeningPage({ analyses, contracts, snapshots, navigate }: { analyses: Analysis[]; contracts: Contract[]; snapshots: Snapshot[]; navigate: (page: string, id?: string, tab?: string) => void }) {
  return <><PageHeading title="Hardening" />
    <Panel title="Hardening evaluations" subtitle={`${analyses.length} saved assessments`}>
      <DataTable<Analysis> columns={[
        { key: 'contract', header: 'Recovery contract', render: a => <><button className="table-link" onClick={() => navigate('assessments', a.id, 'hardening')}>{contracts.find(c => c.id === a.contract_id)?.name ?? a.contract_id}</button><small className="mono">{a.id.slice(0, 12)}</small></>, sortValue: a => contracts.find(c => c.id === a.contract_id)?.name ?? '' },
        { key: 'verdict', header: 'Assessment', render: a => <Badge value={a.status} /> },
        { key: 'hardening', header: 'Hardening', render: a => <Badge value={hardeningStatus(a)} /> },
        { key: 'snapshot', header: 'Inventory', render: a => snapshots.find(s => s.id === a.snapshot_id)?.name ?? a.snapshot_id },
        { key: 'date', header: 'Completed', render: a => date(a.created_at), sortValue: a => a.created_at },
      ]} rows={analyses} emptyTitle="No hardening evaluations recorded" emptyDescription="Evaluate hardening from an assessment to search proposed controls and recheck the configuration." onRowClick={a => navigate('assessments', a.id, 'hardening')} />
    </Panel></>;
}

function MonitoringPage({ analyses, contracts, readOnly = false }: { analyses: Analysis[]; contracts: Contract[]; readOnly?: boolean }) {
  const [selected, setSelected] = useState<string>(analyses[0]?.id ?? '');
  const [isOwner, setIsOwner] = useState(false);
  useEffect(() => { void api<{ can_manage_team: boolean }>('/team/access').then(a => setIsOwner(a.can_manage_team)).catch(() => undefined); }, []);
  useEffect(() => { if (!analyses.some(a => a.id === selected) && analyses.length) setSelected(analyses[0].id); }, [analyses, selected]);
  return <><PageHeading title="Monitoring" />
    <div className="detail-grid"><Panel title="Assessments">
      <DataTable<Analysis> columns={[
        { key: 'contract', header: 'Recovery contract', render: a => contracts.find(c => c.id === a.contract_id)?.name ?? a.contract_id },
        { key: 'verdict', header: 'Verdict', render: a => <Badge value={a.status} /> },
        { key: 'date', header: 'Completed', render: a => date(a.created_at) },
      ]} rows={analyses} emptyTitle="No assessments to monitor" emptyDescription="Run an assessment first; monitors attach to a saved assessment." onRowClick={a => setSelected(a.id)} />
    </Panel><div>{selected ? <EvidenceMonitoring key={selected} analysisId={selected} readOnly={readOnly || !isOwner} /> : <Empty title="No assessment selected" description="Select an assessment to inspect its evidence monitors." />}</div></div></>;
}

function EvidencePage({ analyses, contracts, readOnly = false }: { analyses: Analysis[]; contracts: Contract[]; readOnly?: boolean }) {
  const [selected, setSelected] = useState<string>(analyses[0]?.id ?? '');
  const [isOwner, setIsOwner] = useState(false);
  useEffect(() => { void api<{ can_manage_team: boolean }>('/team/access').then(a => setIsOwner(a.can_manage_team)).catch(() => undefined); }, []);
  useEffect(() => { if (!analyses.some(a => a.id === selected) && analyses.length) setSelected(analyses[0].id); }, [analyses, selected]);
  return <><PageHeading title="Evidence" />
    <div className="detail-grid"><Panel title="Assessments">
      <DataTable<Analysis> columns={[
        { key: 'contract', header: 'Recovery contract', render: a => contracts.find(c => c.id === a.contract_id)?.name ?? a.contract_id },
        { key: 'verdict', header: 'Verdict', render: a => <Badge value={a.status} /> },
        { key: 'date', header: 'Completed', render: a => date(a.created_at) },
      ]} rows={analyses} emptyTitle="No assessments recorded" emptyDescription="Run an assessment first; evidence reviews attach to a saved assessment." onRowClick={a => setSelected(a.id)} />
    </Panel><div>{selected ? <EvidenceReviews key={selected} analysisId={selected} readOnly={readOnly || !isOwner} /> : <Empty title="No assessment selected" description="Select an assessment to inspect its evidence reviews." />}</div></div></>;
}

function TwinPage({ snapshots }: { snapshots: Snapshot[] }) {
  const [selectedId, setSelectedId] = useState(snapshots[0]?.id ?? '');
  const [payload, setPayload] = useState<Snapshot['payload']>();
  const [storedEdges, setStoredEdges] = useState<{ source: { id: string }; target: { id: string }; kind: string; freshness: string }[]>([]);
  const [loading, setLoading] = useState(false), [error, setError] = useState('');
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  useEffect(() => { if (!snapshots.some(s => s.id === selectedId) && snapshots.length) setSelectedId(snapshots[0].id); }, [snapshots, selectedId]);
  useEffect(() => {
    if (!selectedId) { setPayload(undefined); setStoredEdges([]); return; }
    const controller = new AbortController();
    setLoading(true); setError('');
    void api<Snapshot>(`/inventories/${encodeURIComponent(selectedId)}?summary=true`, { signal: controller.signal }).then(s => { if (!controller.signal.aborted) setPayload(s.payload); }).catch(e => { if (!controller.signal.aborted && (e as Error).name !== 'AbortError') setError((e as Error).message); }).finally(() => { if (!controller.signal.aborted) setLoading(false); });
    // Step 2a: stored relationships for this inventory (written by the
    // discovery run that promoted it), merged into the Twin graph below.
    void api<{ edges: { source: { id: string }; target: { id: string }; kind: string; freshness: string }[] }>(`/inventories/${encodeURIComponent(selectedId)}/twin`, { signal: controller.signal }).then(t => { if (!controller.signal.aborted) setStoredEdges(t.edges ?? []); }).catch(() => { if (!controller.signal.aborted) setStoredEdges([]); });
    return () => controller.abort();
  }, [selectedId]);
  const graph = useMemo(() => {
    if (!payload) return { nodes: [] as GraphNode[], edges: [] as GraphEdge[] };
    // Partial payloads may carry null arrays; coerce so a malformed snapshot
    // renders an empty model instead of unmounting the page (G1 hardening).
    const resources = Array.isArray(payload.resources) ? payload.resources : [];
    const principals = Array.isArray(payload.principals) ? payload.principals : [];
    const relationships = Array.isArray(payload.relationships) ? payload.relationships : [];
    const nodes: GraphNode[] = [
      ...resources.map(r => ({ id: r.id, label: r.name || r.id, kind: r.type, detail: `${r.account_id} · ${r.region || 'Global'}` })),
      ...principals.map(p => ({ id: p.arn, label: p.name, kind: 'principal', detail: p.account_id })),
    ];
    const ids = new Set(nodes.map(n => n.id));
    const seen = new Set<string>();
    const edges: GraphEdge[] = relationships.filter(r => ids.has(r.source) && ids.has(r.target)).map(r => ({ source: r.source, target: r.target, kind: r.kind }));
    for (const edge of edges) seen.add(`${edge.source}|${edge.target}|${edge.kind}`);
    // Stored edges use canonical ids (local://{kind}/{id}); payload node
    // ids may be native (cloud snapshots), so map each node to its
    // canonical form first and join on exact equality only.
    const canonicalToNode = new Map<string, string>();
    for (const r of resources) {
      const stored = String(r.id ?? '');
      canonicalToNode.set(stored.startsWith('local://') ? stored : `local://${r.type}/${stored}`, stored);
    }
    for (const edge of storedEdges) {
      const sourceId = canonicalToNode.get(edge.source.id), targetId = canonicalToNode.get(edge.target.id);
      if (!sourceId || !targetId) continue;
      const key = `${sourceId}|${targetId}|${edge.kind}`;
      if (!seen.has(key)) { seen.add(key); edges.push({ source: sourceId, target: targetId, kind: edge.kind }); }
    }
    return { nodes, edges };
  }, [payload, storedEdges]);
  const snapshot = snapshots.find(s => s.id === selectedId);
  return <><PageHeading title="Digital Twin" description="Nodes and relationships come from collected configuration only; no live state is simulated." action={<select aria-label="Inventory snapshot" value={selectedId} onChange={e => setSelectedId(e.target.value)} style={{ width: 'auto', minWidth: 240 }}>{snapshots.map(s => <option key={s.id} value={s.id}>{s.name} · {date(s.created_at)}</option>)}</select>} />
    <ErrorBanner message={error} onRetry={() => setSelectedId(s => s)} />
    {loading ? <div className="page-loading"><Spinner text="Loading inventory model" /></div> : !snapshots.length ? <Empty title="No inventory to model" description="Import or collect an inventory first; the twin is built from a saved snapshot." /> : !payload ? <Empty title="No payload recorded" description="This snapshot has no saved configuration to model." /> : <>
      <div className="metrics compact-metrics">
        <div className="metric"><span>Resources</span><strong>{(Array.isArray(payload.resources) ? payload.resources.length : 0)}</strong></div>
        <div className="metric"><span>Principals</span><strong>{(Array.isArray(payload.principals) ? payload.principals.length : 0)}</strong></div>
        <div className="metric"><span>Relationships</span><strong>{(Array.isArray(payload.relationships) ? payload.relationships.length : 0)}</strong></div>
        <div className="metric"><span>Stored relationships</span><strong>{storedEdges.length}</strong></div>
        <div className="metric"><span>Evidence gaps</span><strong>{(Array.isArray(payload.gaps) ? payload.gaps.length : 0)}</strong></div>
      </div>
      <Panel title={snapshot?.name ?? 'Inventory model'} subtitle={`${payload.account_id} · collected ${date(payload.collected_at || snapshot?.created_at)}`}>
        <div className="panel-padding"><DependencyGraph nodes={graph.nodes} edges={graph.edges} selectedId={selectedNode?.id ?? null} onSelect={setSelectedNode} title={`${graph.nodes.length} nodes · ${graph.edges.length} relationships`} /></div>
      </Panel>
      <RecoveryDependencies />
      {(Array.isArray(payload.gaps) ? payload.gaps : []).length > 0 && <Panel title="Evidence gaps" subtitle="Collection areas the model does not cover"><div className="table-scroll"><table><thead><tr><th>Service</th><th>Region</th><th>Operation</th><th>Message</th></tr></thead><tbody>{(Array.isArray(payload.gaps) ? payload.gaps : []).map((g, i) => <tr key={i}><td>{g.service}</td><td>{g.region ?? '—'}</td><td>{g.operation}</td><td>{g.message}</td></tr>)}</tbody></table></div></Panel>}
    </>}</>;
}

function ActivityPage() {
  const [query, setQuery] = useState('');
  const page = useCollectionPage<Audit>('/audit', query);
  return <><PageHeading title="Audit Logs" />
    <Panel><div className="panel-padding"><input aria-label="Search all activity" maxLength={200} placeholder="Search action or target ID" value={query} onChange={e => setQuery(e.target.value)} /></div>
      {page.loading ? <Spinner text="Loading activity" /> : <div className="table-scroll"><table><thead><tr><th>Action</th><th>Target</th><th>Time</th><th>Evidence</th></tr></thead><tbody>{page.items.map(item => <tr key={item.id}><td>{label(item.action)}</td><td>{String(item.target_id ?? 'Workspace')}</td><td>{date(item.created_at)}</td><td><JsonView value={item.details} title="Details" /></td></tr>)}</tbody></table></div>}
      <PageControls page={page} /></Panel></>;
}

function EditorCatalog({ path, onClose, children }: { path: string; onClose: () => void; children: (items: (Snapshot | Contract)[]) => React.ReactNode }) {
  const [items, setItems] = useState<(Snapshot | Contract)[]>(), [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    void collection<Snapshot | Contract>(path, { signal: controller.signal }).then(result => { if (!controller.signal.aborted) setItems(result.items); })
      .catch(e => { if (!controller.signal.aborted) setError(e.message); });
    return () => controller.abort();
  }, [path]);
  return items ? children(items) : <div className="modal-backdrop"><div className="modal panel-padding" role="dialog" aria-modal="true" aria-label="Load available records"><ErrorBanner message={error} />{!error && <Spinner text="Loading all available choices" />}<button className="button" onClick={onClose}>Cancel</button></div></div>;
}

function SettingsPage({ session, onLogout, loggingOut }: { session: Session; onLogout: () => Promise<void>; loggingOut: boolean }) {
  const [health, setHealth] = useState<{ status: string; version: string; mode: 'free_local' | 'free_aws_metadata' | 'local_read_only'; cloud_cost_policy?: CloudCostPolicy }>(), [error, setError] = useState(''), [loading, setLoading] = useState(true);
  const check = useCallback(async (signal?: AbortSignal) => { setLoading(true); setError(''); try { setHealth(await api('/health', { signal })); } catch (e) { if ((e as Error).name !== 'AbortError') setError((e as Error).message); } finally { setLoading(false); } }, []);
  useEffect(() => { const c = new AbortController(); void check(c.signal); return () => c.abort(); }, [check]);
  const [canManageTeam, setCanManageTeam] = useState(false);
  useEffect(() => { void api<{ can_manage_team: boolean }>('/team/access').then(a => setCanManageTeam(a.can_manage_team)).catch(() => undefined); }, []);
  const freeMetadata = health?.mode === 'free_aws_metadata' && isFreeMetadataPolicy(health.cloud_cost_policy);
  return <><PageHeading title="Settings" /><div className="detail-grid">{session.user?.role === 'reviewer' && <Panel title="Read-only reviewer"><p className="panel-padding">You can inspect shared assessments and download evidence. Shared changes and new analysis jobs require collaborator access.</p></Panel>}<TeamAccess /><PasswordSettings /><PgDestinationsPanel /><Panel title="Your account"><div className="panel-padding"><Values value={{ name: session.user?.name, email: session.user?.email, role: canManageTeam ? 'owner' : session.user?.role, created_at: session.user?.created_at ? date(session.user.created_at) : undefined }} /><div className="section-divider" /><button className="button" onClick={() => void onLogout()} disabled={loggingOut}>{loggingOut ? <Spinner text="Signing out" /> : <><LogOut size={16} />Sign out</>}</button></div></Panel><Panel title="Application health" action={<button className="icon-button" aria-label="Check server health" onClick={() => void check()} disabled={loading}><RefreshCw size={16} className={loading ? 'spin' : ''} /></button>}><div className="panel-padding"><ErrorBanner message={error} />{loading ? <Spinner text="Checking server" /> : health && <Values value={{ status: health.status, version: health.version, mode: health.mode === 'free_aws_metadata' ? 'Free AWS metadata only' : health.mode ? label(health.mode) : 'Not reported by server' }} />}<p className="muted small">Health confirms the application is reachable. AWS collection coverage is recorded separately for each snapshot.</p></div></Panel><Panel title="Cloud connections"><div className="panel-padding"><div className="settings-feature"><Cloud size={22} /><div><h3>{freeMetadata ? 'Free AWS metadata only' : health?.mode === 'free_local' ? 'Free local mode' : health?.mode === 'local_read_only' ? 'Local analysis with optional AWS collection' : 'Cloud connection mode'}</h3><p>{freeMetadata ? 'Only approved identity and access checks can contact AWS. Resource collection and paid or unverified-cost operations are blocked.' : health?.mode === 'free_local' ? 'Live cloud collection is disabled. Import existing inventories to assess recovery and hardening locally.' : health?.mode === 'local_read_only' ? 'Analysis runs locally. Optional read-only AWS collection uses your existing server-side credentials; account access and evidence coverage are checked when collection runs.' : 'Check application health to confirm whether live cloud collection is enabled.'}</p>{freeMetadata && health?.cloud_cost_policy && <CloudCostSummary policy={health.cloud_cost_policy} />}</div></div></div></Panel><Panel title="About this workspace"><div className="panel-padding"><Values value={{ storage: 'Inventories, recovery contracts, jobs, assessment reports, and audit events are stored by the application backend.', session: 'Sign-in uses a server-managed HttpOnly session cookie. Authenticated changes require a session-bound CSRF token.', analysis: 'Import inventories and assess recovery and hardening locally. Collection only reads approved provider configuration; assessments propose controls without modifying cloud resources.' }} /></div></Panel></div></>;
}
