/**
 * Security Posture — observed state only: what the threat-intel cache
 * holds, and how many findings the P3 exposure correlator derives from
 * the stored inventory graph. Nothing here is a merged score or a risk
 * score — counts and freshness, nothing more.
 *
 * Routes consumed (all exist in the wiring contract / the app):
 *   GET /api/v4/threat-intel/status — per-source cache state (version,
 *       rows, fetched_at, freshness, sha256), the ATT&CK pin, the NVD
 *       rate (P6 wiring, migration 0024, Addendum 328 PASS).
 *   POST /api/v4/threat-intel/refresh — owner-only; queues a
 *       threat_intel_refresh job (202 + job view). The page polls the
 *       job and re-reads the status when it finishes.
 *   GET /api/v4/inventories/{id}/security-graph — the inventory graph
 *       the finding counts are derived from. The counts come from the
 *       P3 correlator's client-side mirror
 *       (deriveExposureFindings, ExposureManagement.tsx) run over
 *       that graph — the same derivation the Exposure Management page
 *       shows, so the two pages cannot disagree about the counts.
 *       No new endpoint is invented for the counts.
 *
 * The honest limits, carried from the P6 design (§5) and the P3
 * shared evidence contract:
 * - Findings are counted by level — release (attributed to a release
 *   artifact with deployment evidence) or instance (on the scanned
 *   resource, exactly when release attribution cannot be
 *   established). A finding is counted once, at one level, never at
 *   both. Counts are observed state; they are not a risk score and
 *   must never be combined with EPSS, CVSS, KEV or severity into a
 *   single number.
 * - A finding is a detected exposure over stored evidence — not an
 *   observed compromise and not a verified modeled attack path.
 * - EPSS is a model probability, KEV non-membership is "not in the
 *   catalog", ATT&CK never name-matches a technique to a CVE — the
 *   posture page shows no per-CVE enrichment at all, so none of those
 *   can be misread here; the per-source rows carry each source's own
 *   freshness and version instead.
 * - A failed refresh shows last-good data marked stale, never clean.
 *   Stale sources and stale findings are labelled stale and their
 *   values are still shown (last-good), never hidden.
 * - Where the data cannot decide, the page says unknown with the
 *   reason — a source never fetched is unknown, never "no findings".
 *
 * The page performs no mutation except the owner-only refresh trigger
 * (readOnly reviewers and collaborators see the button disabled with
 * the reason). Everything else is GETs.
 *
 * Landing: landed — the P6 wiring has landed (f165966, Addendum
 * 334, migration 0024), so the status and refresh routes exist on
 * the Mac. The finding counts need only the graph route, which already exists.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api, send } from './api';
import {
  DataTable, EmptyState, ErrorBanner, ErrorState, JsonView, Panel,
  PageHeading, SelectFilter, Spinner, StatusBadge, Toolbar,
} from './components';
import type { Snapshot } from './types';
import {
  deriveExposureFindings,
  type ExposureCorrelation, type ExposureFinding, type ExposureLevel,
  type SecurityGraph,
} from './ExposureManagement';
import {
  statusCounts, statusOverall,
  type ThreatIntelJob, type ThreatIntelSourceState, type ThreatIntelStatus,
} from './ThreatIntelligence';
import { RefreshCw, BookOpen } from 'lucide-react';

// ------------------------------------------------------------------ types

export interface SeverityCounts {
  critical: number; high: number; medium: number; low: number; other: number;
}

export interface LevelCounts {
  release: number; instance: number; total: number;
}

export interface AdvisoryFindingRow {
  /** The finding's dedupe id (advisory|component|scan|affected) — the
   *  row key. One row per finding, so two findings for one advisory
   *  still have distinct keys. */
  id: string;
  advisoryId: string;
  severity: string;
  level: ExposureLevel;
  affectedId: string;
  freshness: string;
}

export interface SourceRow extends ThreatIntelSourceState {
  key: string;
}

export interface PostureSummary {
  levels: LevelCounts;
  severity: { release: SeverityCounts; instance: SeverityCounts };
  staleFindings: number;
  advisories: AdvisoryFindingRow[];
  sources: { fresh: number; stale: number; unknown: number };
  overall: 'fresh' | 'stale' | 'unknown';
  pinMatches: boolean;
  inputError: string | null;
  limitError: boolean;
}

// ------------------------------------------------------------ safe helpers

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function safeText(value: unknown, fallback = 'unknown'): string {
  if (typeof value === 'string' && value.trim()) return value;
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  return fallback;
}

function safeShort(value: unknown, length = 12, fallback = 'unknown'): string {
  const text = safeText(value, '');
  if (!text) return fallback;
  return text.length > length ? `${text.slice(0, length - 1)}…` : text;
}

function safeNumber(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function formatCount(value: number): string {
  return value === 1 ? '1' : String(value);
}

function formatNullableCount(value: unknown, fallback = 'unknown'): string {
  const num = safeNumber(value);
  return num === null ? fallback : formatCount(num);
}

function formatDate(value: unknown, fallback = 'unknown'): string {
  const text = safeText(value, '');
  if (!text) return fallback;
  const parsed = new Date(text);
  return Number.isNaN(parsed.getTime()) ? safeText(value, fallback) : parsed.toLocaleString();
}

// --------------------------------------------------------- pure helpers
// Exported so the derivation harness can assert them against the REAL
// status responses captured by verify/probe_routes.py (genuine P6
// wiring route output over a seeded threat_intel_cache), the REAL P7
// probe graph captured by the Exposure page, and the backend
// correlator's own output for that graph — not hand-written fixtures.

const EMPTY_SEVERITY: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, other: 0 };

function severityBucket(severity: unknown): keyof SeverityCounts {
  const text = typeof severity === 'string' ? severity.trim().toLowerCase() : '';
  if (text === 'critical') return 'critical';
  if (text === 'high') return 'high';
  if (text === 'medium') return 'medium';
  if (text === 'low') return 'low';
  return 'other';
}

/** Findings counted by level: release (attributed to a release
 *  artifact) or instance (on the scanned resource). A finding is
 *  counted once, at one level. A malformed level is counted in the
 *  total but in neither bucket — it is never silently reclassified. */
export function findingLevelCounts(correlation: ExposureCorrelation | null): LevelCounts {
  const findings = Array.isArray(correlation?.findings) ? correlation.findings : [];
  let release = 0;
  let instance = 0;
  for (const finding of findings) {
    if (finding.level === 'release') release += 1;
    else if (finding.level === 'instance') instance += 1;
  }
  return { release, instance, total: findings.length };
}

/** Severity counts within each level. Severities outside
 *  critical/high/medium/low land in `other` — they are counted, never
 *  dropped, and never promoted. */
export function findingSeverityCounts(findings: ExposureFinding[]): {
  release: SeverityCounts; instance: SeverityCounts;
} {
  const release: SeverityCounts = { ...EMPTY_SEVERITY };
  const instance: SeverityCounts = { ...EMPTY_SEVERITY };
  for (const finding of findings) {
    const bucket = severityBucket(finding.severity);
    if (finding.level === 'release') release[bucket] += 1;
    else if (finding.level === 'instance') instance[bucket] += 1;
  }
  return { release, instance };
}

/** Findings whose worst chain-edge freshness is stale — last-good
 *  evidence, labelled stale, never hidden and never counted as fresh. */
export function staleFindingCount(findings: ExposureFinding[]): number {
  return findings.filter((finding) => finding.freshness === 'stale').length;
}

/** One row per finding, for the findings-by-advisory table: the
 *  advisory, its severity, the level the finding was counted at, the
 *  affected resource, and the finding's freshness. Sorted by advisory
 *  id, then severity, so the table is stable across renders. */
export function findingsByAdvisory(findings: ExposureFinding[]): AdvisoryFindingRow[] {
  return findings
    .map((finding) => ({
      id: safeText(finding.id, 'unknown'),
      advisoryId: safeText(finding.advisory?.id, 'unknown'),
      severity: safeText(finding.severity, 'unknown'),
      level: finding.level,
      affectedId: safeText(finding.affected?.id, 'unknown'),
      freshness: safeText(finding.freshness, 'unknown'),
    }))
    .sort((a, b) => a.advisoryId.localeCompare(b.advisoryId)
      || a.severity.localeCompare(b.severity)
      || a.level.localeCompare(b.level));
}

/** The status route's per-source rows, sorted by source key, for the
 *  source table. A source with no row in the response is absent from
 *  the table — the counts below say how many sources are unknown. */
export function sourceRows(status: ThreatIntelStatus | null): SourceRow[] {
  if (!status || !isRecord(status.sources)) return [];
  return Object.keys(status.sources).sort().map((key) => ({
    key, ...status.sources[key],
  }));
}

/** Whether the cached ATT&CK bundle is the pinned one: the pin in the
 *  status response must equal the version recorded on the cached
 *  ATT&CK row. A mismatch means the pin moved and the cache has not
 *  been refreshed to it yet — observed state, stated as such, never
 *  presented as the pinned bundle. */
export function pinMatches(status: ThreatIntelStatus | null): boolean {
  const pin = typeof status?.attack_pin === 'string' ? status.attack_pin.trim() : '';
  const version = typeof status?.sources?.attack?.source_version === 'string'
    ? status.sources.attack.source_version.trim() : '';
  return pin.length > 0 && version.length > 0 && pin === version;
}

/** The whole posture overview in one call: the finding counts from
 *  the P3 correlator's client-side mirror over the inventory graph,
 *  plus the threat-intel source state. The component renders from
 *  this; the harness asserts it against the real graph, the real
 *  status responses, and the backend correlator's counts. */
export function postureSummary(
  graph: SecurityGraph | null,
  status: ThreatIntelStatus | null,
): PostureSummary {
  // The mirror's first line checks !graph and returns the fail
  // correlation, so passing a null graph is sound at runtime; its
  // parameter type is narrower than its runtime guard, hence the cast.
  const correlation = deriveExposureFindings(graph as SecurityGraph);
  const findings = correlation.findings;
  return {
    levels: findingLevelCounts(correlation),
    severity: findingSeverityCounts(findings),
    staleFindings: staleFindingCount(findings),
    advisories: findingsByAdvisory(findings),
    sources: statusCounts(status),
    overall: statusOverall(status),
    pinMatches: pinMatches(status),
    inputError: correlation.inputError,
    limitError: correlation.limitError,
  };
}

// ------------------------------------------------------------ the page

const REFRESH_POLL_MS = 5000;
const JOB_POLL_MS = 3000;

export default function SecurityPosture({ id, notify, readOnly = false }: {
  id?: string; notify: (message: string) => void; readOnly?: boolean;
}) {
  const [inventories, setInventories] = useState<Snapshot[]>([]);
  const [inventoryId, setInventoryId] = useState<string | undefined>(id);
  const [graph, setGraph] = useState<SecurityGraph | null>(null);
  const [graphError, setGraphError] = useState('');
  const [graphLoading, setGraphLoading] = useState(false);
  const [status, setStatus] = useState<ThreatIntelStatus | null>(null);
  const [statusError, setStatusError] = useState('');
  const [isOwner, setIsOwner] = useState(false);
  const [search, setSearch] = useState('');
  const [refreshJob, setRefreshJob] = useState<ThreatIntelJob | null>(null);
  const [refreshError, setRefreshError] = useState('');
  const [refreshBusy, setRefreshBusy] = useState(false);
  const refreshTimer = useRef<number | null>(null);
  const jobTimer = useRef<number | null>(null);

  const summary = useMemo(() => postureSummary(graph, status), [graph, status]);
  const rows = useMemo(() => sourceRows(status), [status]);

  const loadInventories = useCallback(async () => {
    try {
      const value = await api<{ items: Snapshot[] }>('/inventories?limit=50');
      const items = Array.isArray(value.items) ? value.items : [];
      setInventories(items);
      // No inventory in the route: take the first one, the way the
      // Exposure and Threat Intelligence pages do — the page is
      // useless with no inventory selected, and the select still lets
      // the user change it.
      setInventoryId((current) => {
        if (current && items.some((item) => item.id === current)) return current;
        return items.length ? items[0].id : current;
      });
    } catch (e) {
      setGraphError((e as Error).message);
    }
  }, []);

  const loadGraph = useCallback(async (invId: string, silent: boolean) => {
    if (!silent) setGraphLoading(true);
    try {
      const value = await api<SecurityGraph>(`/v4/inventories/${encodeURIComponent(invId)}/security-graph`);
      setGraph(value);
      setGraphError('');
    } catch (e) {
      if (!silent) setGraphError((e as Error).message);
    } finally {
      if (!silent) setGraphLoading(false);
    }
  }, []);

  const loadStatus = useCallback(async () => {
    try {
      const value = await api<ThreatIntelStatus>('/v4/threat-intel/status');
      setStatus(value);
      setStatusError('');
    } catch (e) {
      setStatusError((e as Error).message);
    }
  }, []);

  const triggerRefresh = useCallback(async () => {
    setRefreshBusy(true);
    setRefreshError('');
    try {
      const job = await send<ThreatIntelJob>('/v4/threat-intel/refresh', 'POST', {});
      setRefreshJob(job);
      notify(`Refresh queued as job ${safeShort(job.id, 12)}.`);
    } catch (e) {
      setRefreshError((e as Error).message);
    } finally {
      setRefreshBusy(false);
    }
  }, [notify]);

  // Initial load: inventories, the inventory's graph, the source
  // status, and whether this user may trigger a refresh.
  useEffect(() => { void loadInventories(); }, [loadInventories]);
  useEffect(() => { void loadStatus(); }, [loadStatus]);
  useEffect(() => {
    void api<{ can_manage_team: boolean }>('/team/access')
      .then((a) => setIsOwner(a.can_manage_team))
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    if (!inventoryId) return;
    void loadGraph(inventoryId, false);
  }, [inventoryId, loadGraph]);

  // Silent visible-tab refresh of the graph + status (the same 5 s
  // cadence the Exposure, Identity and Threat Intelligence pages use).
  useEffect(() => {
    if (!inventoryId) return undefined;
    const tick = () => {
      if (document.visibilityState !== 'visible') return;
      void loadGraph(inventoryId, true);
      void loadStatus();
    };
    const timer = window.setInterval(tick, REFRESH_POLL_MS);
    refreshTimer.current = timer;
    return () => window.clearInterval(timer);
  }, [inventoryId, loadGraph, loadStatus]);

  // Poll the refresh job until it reaches a terminal state, then
  // re-read the source status so the new freshness is shown.
  useEffect(() => {
    if (!refreshJob || refreshJob.status === 'succeeded' || refreshJob.status === 'failed' || refreshJob.status === 'cancelled') {
      if (refreshJob) void loadStatus();
      return undefined;
    }
    const timer = window.setInterval(async () => {
      try {
        const job = await api<ThreatIntelJob>(`/jobs/${encodeURIComponent(refreshJob.id)}`);
        setRefreshJob(job);
      } catch {
        window.clearInterval(timer);
      }
    }, JOB_POLL_MS);
    jobTimer.current = timer;
    return () => window.clearInterval(timer);
  }, [refreshJob, loadStatus]);

  useEffect(() => () => {
    if (refreshTimer.current !== null) window.clearInterval(refreshTimer.current);
    if (jobTimer.current !== null) window.clearInterval(jobTimer.current);
  }, []);

  const filteredAdvisories = useMemo(() => {
    const query = search.trim().toLowerCase();
    if (!query) return summary.advisories;
    return summary.advisories.filter((row) =>
      row.advisoryId.toLowerCase().includes(query)
      || row.severity.toLowerCase().includes(query)
      || row.level.toLowerCase().includes(query)
      || row.affectedId.toLowerCase().includes(query));
  }, [summary.advisories, search]);

  const ownerOnly = readOnly || !isOwner;
  const inventory = inventories.find((item) => item.id === inventoryId);
  const graphAsOf = graph?.as_of ? formatDate(graph.as_of) : 'unknown';
  const projection = graph?.attribution?.projection_sha256
    ? safeShort(graph.attribution.projection_sha256, 22)
    : 'unknown';
  const levelRows: { level: ExposureLevel; findings: number; severity: SeverityCounts; stale: number }[] = [
    {
      level: 'release',
      findings: summary.levels.release,
      severity: summary.severity.release,
      stale: summary.advisories.filter((row) => row.level === 'release' && row.freshness === 'stale').length,
    },
    {
      level: 'instance',
      findings: summary.levels.instance,
      severity: summary.severity.instance,
      stale: summary.advisories.filter((row) => row.level === 'instance' && row.freshness === 'stale').length,
    },
  ];

  return (
    <>
      <PageHeading
        title="Security Posture"
        description="Observed state only: how many findings the exposure correlator derives from the stored inventory graph, and what the threat-intel cache holds. No merged score, no risk score — counts and freshness, nothing more."
        action={<button className="button" type="button" onClick={() => { if (inventoryId) void loadGraph(inventoryId, false); void loadStatus(); }}><RefreshCw size={15} /> Refresh</button>}
      />
      <ErrorBanner message={graphError} onRetry={() => { if (inventoryId) void loadGraph(inventoryId, false); }} />
      {graphLoading && !graph ? <div className="page-loading"><Spinner text="Loading the inventory graph…" /></div> : (
        <>
          <div className="metrics compact-metrics">
            <div className="metric"><span>Release-level findings</span><strong>{summary.levels.release}</strong><p>attributed to a release artifact</p></div>
            <div className="metric"><span>Instance-level findings</span><strong>{summary.levels.instance}</strong><p>on the scanned resource, no release attribution</p></div>
            <div className="metric"><span>Stale findings</span><strong>{summary.staleFindings}</strong><p>last-good evidence, labelled stale</p></div>
            <div className="metric"><span>Source status</span><strong>{summary.overall === 'fresh' ? 'Fresh' : summary.overall === 'stale' ? 'Stale' : 'Unknown'}</strong><p>{summary.sources.fresh} fresh · {summary.sources.stale} stale · {summary.sources.unknown} unknown</p></div>
          </div>
          <p className="muted small">
            Inventory {inventory ? safeText(inventory.name, inventoryId ?? 'unknown') : 'unknown'}
            {graph ? ` · origin ${safeText(graph.inventory?.origin, 'unknown')} · collected ${formatDate(graph.inventory?.collected_at)} · graph as of ${graphAsOf} · projection ${projection}` : ''}
          </p>
          <div className="panel-padding">
            <SelectFilter
              label="Inventory"
              value={inventoryId ?? ''}
              onChange={(value) => { setInventoryId(value || undefined); }}
              options={[{ value: '', label: 'Select an inventory' }, ...inventories.map((item) => ({ value: item.id, label: `${safeText(item.name, item.id)} · ${formatDate(item.created_at)}` }))]}
            />
          </div>
          <Panel title="Findings by level" subtitle="Counts from the P3 exposure correlator over this inventory's stored graph — the same derivation the Exposure Management page shows. A finding is counted once, at one level. These counts are not a risk score.">
            {summary.inputError ? (
              <ErrorState message={`Findings could not be derived: ${summary.inputError}`} />
            ) : summary.limitError ? (
              <ErrorState message="The finding bound was exceeded, so no findings are shown. Narrow the inventory before trusting an empty count." />
            ) : (
              <>
                <div className="table-scroll">
                  <table>
                    <thead><tr><th>Level</th><th>Findings</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Other</th><th>Stale</th></tr></thead>
                    <tbody>
                      {levelRows.map((row) => (
                        <tr key={row.level}>
                          <td>{row.level === 'release' ? 'Release' : 'Instance'}</td>
                          <td>{row.findings}</td>
                          <td>{row.severity.critical}</td>
                          <td>{row.severity.high}</td>
                          <td>{row.severity.medium}</td>
                          <td>{row.severity.low}</td>
                          <td>{row.severity.other}</td>
                          <td>{row.stale}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <p className="muted small">
                  Release: the vulnerability is attributed to a release artifact, only with deployment evidence
                  (a direct scan of the release, or one followed CONTAINS hop). Instance: the vulnerability is
                  exposed on the scanned resource itself, exactly when release attribution cannot be established.
                  A finding is a detected exposure over stored evidence — not an observed compromise and not a
                  verified modeled attack path.
                </p>
                <Panel title="Findings by advisory" subtitle="The findings behind the counts above: advisory, severity, the level each was counted at, the affected resource, and freshness.">
                  <Toolbar
                    search={{ value: search, onChange: setSearch, placeholder: 'Search advisory, severity, level, affected resource' }}
                    resultCount={`${filteredAdvisories.length} shown`}
                  />
                  <DataTable<AdvisoryFindingRow>
                    columns={[
                      { key: 'advisoryId', header: 'Advisory', render: (row) => <span className="mono">{row.advisoryId}</span>, sortValue: (row) => row.advisoryId },
                      { key: 'severity', header: 'Severity', render: (row) => <StatusBadge value={row.severity} />, sortValue: (row) => row.severity },
                      { key: 'level', header: 'Level', render: (row) => (row.level === 'release' ? 'Release' : 'Instance'), sortValue: (row) => row.level },
                      { key: 'affectedId', header: 'Affected', render: (row) => <span className="mono">{safeShort(row.affectedId, 42)}</span>, sortValue: (row) => row.affectedId },
                      { key: 'freshness', header: 'Freshness', render: (row) => <StatusBadge value={row.freshness} />, sortValue: (row) => row.freshness },
                    ]}
                    rows={filteredAdvisories}
                    emptyTitle="No findings in this inventory"
                    emptyDescription="The correlator derived no findings from this inventory's stored graph. An empty count is a statement about stored evidence, not a claim that nothing is exposed."
                  />
                </Panel>
              </>
            )}
          </Panel>
          <Panel title="Threat-intel sources" subtitle="One row per source: the cached version, when it was fetched, its freshness, and the rows stored. A source that has never been fetched is unknown; a source whose cached copy is older than its bound (7 days for KEV, EPSS, NVD and CVE.org; 30 days for ATT&CK) is stale. A failed refresh never deletes the last good data — it stays, marked stale.">
            <ErrorBanner message={statusError} onRetry={loadStatus} />
            {status ? (
              <>
                <div className="metrics compact-metrics">
                  <div className="metric"><span>Fresh sources</span><strong>{summary.sources.fresh}</strong><p>cached within their bound</p></div>
                  <div className="metric"><span>Stale sources</span><strong>{summary.sources.stale}</strong><p>last-good data, marked stale</p></div>
                  <div className="metric"><span>Unknown sources</span><strong>{summary.sources.unknown}</strong><p>never fetched</p></div>
                </div>
                <div className="table-scroll">
                  <table>
                    <thead><tr><th>Source</th><th>Version</th><th>Rows</th><th>Fetched at</th><th>Freshness</th><th>SHA-256</th></tr></thead>
                    <tbody>
                      {rows.map((row) => (
                        <tr key={row.key}>
                          <td className="mono">{row.key}</td>
                          <td className="mono">{safeShort(row.source_version, 22)}</td>
                          <td>{formatNullableCount(row.rows, '0')}</td>
                          <td>{formatDate(row.fetched_at)}</td>
                          <td><StatusBadge value={safeText(row.freshness, 'unknown')} /></td>
                          <td className="mono">{safeShort(row.sha256, 22)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <dl className="definition-list">
                  <div><dt>ATT&CK pin</dt><dd><span className="mono">{safeShort(status.attack_pin, 22)}</span> — the bundle is fetched at this pinned commit, never floating master</dd></div>
                  <div><dt>Cached bundle matches the pin</dt><dd>{summary.pinMatches ? 'Yes — the cached ATT&CK version is the pinned commit' : 'No — the pin moved and the cache has not been refreshed to it yet'}</dd></div>
                  <div><dt>NVD rate</dt><dd>{safeText(status.nvd_rate, 'unknown')}</dd></div>
                </dl>
              </>
            ) : (
              <EmptyState
                icon={<BookOpen size={26} />}
                title="Source status unavailable"
                description="The status route did not return. The finding counts above are unaffected — they come from the stored graph, not the threat-intel cache."
              />
            )}
            <div className="panel-padding">
              <h3 className="section-title">Refresh</h3>
              <p className="muted small">
                Queues a threat_intel_refresh job that re-fetches every source (daily cadence for KEV, EPSS, NVD and
                CVE.org; weekly for ATT&CK). A source that fails to fetch keeps its last good rows, marked stale,
                and the failure is recorded — the refresh never presents stale data as current and never blocks a scan.
              </p>
              {ownerOnly ? (
                <p className="muted small" role="note">Only the workspace owner can trigger a refresh. Collaborators can inspect the finding counts and the source status.</p>
              ) : null}
              <button className="button" type="button" onClick={triggerRefresh} disabled={ownerOnly || refreshBusy}>
                <RefreshCw size={15} /> {refreshBusy ? 'Queuing…' : 'Refresh all sources'}
              </button>
              {refreshError ? <p className="error-text" role="alert">{refreshError}</p> : null}
              {refreshJob ? (
                <dl className="definition-list">
                  <div><dt>Job</dt><dd><span className="mono">{safeShort(refreshJob.id, 12)}</span> · {safeText(refreshJob.kind, 'unknown')}</dd></div>
                  <div><dt>Status</dt><dd><StatusBadge value={safeText(refreshJob.status, 'unknown')} /> {safeText(refreshJob.message, '')}</dd></div>
                  <div><dt>Progress</dt><dd>{formatNullableCount(refreshJob.progress, '0')}%</dd></div>
                  {refreshJob.error ? <div><dt>Error</dt><dd>{safeText(refreshJob.error, 'unknown')}</dd></div> : null}
                  <div><dt>Queued</dt><dd>{formatDate(refreshJob.created_at)}</dd></div>
                </dl>
              ) : null}
            </div>
          </Panel>
          <Panel title="Raw responses" subtitle="The status route's own JSON and the derived counts, for inspection.">
            <JsonView value={status} title="Threat-intel status" />
            <JsonView value={{ levels: summary.levels, severity: summary.severity, staleFindings: summary.staleFindings }} title="Derived finding counts" />
          </Panel>
        </>
      )}
    </>
  );
}
