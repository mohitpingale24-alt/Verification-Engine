/**
 * Threat Intelligence — per-CVE / per-advisory enrichment from the five
 * P6 threat-intel sources (CISA KEV, FIRST EPSS, NVD, CVE.org, MITRE
 * ATT&CK), served by the P6 wiring routes (migration 0024, Addendum 328
 * PASS; the wiring is with MacBook for verification, so this page is
 * built and verified against the wiring's route contract as it stands).
 *
 * Routes consumed (all exist in the wiring contract):
 *   GET /api/v4/threat-intel/{cve_id} — enrichment for one CVE id.
 *   GET /api/v4/threat-intel/advisories/{advisory_id} — the same block
 *       for an advisory in the OSV cache (a CVE-shaped id resolves
 *       directly; any other advisory resolves through its CVE alias,
 *       or the blocks are unknown with the reason — never a guessed
 *       CVE). 404 when the advisory is not in the cache.
 *   GET /api/v4/threat-intel/status — per-source cache state (version,
 *       fetched_at, freshness, sha256, rows), the ATT&CK pin, the NVD
 *       rate.
 *   POST /api/v4/threat-intel/refresh — owner-only; queues a
 *       threat_intel_refresh job (202 + job view). The page polls the
 *       job and re-reads the status when it finishes.
 *   GET /api/v4/inventories/{id}/security-graph — the advisory list
 *       (ADVISORY nodes) for the selected inventory. No new endpoint
 *       is invented for the list.
 *
 * The honest limits, carried from the P6 design (§5) and enforced here:
 * - Each source is its own block with its own freshness and source
 *   version, or an explicit unknown with the reason. Never a merged
 *   score, never a risk score, never a claim beyond the stored
 *   enrichment.
 * - EPSS is shown as a model probability (FIRST's published model),
 *   never as "the likelihood this asset is exploited".
 * - KEV non-membership is "not in the catalog", never "not exploited".
 *   KEV covers a small subset of CVEs by design; absence means
 *   nothing on its own.
 * - ATT&CK never name-matches a technique to a CVE. Techniques
 *   attach only where one is already named — here, by the user typing
 *   a technique id (from a scan, a detection, or a cited reference)
 *   into the inspector, which re-fetches with ?technique=. With no
 *   technique named the ATT&CK block says so.
 * - A failed refresh shows last-good data marked stale, never clean.
 *   The blocks carry their own freshness; a stale block is labelled
 *   stale and its values are still shown (last-good), never hidden.
 * - Where the data cannot decide applicability (CVE.org affected
 *   ranges not computable, a component without a CPE), the page says
 *   unknown with the reason, never guesses from a version string.
 *
 * The page performs no mutation except the owner-only refresh trigger
 * (readOnly reviewers and collaborators see the button disabled with
 * the reason). Everything else is GETs.
 */
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api, send } from './api';
import {
  DataTable, EmptyState, ErrorBanner, ErrorState, JsonView, Panel,
  PageHeading, SelectFilter, Spinner, StatusBadge, Tabs, Toolbar,
} from './components';
import type { Snapshot } from './types';
import { ShieldAlert, RefreshCw, BookOpen } from 'lucide-react';

// ------------------------------------------------------------------ types

/** One source block in an enrichment response. Every block carries a
 *  status ('known' | 'unknown'), a freshness ('fresh' | 'stale' |
 *  'unknown') and, when unknown, a reason. Known blocks carry their
 *  source's own values plus its version/date where the route returns
 *  them. */
export interface ThreatIntelBlock {
  status: string;
  reason?: string;
  freshness?: string;
  fetched_at?: string | null;
  [key: string]: unknown;
}

export interface ThreatIntelEnrichment {
  cve_id: string | null;
  advisory_id?: string;
  resolved_cve_id?: string | null;
  kev: ThreatIntelBlock;
  epss: ThreatIntelBlock;
  nvd: ThreatIntelBlock;
  cve_org: ThreatIntelBlock;
  attack: ThreatIntelBlock;
}

export interface ThreatIntelSourceState {
  rows: number;
  source_version: string | null;
  fetched_at: string | null;
  sha256: string | null;
  freshness: string;
}

export interface ThreatIntelStatus {
  sources: Record<string, ThreatIntelSourceState>;
  attack_pin: string;
  nvd_rate: string;
}

export interface ThreatIntelJob {
  id: string;
  kind: string;
  status: string;
  progress: number;
  message: string | null;
  created_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  result_id: string | null;
  error: string | null;
  cancel_requested: boolean;
}

interface GraphNode {
  type: string;
  id: string;
  kind?: string;
  label?: string;
  source_record_id?: string;
  attributes?: Record<string, unknown>;
}

interface GraphEdge {
  id: string;
  type: string;
  source: { type: string; id: string };
  target: { type: string; id: string };
  status?: string;
  freshness?: string;
}

interface SecurityGraph {
  schema_version?: number;
  scope?: string;
  inventory?: { id?: string; origin?: string; collected_at?: string; reported_gap_count?: number };
  as_of?: string;
  nodes?: GraphNode[];
  edges?: GraphEdge[];
  coverage?: Record<string, unknown>;
  coverage_notes?: string[];
  provenance_notes?: string[];
  attribution?: { binding?: string; prior_binding?: string; projection_sha256?: string };
}

interface AdvisoryRow {
  id: string;
  severity: string;
  fixedVersion: string;
  label: string;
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

function safeList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === 'string' && item.trim().length > 0);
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

function formatShortDate(value: unknown, fallback = 'unknown'): string {
  const text = safeText(value, '');
  if (!text) return fallback;
  const parsed = new Date(text);
  return Number.isNaN(parsed.getTime()) ? safeText(value, fallback) : parsed.toLocaleDateString();
}

// --------------------------------------------------------- pure helpers
// Exported so the derivation harness can assert them against the REAL
// enrichment responses captured by verify/probe_routes.py (genuine
// route output, not hand-written fixtures).

export const CVE_ID_RE = /^CVE-\d{4}-\d{4,7}$/i;
export const TECHNIQUE_ID_RE = /^T\d{4}(\.\d{3})?$/;

export function isValidCveId(value: string): boolean {
  return CVE_ID_RE.test((value || '').trim());
}

export function isValidTechniqueId(value: string): boolean {
  return TECHNIQUE_ID_RE.test((value || '').trim().toUpperCase());
}

/** A block's status: 'known' when the source has data for this CVE,
 *  'unknown' otherwise. Anything that is not a record or has no
 *  status is unknown — a malformed block never reads as data. */
export function blockStatus(block: unknown): 'known' | 'unknown' {
  return isRecord(block) && block.status === 'known' ? 'known' : 'unknown';
}

/** A block's freshness: 'fresh' | 'stale' | 'unknown'. An unparseable
 *  or absent freshness is unknown — never assumed fresh. */
export function blockFreshness(block: unknown): 'fresh' | 'stale' | 'unknown' {
  if (!isRecord(block)) return 'unknown';
  return block.freshness === 'fresh' || block.freshness === 'stale' ? block.freshness : 'unknown';
}

/** The five blocks, in display order, with their source names. */
export const SOURCE_BLOCKS = [
  { key: 'kev', name: 'CISA KEV', description: 'Known Exploited Vulnerabilities catalog' },
  { key: 'epss', name: 'FIRST EPSS', description: 'Exploit Prediction Scoring System' },
  { key: 'nvd', name: 'NVD', description: 'National Vulnerability Database record' },
  { key: 'cve_org', name: 'CVE.org', description: 'CVE program record (CNA-assigned)' },
  { key: 'attack', name: 'MITRE ATT&CK', description: 'Enterprise technique context' },
] as const;

export type SourceKey = (typeof SOURCE_BLOCKS)[number]['key'];

/** Counts across the five blocks: how many are known, how many are
 *  stale (last-good, still shown), how many are unknown. */
export function enrichmentCounts(enrichment: ThreatIntelEnrichment | null): {
  known: number; stale: number; unknown: number;
} {
  let known = 0;
  let stale = 0;
  let unknown = 0;
  for (const { key } of SOURCE_BLOCKS) {
    const block = enrichment ? (enrichment as unknown as Record<string, unknown>)[key] : null;
    if (blockStatus(block) === 'known') known += 1;
    const freshness = blockFreshness(block);
    if (freshness === 'stale') stale += 1;
    if (blockStatus(block) !== 'known' || freshness === 'unknown') unknown += 1;
  }
  return { known, stale, unknown };
}

/** The KEV display: "Listed" when the CVE is in the catalog, "Not in
 *  the catalog" when it is not. Non-membership is never rendered as
 *  "not exploited" — KEV covers a small subset of CVEs by design. */
export function kevDisplay(kev: unknown): { listed: boolean; label: string } {
  const evidence = isRecord(kev) ? kev.kev_listed : null;
  return { listed: evidence === true, label: evidence === true ? 'Listed'
    : evidence === false ? 'Not in the catalog' : 'Membership unknown' };
}

/** The EPSS display: the model probability as a percentage (0.99999
 *  -> "99.999%") and the percentile as an ordinal ("100th
 *  percentile"). Returns nulls when the block is unknown — a missing
 *  CVE simply has no score, and no number is invented for it. */
export function epssDisplay(epss: unknown): { percent: string | null; percentile: string | null } {
  if (!isRecord(epss) || blockStatus(epss) !== 'known') return { percent: null, percentile: null };
  const score = safeNumber(epss.epss);
  const percentile = safeNumber(epss.percentile);
  return {
    percent: score === null ? null : `${(score * 100).toFixed(3).replace(/\.?0+$/, '')}%`,
    percentile: percentile === null ? null : `${Math.round(percentile * 100)}th percentile`,
  };
}

/** The ADVISORY nodes of a security graph, as table rows. Only nodes
 *  of type ADVISORY are listed; anything else is not an advisory. */
export function advisoryRows(graph: SecurityGraph | null): AdvisoryRow[] {
  const nodes = Array.isArray(graph?.nodes) ? graph.nodes : [];
  return nodes
    .filter((node) => node.type === 'ADVISORY')
    .map((node) => ({
      id: safeText(node.id, 'unknown'),
      severity: safeText(node.attributes?.severity, 'unknown'),
      fixedVersion: safeText(node.attributes?.fixed_version, 'unknown'),
      label: safeText(node.label, safeText(node.id, 'unknown')),
    }))
    .sort((a, b) => a.id.localeCompare(b.id));
}

/** The status route's per-source freshness summary: how many sources
 *  are fresh, stale, or unknown. The page never presents a stale
 *  source as current. */
export function statusCounts(status: ThreatIntelStatus | null): {
  fresh: number; stale: number; unknown: number;
} {
  let fresh = 0;
  let stale = 0;
  let unknown = 0;
  const sources = status?.sources ?? {};
  for (const key of Object.keys(sources)) {
    const freshness = sources[key]?.freshness;
    if (freshness === 'fresh') fresh += 1;
    else if (freshness === 'stale') stale += 1;
    else unknown += 1;
  }
  return { fresh, stale, unknown };
}

/** The overall freshness of the status route: the worst across
 *  sources (unknown > stale > fresh), so one stale source is never
 *  hidden behind four fresh ones. */
export function statusOverall(status: ThreatIntelStatus | null): 'fresh' | 'stale' | 'unknown' {
  const counts = statusCounts(status);
  if (counts.unknown > 0) return 'unknown';
  if (counts.stale > 0) return 'stale';
  return counts.fresh > 0 ? 'fresh' : 'unknown';
}

// ------------------------------------------------------------ the page

const REFRESH_POLL_MS = 5000;
const JOB_POLL_MS = 3000;

export default function ThreatIntelligence({ id, notify, readOnly = false }: {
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
  const [tab, setTab] = useState<'advisories' | 'status'>('advisories');
  const [search, setSearch] = useState('');
  const [selectedAdvisory, setSelectedAdvisory] = useState<string | null>(null);
  const [cveInput, setCveInput] = useState('');
  const [cveError, setCveError] = useState('');
  const [enrichment, setEnrichment] = useState<ThreatIntelEnrichment | null>(null);
  const [enrichmentError, setEnrichmentError] = useState('');
  const [enrichmentLoading, setEnrichmentLoading] = useState(false);
  const [techniqueInput, setTechniqueInput] = useState('');
  const [techniqueError, setTechniqueError] = useState('');
  const [techniques, setTechniques] = useState<string[]>([]);
  const [refreshJob, setRefreshJob] = useState<ThreatIntelJob | null>(null);
  const [refreshError, setRefreshError] = useState('');
  const [refreshBusy, setRefreshBusy] = useState(false);
  const [lastSelected, setLastSelected] = useState<{ kind: 'advisory' | 'cve'; value: string } | null>(null);
  const refreshTimer = useRef<number | null>(null);
  const jobTimer = useRef<number | null>(null);
  const enrichmentRequest = useRef(0);
  const graphRequest = useRef(0);

  const advisories = useMemo(() => advisoryRows(graph), [graph]);
  const counts = useMemo(() => enrichmentCounts(enrichment), [enrichment]);
  const overall = useMemo(() => statusOverall(status), [status]);

  const loadInventories = useCallback(async () => {
    try {
      const value = await api<{ items: Snapshot[] }>('/inventories?limit=50');
      const items = Array.isArray(value.items) ? value.items : [];
      setInventories(items);
      // No inventory in the route: take the first one, the way the
      // Exposure page does — the page is useless with no inventory
      // selected, and the select still lets the user change it.
      setInventoryId((current) => {
        if (current && items.some((item) => item.id === current)) return current;
        return items.length ? items[0].id : current;
      });
    } catch (e) {
      setGraphError((e as Error).message);
    }
  }, []);

  const loadGraph = useCallback(async (invId: string, silent: boolean) => {
    const request = ++graphRequest.current;
    if (!silent) { setGraphLoading(true); setGraph(null); }
    try {
      const value = await api<SecurityGraph>(`/v4/inventories/${encodeURIComponent(invId)}/security-graph`);
      if (request !== graphRequest.current) return;
      setGraph(value);
      setGraphError('');
    } catch (e) {
      if (!silent && request === graphRequest.current) setGraphError((e as Error).message);
    } finally {
      if (request === graphRequest.current) setGraphLoading(false);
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

  const loadEnrichment = useCallback(async (kind: 'advisory' | 'cve', value: string, techniqueIds: string[]) => {
    const request = ++enrichmentRequest.current;
    setEnrichmentLoading(true);
    setEnrichmentError('');
    setEnrichment(null);
    setLastSelected({ kind, value });
    try {
      const query = techniqueIds.length
        ? `?${techniqueIds.map((t) => `technique=${encodeURIComponent(t)}`).join('&')}`
        : '';
      const path = kind === 'advisory'
        ? `/v4/threat-intel/advisories/${encodeURIComponent(value)}${query}`
        : `/v4/threat-intel/${encodeURIComponent(value)}${query}`;
      const result = await api<ThreatIntelEnrichment>(path);
      if (request !== enrichmentRequest.current) return;
      setEnrichment(result);
      setLastSelected({ kind, value });
      setSelectedAdvisory(kind === 'advisory' ? value : null);
    } catch (e) {
      if (request === enrichmentRequest.current) setEnrichmentError((e as Error).message);
    } finally {
      if (request === enrichmentRequest.current) setEnrichmentLoading(false);
    }
  }, []);

  const selectAdvisory = useCallback((advisoryId: string) => {
    setTechniqueInput('');
    setTechniqueError('');
    setTechniques([]);
    void loadEnrichment('advisory', advisoryId, []);
  }, [loadEnrichment]);

  const lookupCve = useCallback(() => {
    const value = cveInput.trim().toUpperCase();
    if (!isValidCveId(value)) {
      setCveError('Enter a CVE id, for example CVE-2021-44228.');
      return;
    }
    setCveError('');
    setTechniqueInput('');
    setTechniqueError('');
    setTechniques([]);
    void loadEnrichment('cve', value, []);
  }, [cveInput, loadEnrichment]);

  const addTechnique = useCallback(() => {
    const value = techniqueInput.trim().toUpperCase();
    if (!isValidTechniqueId(value)) {
      setTechniqueError('Enter a technique id, for example T1055.011.');
      return;
    }
    if (techniques.includes(value)) {
      setTechniqueError(`${value} is already attached.`);
      return;
    }
    if (techniques.length >= 32) {
      setTechniqueError('Attach up to 32 techniques.');
      return;
    }
    setTechniqueError('');
    const next = [...techniques, value];
    setTechniques(next);
    setTechniqueInput('');
    if (lastSelected) void loadEnrichment(lastSelected.kind, lastSelected.value, next);
  }, [techniqueInput, techniques, lastSelected, loadEnrichment]);

  const removeTechnique = useCallback((value: string) => {
    const next = techniques.filter((t) => t !== value);
    setTechniques(next);
    if (lastSelected) void loadEnrichment(lastSelected.kind, lastSelected.value, next);
  }, [techniques, lastSelected, loadEnrichment]);

  const triggerRefresh = useCallback(async () => {
    setRefreshBusy(true);
    setRefreshError('');
    try {
      const cve = enrichment?.resolved_cve_id ?? enrichment?.cve_id;
      const job = await send<ThreatIntelJob>('/v4/threat-intel/refresh', 'POST',
        typeof cve === 'string' && isValidCveId(cve) ? { cve_ids: [cve] } : {});
      setRefreshJob(job);
      notify(`Refresh queued as job ${safeShort(job.id, 12)}.`);
    } catch (e) {
      setRefreshError((e as Error).message);
    } finally {
      setRefreshBusy(false);
    }
  }, [enrichment, notify]);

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
  // cadence the Exposure and Identity pages use).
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
    let active = true;
    const timer = window.setTimeout(async () => {
      try {
        const job = await api<ThreatIntelJob>(`/jobs/${encodeURIComponent(refreshJob.id)}`);
        if (!active) return;
        setRefreshJob(job);
        if (job.status === 'succeeded' && lastSelected) {
          void loadEnrichment(lastSelected.kind, lastSelected.value, techniques);
        }
      } catch (error) {
        if (active) setRefreshError((error as Error).message);
      }
    }, JOB_POLL_MS);
    jobTimer.current = timer;
    return () => { active = false; window.clearTimeout(timer); };
  }, [refreshJob, loadStatus, loadEnrichment, lastSelected, techniques]);

  useEffect(() => () => {
    if (refreshTimer.current !== null) window.clearInterval(refreshTimer.current);
    if (jobTimer.current !== null) window.clearInterval(jobTimer.current);
  }, []);

  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    if (!query) return advisories;
    return advisories.filter((row) =>
      row.id.toLowerCase().includes(query)
      || row.severity.toLowerCase().includes(query)
      || row.fixedVersion.toLowerCase().includes(query));
  }, [advisories, search]);

  const ownerOnly = readOnly || !isOwner;
  const staleCount = counts.stale;
  const unknownCount = counts.unknown;

  const inventory = inventories.find((item) => item.id === inventoryId);
  const graphAsOf = graph?.as_of ? formatDate(graph.as_of) : 'unknown';
  const projection = graph?.attribution?.projection_sha256
    ? safeShort(graph.attribution.projection_sha256, 22)
    : 'unknown';
  const statusFresh = statusCounts(status);

  return (
    <>
      <PageHeading
        title="Threat Intelligence"
        description="Per-CVE and per-advisory enrichment from five sources — CISA KEV, FIRST EPSS, NVD, CVE.org and MITRE ATT&CK. Each source is its own block with its own freshness and source version. Nothing here is a merged score or a risk score."
        action={<button className="button" type="button" onClick={() => { if (inventoryId) void loadGraph(inventoryId, false); void loadStatus(); }}><RefreshCw size={15} /> Refresh</button>}
      />
      <ErrorBanner message={graphError} onRetry={() => { if (inventoryId) void loadGraph(inventoryId, false); }} />
      {graphLoading && !graph ? <div className="page-loading"><Spinner text="Loading the inventory graph…" /></div> : (
        <>
          <div className="metrics compact-metrics">
            <button className="metric" type="button" onClick={() => setTab('advisories')}>
              <span>Sources with data</span>
              <strong>{counts.known} / 5</strong>
              <p>{enrichment ? 'for the selected CVE or advisory' : 'select an advisory or look up a CVE'}</p>
            </button>
            <button className="metric" type="button" onClick={() => setTab('advisories')}>
              <span>Stale blocks</span>
              <strong>{staleCount}</strong>
              <p>{staleCount === 1 ? 'block is stale — last-good data' : 'blocks are stale — last-good data'}</p>
            </button>
            <button className="metric" type="button" onClick={() => setTab('advisories')}>
              <span>Unknown blocks</span>
              <strong>{unknownCount}</strong>
              <p>{unknownCount === 1 ? 'source has no data for this CVE' : 'sources have no data for this CVE'}</p>
            </button>
            <button className="metric" type="button" onClick={() => setTab('status')}>
              <span>Source status</span>
              <strong>{overall === 'fresh' ? 'Fresh' : overall === 'stale' ? 'Stale' : 'Unknown'}</strong>
              <p>{statusFresh.fresh} fresh · {statusFresh.stale} stale · {statusFresh.unknown} unknown</p>
            </button>
          </div>
          <p className="muted small">
            Inventory {inventory ? safeText(inventory.name, inventoryId ?? 'unknown') : 'unknown'}
            {graph ? ` · origin ${safeText(graph.inventory?.origin, 'unknown')} · collected ${formatDate(graph.inventory?.collected_at)} · graph as of ${graphAsOf} · projection ${projection}` : ''}
          </p>
          <div className="panel-padding">
            <SelectFilter
              label="Inventory"
              value={inventoryId ?? ''}
              onChange={(value) => { setInventoryId(value || undefined); setSelectedAdvisory(null); setEnrichment(null); setEnrichmentError(''); }}
              options={[{ value: '', label: 'Select an inventory' }, ...inventories.map((item) => ({ value: item.id, label: `${safeText(item.name, item.id)} · ${formatDate(item.created_at)}` }))]}
            />
          </div>
          <Panel>
            <Tabs
              tabs={[
                { key: 'advisories', name: 'Advisories', count: advisories.length },
                { key: 'status', name: 'Source status' },
              ]}
              active={tab}
              onChange={(key) => setTab(key as 'advisories' | 'status')}
            />
            {tab === 'advisories' && (
              <>
                <div className="panel-padding">
                  <h3 className="section-title">Look up a CVE</h3>
                  <p className="muted small">Enter a CVE id to load its enrichment directly, whether or not it appears in this inventory. The enrichment is a read-time join on the CVE id over the threat-intel cache.</p>
                  <div className="field-row">
                    <label htmlFor="ti-cve">CVE id</label>
                    <input
                      id="ti-cve"
                      type="text"
                      value={cveInput}
                      onChange={(e) => { setCveInput(e.target.value); setCveError(''); }}
                      onKeyDown={(e) => { if (e.key === 'Enter') lookupCve(); }}
                      placeholder="CVE-2021-44228"
                      aria-label="CVE id"
                    />
                    <button className="button" type="button" onClick={lookupCve}>Look up</button>
                  </div>
                  {cveError ? <p className="error-text" role="alert">{cveError}</p> : null}
                </div>
                <Panel title="Advisories in this inventory" subtitle="Advisory nodes from the inventory security graph. Select one to load its enrichment — the advisory route resolves its CVE alias server-side.">
                  <Toolbar
                    search={{ value: search, onChange: setSearch, placeholder: 'Search advisory, severity, fixed version' }}
                    resultCount={`${filtered.length} shown`}
                  />
                  <DataTable<AdvisoryRow>
                    columns={[
                      { key: 'id', header: 'Advisory', render: (row) => <span className="mono">{row.id}</span>, sortValue: (row) => row.id },
                      { key: 'severity', header: 'Severity', render: (row) => <StatusBadge value={row.severity} />, sortValue: (row) => row.severity },
                      { key: 'fixedVersion', header: 'Fixed version', render: (row) => safeText(row.fixedVersion, 'unknown'), sortValue: (row) => row.fixedVersion },
                      { key: 'resolved', header: 'Resolved CVE', render: (row) => (selectedAdvisory === row.id && enrichment?.resolved_cve_id ? safeText(enrichment.resolved_cve_id) : '—'), sortValue: (row) => (selectedAdvisory === row.id && enrichment?.resolved_cve_id ? safeText(enrichment.resolved_cve_id, '') : '') },
                    ]}
                    rows={filtered}
                    onRowClick={(row) => selectAdvisory(row.id)}
                    emptyTitle="No advisories in this inventory"
                    emptyDescription="This inventory's security graph has no ADVISORY nodes. Enrichment is per CVE — use the CVE lookup above."
                  />
                </Panel>
                <div className="panel-padding">
                  <h3 className="section-title">Enrichment</h3>
                  {enrichmentLoading ? <div className="page-loading"><Spinner text="Loading enrichment…" /></div> : null}
                  {enrichmentError ? <ErrorState message={`Enrichment could not be loaded: ${enrichmentError}`} /> : null}
                  {!enrichment && !enrichmentLoading && !enrichmentError ? (
                    <EmptyState
                      icon={<ShieldAlert size={26} />}
                      title="No CVE selected"
                      description="Select an advisory above, or look up a CVE id. Each source block then shows its own data, freshness and source version — or says unknown with the reason."
                    />
                  ) : null}
                  {enrichment ? (
                    <EnrichmentInspector
                      enrichment={enrichment}
                      techniques={techniques}
                      techniqueInput={techniqueInput}
                      techniqueError={techniqueError}
                      onTechniqueInput={setTechniqueInput}
                      onTechniqueError={setTechniqueError}
                      onAddTechnique={addTechnique}
                      onRemoveTechnique={removeTechnique}
                    />
                  ) : null}
                </div>
              </>
            )}
            {tab === 'status' && (
              <SourceStatusPanel
                status={status}
                statusError={statusError}
                ownerOnly={ownerOnly}
                refreshBusy={refreshBusy}
                refreshJob={refreshJob}
                refreshError={refreshError}
                onRefresh={triggerRefresh}
                onRetryStatus={loadStatus}
              />
            )}
          </Panel>
        </>
      )}
    </>
  );
}

// ------------------------------------------------- enrichment inspector

function BlockShell({ name, description, version, block, children }: {
  name: string; description: string; version?: string; block: unknown; children: React.ReactNode;
}) {
  const freshness = blockFreshness(block);
  const status = blockStatus(block);
  return (
    <Panel
      title={name}
      subtitle={`${description}${version ? ` · ${version}` : ''}`}
      action={<StatusBadge value={status === 'known' ? freshness : 'unknown'} />}
    >
      {children}
    </Panel>
  );
}

function UnknownNote({ block, note }: { block: unknown; note: string }) {
  const reason = isRecord(block) ? safeText(block.reason, 'No data for this CVE.') : 'No data for this CVE.';
  return (
    <div className="gap-card">
      <ShieldAlert size={16} />
      <div>
        <strong>{reason}</strong>
        <p>{note}</p>
      </div>
    </div>
  );
}

function EnrichmentInspector({ enrichment, techniques, techniqueInput, techniqueError, onTechniqueInput, onTechniqueError, onAddTechnique, onRemoveTechnique }: {
  enrichment: ThreatIntelEnrichment;
  techniques: string[];
  techniqueInput: string;
  techniqueError: string;
  onTechniqueInput: (value: string) => void;
  onTechniqueError: (value: string) => void;
  onAddTechnique: () => void;
  onRemoveTechnique: (value: string) => void;
}) {
  const kev = enrichment.kev;
  const epss = enrichment.epss;
  const nvd = enrichment.nvd;
  const cveOrg = enrichment.cve_org;
  const attack = enrichment.attack;
  const kevInfo = kevDisplay(kev);
  const epssInfo = epssDisplay(epss);
  const cveId = safeText(enrichment.cve_id, safeText(enrichment.resolved_cve_id, 'unknown'));
  const advisoryId = enrichment.advisory_id ? safeText(enrichment.advisory_id, '') : '';
  const attackTechniques = isRecord(attack) && Array.isArray(attack.techniques) ? attack.techniques : [];

  return (
    <div>
      <div className="finding-heading">
        <h3>{cveId}</h3>
        <StatusBadge value={enrichmentCounts(enrichment).unknown ? 'unknown' : enrichmentCounts(enrichment).stale ? 'stale' : 'fresh'} />
      </div>
      {advisoryId ? <p className="muted small">Advisory {advisoryId}{enrichment.resolved_cve_id ? ` · resolved to ${safeText(enrichment.resolved_cve_id)}` : ''}</p> : null}
      <p className="muted small">
        Each block below is one source's own data, with its own freshness and source version. No block is combined
        into a score — KEV membership, an EPSS probability, a CVSS base score and ATT&CK technique context are four
        different kinds of fact.
      </p>

      <BlockShell name="CISA KEV" description="Known Exploited Vulnerabilities catalog" block={kev}>
        {blockStatus(kev) === 'known' ? (
          <dl className="definition-list">
            <div><dt>Listed</dt><dd>{kevInfo.label}</dd></div>
            <div><dt>Date added</dt><dd>{formatShortDate(kev.date_added)}</dd></div>
            <div><dt>Due date</dt><dd>{formatShortDate(kev.due_date)} — CISA's remediation deadline for federal agencies, not ours</dd></div>
            <div><dt>Known ransomware campaign use</dt><dd>{safeText(kev.known_ransomware_campaign_use, 'unknown')}</dd></div>
            <div><dt>Vendor / product</dt><dd>{safeText(kev.vendor_project, 'unknown')} / {safeText(kev.product, 'unknown')}</dd></div>
            <div><dt>CWEs</dt><dd>{safeList(kev.cwes).length ? safeList(kev.cwes).join(', ') : 'none listed'}</dd></div>
            <div><dt>Catalog freshness</dt><dd>{safeText(kev.freshness, 'unknown')}{kev.fetched_at ? ` · fetched ${formatDate(kev.fetched_at)}` : ''}</dd></div>
          </dl>
        ) : (
          <UnknownNote
            block={kev}
            note={kevInfo.label}
          />
        )}
      </BlockShell>

      <BlockShell name="FIRST EPSS" description="Exploit Prediction Scoring System" version={isRecord(epss) ? safeText(epss.model_version, '') : ''} block={epss}>
        {blockStatus(epss) === 'known' ? (
          <dl className="definition-list">
            <div><dt>Model probability</dt><dd>{epssInfo.percent ?? 'unknown'} — the probability this CVE is exploited in the wild in the next 30 days</dd></div>
            <div><dt>Percentile</dt><dd>{epssInfo.percentile ?? 'unknown'}</dd></div>
            <div><dt>Model version</dt><dd>{safeText(epss.model_version, 'unknown')}</dd></div>
            <div><dt>Score date</dt><dd>{formatShortDate(epss.score_date)}</dd></div>
            <div><dt>Freshness</dt><dd>{safeText(epss.freshness, 'unknown')}{epss.fetched_at ? ` · fetched ${formatDate(epss.fetched_at)}` : ''}</dd></div>
          </dl>
        ) : (
          <UnknownNote block={epss} note="A missing CVE simply has no EPSS score. No number is invented for it, and the absence is not a low probability." />
        )}
        <p className="muted small">EPSS is a probability from FIRST's published model, not an observation of exploitation and not a risk score. It must not be combined with CVSS, KEV or severity into a single number.</p>
      </BlockShell>

      <BlockShell name="NVD" description="National Vulnerability Database record" block={nvd}>
        {blockStatus(nvd) === 'known' ? (
          <dl className="definition-list">
            <div><dt>Published</dt><dd>{formatShortDate(nvd.published)}</dd></div>
            <div><dt>Last modified</dt><dd>{formatShortDate(nvd.last_modified)}</dd></div>
            <div><dt>Status</dt><dd>{safeText(nvd.vuln_status, 'unknown')}</dd></div>
            <div><dt>Description</dt><dd>{safeText(nvd.description, 'unknown')}</dd></div>
            {isRecord(nvd.cvss) ? (
              <>
                <div><dt>CVSS vector</dt><dd><span className="mono">{safeText(nvd.cvss.vector, 'unknown')}</span></dd></div>
                <div><dt>CVSS base score</dt><dd>{safeText(nvd.cvss.base_score, 'unknown')} ({safeText(nvd.cvss.base_severity, 'unknown')})</dd></div>
              </>
            ) : null}
            <div><dt>CWEs</dt><dd>{safeList(nvd.cwes).length ? safeList(nvd.cwes).join(', ') : 'none listed'}</dd></div>
            <div><dt>CPE vulnerable criteria</dt><dd>{safeList(nvd.cpe_vulnerable_criteria).length ? safeList(nvd.cpe_vulnerable_criteria).join(', ') : 'none — applicability unknown where no computable range exists'}</dd></div>
            <div><dt>Freshness</dt><dd>{safeText(nvd.freshness, 'unknown')}{nvd.fetched_at ? ` · fetched ${formatDate(nvd.fetched_at)}` : ''}</dd></div>
          </dl>
        ) : (
          <UnknownNote block={nvd} note="No NVD record for this CVE does not mean there is no vulnerability — CVE.org may still hold the record, and vice versa." />
        )}
      </BlockShell>

      <BlockShell name="CVE.org" description="CVE program record (CNA-assigned)" block={cveOrg}>
        {blockStatus(cveOrg) === 'known' ? (
          <dl className="definition-list">
            <div><dt>State</dt><dd>{safeText(cveOrg.state, 'unknown')}</dd></div>
            <div><dt>Assigner</dt><dd>{safeText(cveOrg.assigner, 'unknown')}</dd></div>
            <div><dt>Title</dt><dd>{safeText(cveOrg.title, 'unknown')}</dd></div>
            <div><dt>Date published</dt><dd>{formatShortDate(cveOrg.date_published)}</dd></div>
            <div><dt>Date updated</dt><dd>{formatShortDate(cveOrg.date_updated)}</dd></div>
            <div><dt>Description</dt><dd>{safeText(cveOrg.description, 'unknown')}</dd></div>
            <div><dt>Affected ranges computable</dt><dd>{cveOrg.affected_ranges_computable === true ? 'Yes' : cveOrg.affected_ranges_computable === false ? 'No — applicability unknown where no computable range exists' : 'unknown'}</dd></div>
            <div><dt>Freshness</dt><dd>{safeText(cveOrg.freshness, 'unknown')}{cveOrg.fetched_at ? ` · fetched ${formatDate(cveOrg.fetched_at)}` : ''}</dd></div>
          </dl>
        ) : (
          <UnknownNote block={cveOrg} note="No CVE.org record for this CVE does not mean there is no vulnerability — NVD may still hold the record, and vice versa." />
        )}
      </BlockShell>

      <BlockShell name="MITRE ATT&CK" description="Enterprise technique context" block={attack}>
        {blockStatus(attack) === 'known' && attackTechniques.length > 0 ? (
          <div>
            {attackTechniques.map((technique) => {
              const t = isRecord(technique) ? technique : {};
              return (
                <dl className="definition-list" key={safeText(t.id, 'technique')}>
                  <div><dt>Technique</dt><dd>{safeText(t.id, 'unknown')} — {safeText(t.name, 'unknown')}</dd></div>
                  <div><dt>Tactics</dt><dd>{safeList(t.tactics).length ? safeList(t.tactics).join(', ') : 'none listed'}</dd></div>
                  <div><dt>Platforms</dt><dd>{safeList(t.platforms).length ? safeList(t.platforms).join(', ') : 'none listed'}</dd></div>
                  <div><dt>Mitigations</dt><dd>{safeList(t.mitigations).length ? safeList(t.mitigations).join(', ') : 'none listed'}</dd></div>
                </dl>
              );
            })}
            <p className="muted small">Freshness {safeText(attack.freshness, 'unknown')}</p>
          </div>
        ) : (
          <UnknownNote
            block={attack}
            note="ATT&CK does not attribute to CVEs. Techniques attach only where one is already named — from a scan, a detection, or a cited reference. No technique is inferred from a CVE by name or keyword."
          />
        )}
        <div className="panel-padding">
          <h3 className="section-title">Attach a technique</h3>
          <p className="muted small">Type a technique id (for example T1055.011) that this finding already names. The enrichment is re-fetched with that technique attached — never guessed from the CVE.</p>
          <div className="field-row">
            <label htmlFor="ti-technique">Technique id</label>
            <input
              id="ti-technique"
              type="text"
              value={techniqueInput}
              onChange={(e) => { onTechniqueInput(e.target.value); onTechniqueError(''); }}
              onKeyDown={(e) => { if (e.key === 'Enter') onAddTechnique(); }}
              placeholder="T1055.011"
              aria-label="ATT&CK technique id"
            />
            <button className="button" type="button" onClick={onAddTechnique}>Attach</button>
          </div>
          {techniqueError ? <p className="error-text" role="alert">{techniqueError}</p> : null}
          {techniques.length ? (
            <p className="muted small">
              Attached:{' '}
              {techniques.map((t) => (
                <span key={t}>
                  <button className="button small-button" type="button" onClick={() => onRemoveTechnique(t)} aria-label={`Remove ${t}`}>{t} ×</button>{' '}
                </span>
              ))}
            </p>
          ) : null}
        </div>
      </BlockShell>

      <div className="panel-padding">
        <h3 className="section-title">Raw enrichment</h3>
        <JsonView value={enrichment} title="Threat-intel enrichment" />
      </div>
    </div>
  );
}

// ------------------------------------------------- source status panel

function SourceStatusPanel({ status, statusError, ownerOnly, refreshBusy, refreshJob, refreshError, onRefresh, onRetryStatus }: {
  status: ThreatIntelStatus | null;
  statusError: string;
  ownerOnly: boolean;
  refreshBusy: boolean;
  refreshJob: ThreatIntelJob | null;
  refreshError: string;
  onRefresh: () => void;
  onRetryStatus: () => void;
}) {
  const counts = statusCounts(status);
  const rows = status
    ? Object.keys(status.sources).sort().map((key) => ({ key, ...status.sources[key] }))
    : [];
  return (
    <div className="panel-padding">
      <h3 className="section-title">Source status</h3>
      <ErrorBanner message={statusError} onRetry={onRetryStatus} />
      {status ? (
        <>
          <div className="metrics compact-metrics">
            <div className="metric"><span>Fresh sources</span><strong>{counts.fresh}</strong><p>cached within their bound</p></div>
            <div className="metric"><span>Stale sources</span><strong>{counts.stale}</strong><p>last-good data, marked stale</p></div>
            <div className="metric"><span>Unknown sources</span><strong>{counts.unknown}</strong><p>never fetched</p></div>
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
            <div><dt>NVD rate</dt><dd>{safeText(status.nvd_rate, 'unknown')}</dd></div>
          </dl>
        </>
      ) : (
        <EmptyState
          icon={<BookOpen size={26} />}
          title="Source status unavailable"
          description="The status route did not return. The enrichment blocks above still show each source's own freshness."
        />
      )}
      <div className="panel-padding">
        <h3 className="section-title">Refresh</h3>
        {ownerOnly ? (
          <p className="muted small" role="note">Only the workspace owner can trigger a refresh. Collaborators can inspect the enrichment and the source status.</p>
        ) : null}
        <button className="button" type="button" onClick={onRefresh} disabled={ownerOnly || refreshBusy}>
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
    </div>
  );
}
