/**
 * Identity Security — the second of the nine approved P7 pages.
 *
 * An operational page that answers "who are the identities in this
 * inventory, and what can each one reach?" for ONE inventory's security
 * graph. It consumes the genuine projection from
 * GET /api/v4/inventories/{id}/security-graph (nodes, edges, provenance,
 * coverage, attribution, freshness) and derives identity findings from
 * stored edges only:
 *
 *   CONTRACT --RECOVERS_VIA--> PRINCIPAL, and the contract's
 *   CONTRACT --PROTECTS--> RESOURCE edges as the principal's reach
 *   (a derived two-hop reach through the contract — labelled "via
 *   contract", never presented as a direct edge from the principal).
 *
 * What this page does NOT do (no P3 attack-path engine exists yet):
 * Mac service identities are projected from verified collector records.
 * The Services tab shows available accounts and supporting collection edges.
 * - No permissions. A PRINCIPAL node carries only the ARN (id) and the
 *   name (label) — no identity_policies, permissions_boundary,
 *   trust_policy or session_policies. The page shows WHO the identity
 *   is and WHAT it can reach through recovery contracts, never what it
 *   is allowed to do. That needs the graph to project principal policy
 *   attributes (see the notes).
 * - No multi-hop reach. The blast-radius query (/api/impact) is
 *   single-hop by design (depth > 1 is a 422), and this page reports
 *   exactly that — one hop, labelled as such. A principal's protected
 *   resources are a second hop through its contracts and are labelled
 *   "via contract".
 * - No identity risk score. Principals have no severity; the page never
 *   invents a score, a rating, or a "risk" number.
 * - No claim beyond the graph. A principal with no RECOVERS_VIA edge
 *   is reported as "no recovery contract in this graph", never as
 *   "has no access" in absolute terms. Stale, superseded and
 *   invalidated edges are shown as such, never dropped as "no link".
 * - No decorative metrics. Every number on the page is a count of real
 *   graph items, and the coverage strip's numbers are clickable filters.
 *
 * Styling follows the existing design system only (components.tsx +
 * design-system/components.tsx + styles.css tokens). No new CSS classes.
 * Light and dark themes come from the [data-theme] tokens, as on every
 * other page.
 *
 * G1 hardening: the graph response is untrusted input — labels can be
 * null, attributes can be missing, arrays can be malformed. Every field
 * routes through the safe helpers below, so a malformed graph renders an
 * inspectable "unknown" instead of unmounting the page.
 *
 * Wiring (for the main chat / App.tsx): add an "Identity Security" nav
 * item (Operate group, after Exposure Management) and a route
 * `route.page === 'identity' && <IdentitySecurity id={route.id}
 * notify={notify} />`. The page takes no readOnly prop — it performs no
 * mutation, so there is nothing to disable for reviewers. It fetches its
 * own inventory list, so it needs no props from App beyond the optional
 * id. The graph types exported here belong in types.ts when the page
 * lands; they live here so the file is self-contained.
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, KeyRound, RefreshCw } from 'lucide-react';
import { api } from './api';
import { DataTable, date, DependencyGraph, EmptyState, ErrorBanner, ErrorState, JsonView, PageHeading, Panel, SelectFilter, Spinner, StatusBadge, Tabs, Toolbar, label, short } from './components';
import type { GraphEdge as DsGraphEdge, GraphNode as DsGraphNode } from './components';
import type { Snapshot } from './types';

/* ---------- Graph response types (GET /api/v4/inventories/{id}/security-graph) ---------- */

export interface GraphNode {
  type: string; id: string; kind: string | null; label: string | null;
  source_record_id: string; attributes?: Record<string, unknown>;
}
export interface GraphEdgeProvenance {
  classification: string; producer: string; producer_ref: string | null;
  evidence_kind: string; evidence_id: string;
  first_recorded_at: string | null; last_verified_at: string | null;
}
export interface GraphEdge {
  id: string; type: string;
  source: { type: string; id: string }; target: { type: string; id: string };
  status: string; freshness: string; provenance: GraphEdgeProvenance;
}
export interface GraphCoverage {
  declared_relationships: number; projected_relationships: number;
  out_of_scope_relationships: number; unresolved_relationships: number;
  unprojectable_nodes: number; duplicate_node_records: number;
  unpromoted_relationships: number;
}
export interface SecurityGraph {
  schema_version: number; scope: string;
  inventory: { id: string; origin: string | null; collected_at: string | null; reported_gap_count: number };
  as_of: string; nodes: GraphNode[]; edges: GraphEdge[];
  coverage: GraphCoverage; coverage_notes: string; provenance_notes: string;
  attribution: { binding: string; prior_binding: string; projection_sha256: string };
}
/** GET /api/impact?entity_type=&entity_id=&depth=1 — single hop only. */
export interface ImpactEdge {
  id: string; rel_type: string; direction: 'incoming' | 'outgoing';
  source: { type: string; id: string }; target: { type: string; id: string };
  status: string; freshness: string; last_verified_at: string | null;
  stale_after_seconds: number | null; producer: string;
  evidence_id: string; evidence_kind: string; invalidation_reason: string | null;
}
export interface ImpactResult {
  entity: { type: string; id: string }; generated_at: string;
  edges: ImpactEdge[];
  affected: Record<string, string[]>;
  unknown: { missing_link: string; reason: string; would_need: string }[];
  advisory_freshness?: string;
}

/* ---------- Safe helpers (G1 hardening, DataSources style) ---------- */

export function safeText(value: unknown, fallback = '—'): string {
  return typeof value === 'string' && value ? value : fallback;
}
export function safeShort(value: unknown, length = 42): string {
  return typeof value === 'string' ? short(value, length) : '—';
}
export function safeLabel(value: unknown): string {
  return typeof value === 'string' && value ? label(value) : 'Unknown';
}
export function formatCount(value: unknown, fallback = 0): string {
  return typeof value === 'number' && Number.isFinite(value) ? value.toLocaleString() : String(fallback);
}
function asArray<T>(value: unknown): T[] {
  return Array.isArray(value) ? value as T[] : [];
}
function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
}
function nodeAttr(node: GraphNode | null | undefined, key: string): unknown {
  return node ? asRecord(node.attributes)[key] : undefined;
}
function attrText(node: GraphNode | null | undefined, key: string, fallback = '—'): string {
  return safeText(nodeAttr(node, key), fallback);
}

/* ---------- Freshness rank ---------- */

const FRESHNESS_RANK: Record<string, number> = { invalidated: 4, superseded: 3, stale: 2, fresh: 1 };
export function freshnessRank(value: unknown): number {
  return typeof value === 'string' ? (FRESHNESS_RANK[value] ?? 0) : 0;
}

/* ---------- Identity derivation (pure: graph in, findings out) ---------- */

export interface FindingContract {
  contract: GraphNode; recoversViaEdges: GraphEdge[];
  resources: GraphNode[];
}
export interface IdentityFinding {
  /** Row key: the principal ARN (the graph's PRINCIPAL node id). */
  id: string;
  principal: GraphNode | null;
  contracts: FindingContract[];
  /** Resources the principal reaches through its contracts (two hops,
   *  always labelled "via contract" — never a direct edge). */
  resources: GraphNode[];
  /** Worst freshness across every edge in the finding's chain. A
   *  principal with no chain edges has worst freshness "unknown". */
  worstFreshness: string;
  freshnessCounts: Record<string, number>;
  provenanceClasses: string[];
  firstRecordedAt: string | null; lastVerifiedAt: string | null;
  edgeCount: number;
}

function nodeKey(type: string, id: string): string {
  return `${type}|${id}`;
}

/**
 * Derive identity findings from a security-graph response. One finding
 * per PRINCIPAL node — every identity in the graph is listed, including
 * one with no RECOVERS_VIA edge (it is an identity with no recorded
 * recovery role, and the table says exactly that). The chain is followed
 * over stored edges only, one hop at a time, and every hop is kept in
 * the finding so the inspector can cite it:
 * contract --RECOVERS_VIA--> principal, contract --PROTECTS--> resource.
 * Nothing is inferred.
 */
export function deriveIdentityFindings(graph: SecurityGraph): IdentityFinding[] {
  const nodes = asArray<GraphNode>(graph.nodes);
  const edges = asArray<GraphEdge>(graph.edges);
  const byKey = new Map<string, GraphNode>();
  for (const n of nodes) {
    if (typeof n?.type === 'string' && typeof n?.id === 'string') byKey.set(nodeKey(n.type, n.id), n);
  }
  const recoversViaByPrincipal = new Map<string, GraphEdge[]>();
  const protectsByContract = new Map<string, GraphEdge[]>();
  for (const e of edges) {
    if (!e || typeof e.type !== 'string' || !e.source || !e.target) continue;
    if (e.type === 'RECOVERS_VIA' && e.source.type === 'CONTRACT' && e.target.type === 'PRINCIPAL') {
      const list = recoversViaByPrincipal.get(e.target.id) ?? [];
      list.push(e); recoversViaByPrincipal.set(e.target.id, list);
    } else if (e.type === 'PROTECTS' && e.source.type === 'CONTRACT' && e.target.type === 'RESOURCE') {
      const list = protectsByContract.get(e.source.id) ?? [];
      list.push(e); protectsByContract.set(e.source.id, list);
    }
  }
  const principalIds = [...new Set(
    nodes.filter(n => n?.type === 'PRINCIPAL' && typeof n.id === 'string').map(n => n.id),
  )].sort((a, b) => a.localeCompare(b));
  const findings: IdentityFinding[] = [];
  for (const principalId of principalIds) {
    const principal = byKey.get(nodeKey('PRINCIPAL', principalId)) ?? null;
    const recoversViaEdges = recoversViaByPrincipal.get(principalId) ?? [];
    const contracts: FindingContract[] = [];
    const resourceKeys = new Set<string>();
    const chainEdges: GraphEdge[] = [...recoversViaEdges];
    for (const edge of recoversViaEdges) {
      const contract = byKey.get(nodeKey('CONTRACT', edge.source.id));
      if (!contract) continue;
      const protectsEdges = protectsByContract.get(edge.source.id) ?? [];
      const resources: GraphNode[] = [];
      for (const pe of protectsEdges) {
        const resource = byKey.get(nodeKey('RESOURCE', pe.target.id));
        if (resource) { resources.push(resource); resourceKeys.add(nodeKey('RESOURCE', pe.target.id)); }
      }
      chainEdges.push(...protectsEdges);
      const seen = new Set<string>();
      const uniqueResources = resources.filter(r => {
        const k = nodeKey('RESOURCE', r.id);
        if (seen.has(k)) return false;
        seen.add(k); return true;
      });
      contracts.push({ contract, recoversViaEdges: recoversViaEdges.filter(r => r.source.id === edge.source.id), resources: uniqueResources });
    }
    const resources = [...resourceKeys].map(k => byKey.get(k)!).filter(Boolean);
    const freshnessCounts: Record<string, number> = {};
    let worst = 'unknown';
    let worstRank = 0;
    let firstRecordedAt: string | null = null;
    let lastVerifiedAt: string | null = null;
    const provenanceClasses = new Set<string>();
    for (const e of chainEdges) {
      const f = typeof e.freshness === 'string' ? e.freshness : 'unknown';
      freshnessCounts[f] = (freshnessCounts[f] ?? 0) + 1;
      const rank = freshnessRank(f);
      if (rank > worstRank) { worstRank = rank; worst = f; }
      const p = e.provenance;
      if (p && typeof p.classification === 'string') provenanceClasses.add(p.classification);
      if (typeof p?.first_recorded_at === 'string' && (!firstRecordedAt || p.first_recorded_at < firstRecordedAt)) firstRecordedAt = p.first_recorded_at;
      if (typeof p?.last_verified_at === 'string' && (!lastVerifiedAt || p.last_verified_at > lastVerifiedAt)) lastVerifiedAt = p.last_verified_at;
    }
    findings.push({
      id: principalId, principal, contracts, resources,
      worstFreshness: worst, freshnessCounts,
      provenanceClasses: [...provenanceClasses].sort(),
      firstRecordedAt, lastVerifiedAt, edgeCount: chainEdges.length,
    });
  }
  return findings;
}

/** The identity subgraph for DependencyGraph: principals, their recovery
 *  contracts, and the resources those contracts protect — real nodes and
 *  edges only. Node tone: principal amber (the subject of the page),
 *  contract and protected resource green. */
export function identitySubgraph(graph: SecurityGraph, findings: IdentityFinding[]): { nodes: DsGraphNode[]; edges: DsGraphEdge[] } {
  const nodes = asArray<GraphNode>(graph.nodes);
  const edges = asArray<GraphEdge>(graph.edges);
  const byKey = new Map<string, GraphNode>();
  for (const n of nodes) {
    if (typeof n?.type === 'string' && typeof n?.id === 'string') byKey.set(nodeKey(n.type, n.id), n);
  }
  const keepNodes = new Set<string>();
  const keepEdges = new Set<string>();
  for (const f of findings) {
    keepNodes.add(nodeKey('PRINCIPAL', f.id));
    for (const c of f.contracts) {
      keepNodes.add(nodeKey('CONTRACT', c.contract.id));
      for (const r of c.resources) keepNodes.add(nodeKey('RESOURCE', r.id));
    }
  }
  for (const e of edges) {
    if (!e || typeof e.type !== 'string' || !e.source || !e.target) continue;
    const sk = nodeKey(e.source.type, e.source.id);
    const tk = nodeKey(e.target.type, e.target.id);
    if (keepNodes.has(sk) && keepNodes.has(tk)) keepEdges.add(e.id);
  }
  const dsNodes: DsGraphNode[] = [...keepNodes].map(k => {
    const n = byKey.get(k)!;
    let tone: DsGraphNode['tone'] = 'neutral';
    let detail = safeText(n.kind ?? n.type);
    if (n.type === 'PRINCIPAL') {
      tone = 'warn';
      const contractCount = findings.find(f => f.id === n.id)?.contracts.length ?? 0;
      detail = contractCount ? `Recovery role: ${contractCount} contract${contractCount === 1 ? '' : 's'}` : 'No recovery contract in this graph';
    } else if (n.type === 'CONTRACT') {
      tone = 'good';
      detail = 'Recovers via a principal in this graph';
    } else if (n.type === 'RESOURCE') {
      tone = 'good';
      detail = 'Protected by a contract in this graph';
    }
    return {
      id: n.id, label: safeText(n.label, n.id), kind: safeLabel(n.kind ?? n.type),
      tone, detail,
    };
  });
  const dsEdges: DsGraphEdge[] = edges
    .filter(e => keepEdges.has(e.id))
    .map(e => ({ source: e.source.id, target: e.target.id, kind: e.type }));
  return { nodes: dsNodes, edges: dsEdges };
}

/** Stale edges in the whole graph (for the coverage strip + the stale filter). */
export function staleEdgeCount(graph: SecurityGraph): number {
  return asArray<GraphEdge>(graph.edges).filter(e => e?.freshness === 'stale').length;
}

/* ---------- Page ---------- */

const PROVENANCE_OPTIONS = ['observed', 'imported_declaration', 'derived_fact', 'assumption', 'unknown'];
const FRESHNESS_OPTIONS = ['fresh', 'stale', 'superseded', 'invalidated'];
const IMPACT_BUCKETS: { key: string; label: string }[] = [
  { key: 'components', label: 'Components' },
  { key: 'scans', label: 'SBOM scans' },
  { key: 'releases', label: 'Releases' },
  { key: 'workloads', label: 'Workloads' },
  { key: 'contracts', label: 'Contracts' },
  { key: 'analyses', label: 'Assessments' },
];

export function serviceIdentityEvidence(graph: SecurityGraph | null) {
  const serviceNodes = graph?.nodes.filter(node => node?.type === 'SERVICE_IDENTITY' && typeof node.id === 'string') ?? [];
  const sourceLabels = new Map(graph?.nodes
    .filter(node => node?.type === 'DATA_SOURCE')
    .map(node => [node.id, safeText(node.label, node.id)]));
  const serviceSources = new Map<string, string[]>();
  for (const edge of graph?.edges ?? []) {
    if (edge?.type !== 'COLLECTED_FROM' || edge.source?.type !== 'SERVICE_IDENTITY'
        || edge.target?.type !== 'DATA_SOURCE' || edge.provenance?.evidence_kind !== 'collection_run') continue;
    const source = sourceLabels.get(edge.target.id);
    if (!source) continue;
    const sources = serviceSources.get(edge.source.id) ?? [];
    sources.push(`${source} · ${safeLabel(edge.freshness)}`);
    serviceSources.set(edge.source.id, sources);
  }
  return { serviceNodes, serviceSources };
}

export default function IdentitySecurity({ id, notify }: {
  id?: string; notify: (message: string) => void;
}) {
  const [inventories, setInventories] = useState<Snapshot[]>([]);
  const [invLoading, setInvLoading] = useState(true);
  const [invError, setInvError] = useState('');
  const [selectedId, setSelectedId] = useState(id ?? '');
  const [graph, setGraph] = useState<SecurityGraph | null>(null);
  const [graphLoading, setGraphLoading] = useState(false);
  const [graphError, setGraphError] = useState('');
  const [graphVersion, setGraphVersion] = useState(0);
  const [tab, setTab] = useState('principals');
  const [search, setSearch] = useState('');
  const [freshnessFilter, setFreshnessFilter] = useState('');
  const [provenanceFilter, setProvenanceFilter] = useState('');
  const [selectedFindingId, setSelectedFindingId] = useState('');
  const [selectedGraphNodeId, setSelectedGraphNodeId] = useState<string | null>(null);
  const [impact, setImpact] = useState<ImpactResult | null>(null);
  const [impactLoading, setImpactLoading] = useState(false);
  const [impactError, setImpactError] = useState('');

  const loadInventories = useCallback(async (signal?: AbortSignal) => {
    setInvLoading(true); setInvError('');
    try {
      const result = await api<{ items: Snapshot[] }>('/inventories?limit=50', { signal });
      const items = asArray<Snapshot>(result.items);
      setInventories(items);
      if (!selectedId && items.length) setSelectedId(items[0].id);
      else if (selectedId && !items.some(s => s.id === selectedId) && items.length) setSelectedId(items[0].id);
    } catch (e) {
      if ((e as Error).name !== 'AbortError') setInvError((e as Error).message);
    } finally { setInvLoading(false); }
  }, [selectedId]);
  useEffect(() => {
    const controller = new AbortController();
    void loadInventories(controller.signal);
    return () => controller.abort();
  }, [loadInventories]);

  const loadGraph = useCallback(async (inventoryId: string, silent = false, signal?: AbortSignal) => {
    if (!inventoryId) { setGraph(null); return; }
    if (!silent) { setGraphLoading(true); setGraphError(''); }
    try {
      const result = await api<SecurityGraph>(`/v4/inventories/${encodeURIComponent(inventoryId)}/security-graph`, { signal });
      // Coerce the envelope so a malformed response renders an empty graph,
      // never a crash: nodes/edges/coverage are the only fields the page
      // dereferences, and each is guarded again at use.
      setGraph({
        ...result,
        nodes: asArray<GraphNode>(result?.nodes),
        edges: asArray<GraphEdge>(result?.edges),
        coverage: {
          declared_relationships: 0, projected_relationships: 0, out_of_scope_relationships: 0,
          unresolved_relationships: 0, unprojectable_nodes: 0, duplicate_node_records: 0,
          unpromoted_relationships: 0, ...asRecord(result?.coverage),
        } as GraphCoverage,
      });
      setGraphError('');
    } catch (e) {
      if ((e as Error).name !== 'AbortError' && !silent) {
        setGraphError((e as Error).message);
        setGraph(null);
        notify((e as Error).message);
      }
    } finally { if (!silent) setGraphLoading(false); }
  }, [notify]);
  useEffect(() => {
    if (!selectedId) return;
    const controller = new AbortController();
    void loadGraph(selectedId, false, controller.signal);
    return () => controller.abort();
  }, [selectedId, graphVersion, loadGraph]);
  // Silent 5 s visible-tab refresh, the same interval App.tsx uses for the
  // overview — the graph is a live projection, so a stale view is a wrong
  // view. A silent refetch never unmounts the principals table or the
  // inspector; on failure the last good graph stays on screen.
  useEffect(() => {
    const refresh = () => { if (document.visibilityState === 'visible' && selectedId) void loadGraph(selectedId, true); };
    const timer = window.setInterval(refresh, 5000);
    window.addEventListener('focus', refresh);
    return () => { window.clearInterval(timer); window.removeEventListener('focus', refresh); };
  }, [selectedId, loadGraph]);

  const findings = useMemo(() => graph ? deriveIdentityFindings(graph) : [], [graph]);
  const subgraph = useMemo(() => graph ? identitySubgraph(graph, findings) : { nodes: [] as DsGraphNode[], edges: [] as DsGraphEdge[] }, [graph, findings]);
  const staleCount = useMemo(() => graph ? staleEdgeCount(graph) : 0, [graph]);
  const principalCount = useMemo(() => graph ? asArray<GraphNode>(graph.nodes).filter(n => n?.type === 'PRINCIPAL').length : 0, [graph]);
  const withContract = useMemo(() => findings.filter(f => f.contracts.length > 0).length, [findings]);
  const contractCount = useMemo(() => new Set(findings.flatMap(f => f.contracts.map(c => c.contract.id))).size, [findings]);
  const protectedResources = useMemo(() => new Set(findings.flatMap(f => f.resources.map(r => r.id))).size, [findings]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings.filter(f => {
      if (freshnessFilter && f.worstFreshness !== freshnessFilter) return false;
      if (provenanceFilter && !f.provenanceClasses.includes(provenanceFilter)) return false;
      if (q) {
        const hay = [
          f.id, safeText(f.principal?.label, ''),
          ...f.contracts.map(c => `${safeText(c.contract.label, '')} ${c.contract.id}`),
          ...f.resources.map(r => `${safeText(r.label, '')} ${r.id}`),
        ].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, search, freshnessFilter, provenanceFilter]);

  const selectedFinding = useMemo(
    () => filtered.find(f => f.id === selectedFindingId) ?? findings.find(f => f.id === selectedFindingId) ?? null,
    [filtered, findings, selectedFindingId],
  );

  // Single-hop reach for the selected principal. The endpoint is
  // single-hop by design; the panel labels it as such and lists the
  // unknown legs the server reports, so a missing hop reads as "unknown",
  // never as "no reach".
  useEffect(() => {
    if (!selectedFinding) { setImpact(null); setImpactError(''); return; }
    const controller = new AbortController();
    setImpactLoading(true); setImpactError(''); setImpact(null);
    const query = new URLSearchParams({
      entity_type: 'PRINCIPAL', entity_id: selectedFinding.id, depth: '1',
    });
    api<ImpactResult>(`/impact?${query}`, { signal: controller.signal })
      .then(result => { if (!controller.signal.aborted) setImpact(result); })
      .catch(e => { if (!controller.signal.aborted && (e as Error).name !== 'AbortError') setImpactError((e as Error).message); })
      .finally(() => { if (!controller.signal.aborted) setImpactLoading(false); });
    return () => controller.abort();
  }, [selectedFinding?.id]);

  function selectFinding(finding: IdentityFinding | null) {
    setSelectedFindingId(finding?.id ?? '');
    setSelectedGraphNodeId(finding?.id ?? null);
  }
  function selectGraphNode(node: DsGraphNode) {
    setSelectedGraphNodeId(node.id);
    // A graph node belongs to the first finding that contains it; a
    // principal node is its own finding. Selecting a node never invents
    // a finding — if no finding contains it, the inspector keeps the last
    // selected finding and the node is shown in the graph inspector.
    const owner = findings.find(f =>
      f.id === node.id
      || f.contracts.some(c => c.contract.id === node.id)
      || f.resources.some(r => r.id === node.id));
    if (owner) setSelectedFindingId(owner.id);
  }
  function clearFilters() {
    setSearch(''); setFreshnessFilter(''); setProvenanceFilter('');
  }
  const selectedInventory = inventories.find(s => s.id === selectedId);
  const { serviceNodes, serviceSources } = serviceIdentityEvidence(graph);
  const hasFilters = Boolean(search || freshnessFilter || provenanceFilter);

  if (invLoading) return <div className="page-loading"><Spinner text="Loading inventories" /></div>;
  if (invError && !inventories.length) return <><PageHeading title="Identity Security" /><ErrorState message={invError} onRetry={() => void loadInventories()} /></>;
  if (!inventories.length) return <><PageHeading title="Identity Security" description="Identity findings are derived from an inventory's security graph." /><EmptyState title="No inventory to assess" description="Import or collect an inventory first; identity findings are derived from a saved inventory's security graph." icon={<KeyRound size={26} />} /></>;

  return <>
    <PageHeading
      title="Identity Security"
      description="Identities in one inventory's security graph — who each principal is, which recovery contracts run through it, and the resources those contracts protect. Every finding cites the stored edges it stands on; nothing here is scored or simulated."
      action={<>
        <select aria-label="Inventory snapshot" value={selectedId} onChange={e => { setSelectedId(e.target.value); setSelectedFindingId(''); setSelectedGraphNodeId(null); }} style={{ width: 'auto', minWidth: 240 }}>
          {inventories.map(s => <option key={s.id} value={s.id}>{s.name} · {date(s.created_at)}</option>)}
        </select>
        <button className="button" onClick={() => setGraphVersion(v => v + 1)} disabled={graphLoading || !selectedId}>
          {graphLoading ? <Spinner text="Refreshing" /> : <><RefreshCw size={16} />Refresh</>}
        </button>
      </>}
    />
    <ErrorBanner message={graphError} onRetry={() => setGraphVersion(v => v + 1)} />
    {graphLoading && !graph ? <div className="page-loading"><Spinner text="Loading security graph" /></div> : !graph ? <EmptyState title="No security graph for this inventory" description="The graph could not be loaded. Try another inventory, or refresh." icon={<KeyRound size={26} />} action={<button className="button" onClick={() => setGraphVersion(v => v + 1)}>Refresh graph</button>} /> : <>
      <div className="metrics compact-metrics">
        <button className="metric" onClick={() => { setFreshnessFilter(''); setProvenanceFilter(''); setTab('principals'); }} title="Show all principals"><span>Principals in graph</span><strong>{principalCount.toLocaleString()}</strong><p>{withContract.toLocaleString()} with a recovery contract</p></button>
        <button className="metric" onClick={() => { setFreshnessFilter(''); setProvenanceFilter(''); setTab('principals'); }} title="Show all principals"><span>Recovery contracts</span><strong>{contractCount.toLocaleString()}</strong><p>{protectedResources.toLocaleString()} protected resources</p></button>
        <button className="metric" onClick={() => { setFreshnessFilter('stale'); setTab('principals'); }} title="Show principals whose evidence includes a stale edge"><span>Stale edges</span><strong>{staleCount.toLocaleString()}</strong><p>{staleCount === 1 ? 'edge is stale — not clean' : 'edges are stale — not clean'}</p></button>
        <button className="metric" onClick={() => setTab('coverage')} title="Open coverage and assumptions"><span>Projected edges</span><strong>{formatCount(graph.coverage.projected_relationships)}</strong><p>{formatCount(graph.coverage.declared_relationships)} declared · {formatCount(graph.coverage.unresolved_relationships)} unresolved</p></button>
      </div>
      <p className="muted small">
        Inventory {safeText(selectedInventory?.name, selectedId)} · origin {safeLabel(graph.inventory.origin)} · collected {graph.inventory.collected_at ? date(graph.inventory.collected_at) : '—'} · graph as of {date(graph.as_of)} · projection {safeShort(graph.attribution.projection_sha256, 18)}
        {graph.coverage.unpromoted_relationships > 0 && <> · {formatCount(graph.coverage.unpromoted_relationships)} declared relationship{graph.coverage.unpromoted_relationships === 1 ? '' : 's'} never stored</>}
      </p>
      <Panel>
        <Tabs tabs={[
          { key: 'principals', name: 'Principals', count: filtered.length },
          { key: 'services', name: 'Services', count: serviceNodes.length },
          { key: 'graph', name: 'Identity graph', count: subgraph.nodes.length },
          { key: 'coverage', name: 'Coverage & assumptions' },
        ]} active={tab} onChange={setTab} />
        {tab === 'principals' && <>
          <Panel title="Principals" subtitle={`${filtered.length} of ${findings.length} principals${hasFilters ? ' — filters active' : ''}`}>
            <div className="panel-padding"><Toolbar
              search={{ value: search, onChange: setSearch, placeholder: 'Search principal, contract, resource' }}
              filters={<>
                <SelectFilter label="Freshness" value={freshnessFilter} onChange={setFreshnessFilter} options={[{ value: '', label: 'Any freshness' }, ...FRESHNESS_OPTIONS.map(v => ({ value: v, label: label(v) }))]} />
                <SelectFilter label="Provenance" value={provenanceFilter} onChange={setProvenanceFilter} options={[{ value: '', label: 'Any provenance' }, ...PROVENANCE_OPTIONS.map(v => ({ value: v, label: label(v) }))]} />
              </>}
              resultCount={`${filtered.length} shown`}
              actions={hasFilters ? <button className="button small-button" onClick={clearFilters}>Clear filters</button> : undefined}
            /></div>
            {graphLoading ? <div className="panel-padding"><Spinner text="Refreshing graph" /></div> : <DataTable<IdentityFinding> columns={[
              { key: 'identity', header: 'Identity', render: f => <><strong>{safeText(f.principal?.label, f.id)}</strong>{f.principal?.label && f.principal.label !== f.id && <small className="mono break-word">{safeText(f.id)}</small>}</>, sortValue: f => f.id },
              { key: 'contracts', header: 'Recovery contracts', render: f => <>{formatCount(f.contracts.length)}<small>{f.contracts.slice(0, 2).map(c => safeText(c.contract.label, c.contract.id)).join(', ')}{f.contracts.length > 2 ? ` +${f.contracts.length - 2} more` : ''}</small></>, sortValue: f => f.contracts.length },
              { key: 'resources', header: 'Protected resources', render: f => <>{formatCount(f.resources.length)}<small>{f.contracts.length ? 'via contract' : 'No recovery contract in this graph'}</small></>, sortValue: f => f.resources.length },
              { key: 'freshness', header: 'Worst freshness', render: f => <><StatusBadge value={f.worstFreshness} /><small>{f.edgeCount} evidence edge{f.edgeCount === 1 ? '' : 's'}</small></>, sortValue: f => freshnessRank(f.worstFreshness) },
              { key: 'provenance', header: 'Provenance', render: f => f.provenanceClasses.length ? f.provenanceClasses.map(c => <span key={c} style={{ display: 'block' }}><StatusBadge value={c} /></span>) : '—' },
              { key: 'first', header: 'First recorded', render: f => f.firstRecordedAt ? date(f.firstRecordedAt) : '—', sortValue: f => f.firstRecordedAt ?? '' },
            ]} rows={filtered} onRowClick={selectFinding} emptyTitle="No principals" emptyDescription={findings.length ? 'No principals match the current filters. Clear them to see all principals for this inventory.' : 'This graph has no PRINCIPAL node — no identity is recorded in the inventory payload. That is a statement about this graph, not a clean bill of health.'} />}
          </Panel>
          <IdentityInspector finding={selectedFinding} inventoryId={selectedId} impact={impact} impactLoading={impactLoading} impactError={impactError} onClose={() => selectFinding(null)} />
        </>}
        {tab === 'services' && <DataTable<GraphNode> columns={[
          { key: 'service', header: 'Service', render: node => safeText(node.label, node.id), sortValue: node => node.label ?? node.id },
          { key: 'program', header: 'Program', render: node => <span className="mono break-word">{safeText(node.attributes?.program)}</span> },
          { key: 'account', header: 'Account', render: node => safeText(node.attributes?.username, 'Unknown'), sortValue: node => safeText(node.attributes?.username, '') },
          { key: 'group', header: 'Group', render: node => safeText(node.attributes?.group, 'Unknown') },
          { key: 'state', header: 'Observed state', render: node => safeText(node.attributes?.state, 'Unknown'), sortValue: node => safeText(node.attributes?.state, '') },
          { key: 'source', header: 'Source', render: node => serviceSources.get(node.id)?.join(', ') ?? 'Evidence unavailable' },
          { key: 'collected', header: 'Inventory collected', render: () => graph.inventory.collected_at ? date(graph.inventory.collected_at) : '—' },
        ]} rows={serviceNodes} emptyTitle="No service identities in this inventory" />}
        {tab === 'graph' && <Panel title="Identity graph" subtitle="Principals, the recovery contracts that run through them, and the resources those contracts protect — real nodes and edges from this graph only. Select a node to inspect its principal.">
          <div className="panel-padding">
            {!subgraph.nodes.length
              ? <EmptyState title="No identity graph to draw" description="This graph has no PRINCIPAL node, so there is no identity subgraph. Switch to Coverage & assumptions to see what the graph does contain." icon={<KeyRound size={26} />} />
              : <DependencyGraph nodes={subgraph.nodes} edges={subgraph.edges} selectedId={selectedGraphNodeId} onSelect={selectGraphNode} title={`${subgraph.nodes.length} nodes · ${subgraph.edges.length} relationships`} />}
            <p className="muted small">Node colours: principal amber; contract and protected resource green. The graph shows the identity subgraph only — not the full inventory graph. A principal's protected resources are reached through its contracts, never by a direct edge.</p>
          </div>
        </Panel>}
        {tab === 'coverage' && <Panel title="Coverage & assumptions" subtitle="What this graph projects, what it leaves out, and the evidence it stands on.">
          <div className="panel-padding">
            <dl className="definition-list">
              <div><dt>Declared relationships</dt><dd>{formatCount(graph.coverage.declared_relationships)}</dd></div>
              <div><dt>Projected relationships</dt><dd>{formatCount(graph.coverage.projected_relationships)}</dd></div>
              <div><dt>Out of scope</dt><dd>{formatCount(graph.coverage.out_of_scope_relationships)}</dd></div>
              <div><dt>Unresolved</dt><dd>{formatCount(graph.coverage.unresolved_relationships)} — an edge whose endpoint has no backing row; the edge is counted, never guessed</dd></div>
              <div><dt>Unprojectable nodes</dt><dd>{formatCount(graph.coverage.unprojectable_nodes)}</dd></div>
              <div><dt>Duplicate node records</dt><dd>{formatCount(graph.coverage.duplicate_node_records)} — collapsed to one node, last label wins</dd></div>
              <div><dt>Unpromoted relationships</dt><dd>{formatCount(graph.coverage.unpromoted_relationships)} — declared in the inventory payload, never stored as an edge</dd></div>
              <div><dt>Reported evidence gaps</dt><dd>{formatCount(graph.inventory.reported_gap_count)}</dd></div>
              <div><dt>Graph as of</dt><dd>{date(graph.as_of)}</dd></div>
              <div><dt>Projection fingerprint</dt><dd className="mono break-word">{safeText(graph.attribution.projection_sha256)}</dd></div>
              <div><dt>Attribution binding</dt><dd>{safeText(graph.attribution.binding)} · prior binding {safeText(graph.attribution.prior_binding)}</dd></div>
              <div><dt>Schema version</dt><dd>{formatCount(graph.schema_version)} · scope {safeText(graph.scope)}</dd></div>
            </dl>
            <h3 className="section-title">Coverage notes</h3>
            <p className="muted small">{safeText(graph.coverage_notes)}</p>
            <h3 className="section-title">Provenance notes</h3>
            <p className="muted small">{safeText(graph.provenance_notes)}</p>
            <p className="muted small">Service accounts are recorded when reported by launchd. Effective permissions and principal links require separate evidence.</p>
          </div>
        </Panel>}
      </Panel>
    </>}
  </>;
}

/* ---------- Evidence inspector ---------- */

function IdentityInspector({ finding, inventoryId, impact, impactLoading, impactError, onClose }: {
  finding: IdentityFinding | null; inventoryId: string;
  impact: ImpactResult | null; impactLoading: boolean; impactError: string;
  onClose: () => void;
}) {
  if (!finding) return <Panel title="Evidence inspector" subtitle="Select a principal to inspect its evidence.">
    <EmptyState title="No principal selected" description="Select a row in the principals table, or a node in the identity graph, to inspect the principal, its recovery contracts and the resources those contracts protect, and the stored edges the finding stands on." icon={<KeyRound size={26} />} />
  </Panel>;
  const affectedByBucket = impact ? IMPACT_BUCKETS.map(b => ({
    ...b, ids: asArray<string>(impact.affected?.[b.key]),
  })) : [];
  return <Panel title="Evidence inspector" subtitle={`${safeText(finding.principal?.label, finding.id)} · ${finding.edgeCount} evidence edges`} action={<button className="button small-button" onClick={onClose}>Clear selection</button>}>
    <div className="panel-padding">
      <div className="finding-heading">
        <h3>{safeText(finding.principal?.label, finding.id)}</h3>
        <StatusBadge value={finding.worstFreshness} />
      </div>
      <dl className="definition-list">
        <div><dt>Principal</dt><dd className="mono break-word">{safeText(finding.id)}</dd></div>
        <div><dt>Name</dt><dd>{safeText(finding.principal?.label, '—')}</dd></div>
        <div><dt>Worst freshness</dt><dd><StatusBadge value={finding.worstFreshness} /> <span className="muted small">{finding.edgeCount ? Object.entries(finding.freshnessCounts).map(([k, v]) => `${v} ${k}`).join(' · ') : 'no chain edges in this graph'}</span></dd></div>
        <div><dt>Provenance</dt><dd>{finding.provenanceClasses.length ? finding.provenanceClasses.map(c => <span key={c} style={{ marginRight: 6 }}><StatusBadge value={c} /></span>) : '—'}</dd></div>
        <div><dt>First recorded</dt><dd>{finding.firstRecordedAt ? date(finding.firstRecordedAt) : '—'}</dd></div>
        <div><dt>Last verified</dt><dd>{finding.lastVerifiedAt ? date(finding.lastVerifiedAt) : '—'}</dd></div>
        <div><dt>Recovery contracts</dt><dd>{finding.contracts.length ? finding.contracts.map(c => <span key={c.contract.id} style={{ display: 'block' }} title={c.contract.id}>{safeText(c.contract.label, c.contract.id)} <small>{attrText(c.contract, 'version', '')}</small></span>) : 'No recovery contract in this graph'}</dd></div>
        <div><dt>Protected resources</dt><dd>{finding.resources.length ? finding.resources.map(r => <span key={r.id} style={{ display: 'block' }} title={r.id}>{safeText(r.label, r.id)} <small className="mono">{safeShort(r.id, 24)}</small> <small>· via contract</small></span>) : 'None recorded — this principal reaches no resource through a recovery contract in this graph'}</dd></div>
      </dl>
      <h3 className="section-title">Reach — single hop</h3>
      {impactLoading ? <Spinner text="Loading single-hop reach" /> : impactError ? <ErrorBanner message={impactError} /> : !impact ? <p className="muted small">No impact result for this principal yet.</p> : <>
        <dl className="definition-list">
          {affectedByBucket.map(b => <div key={b.key}><dt>{b.label}</dt><dd>{b.ids.length ? `${b.ids.length} — ${b.ids.slice(0, 3).map(x => safeShort(x, 28)).join(', ')}${b.ids.length > 3 ? ` +${b.ids.length - 3} more` : ''}` : 'None'}</dd></div>)}
          <div><dt>Generated</dt><dd>{date(impact.generated_at)}</dd></div>
        </dl>
        {impact.unknown.length > 0 && <><h3 className="section-title">Unknown legs</h3>
          {impact.unknown.map((u, i) => <div className="gap-card" key={i}><AlertTriangle size={16} /><div><strong>{safeText(u.missing_link)}</strong><p>{safeText(u.reason)}</p><small>Would need: {safeText(u.would_need)}</small></div></div>)}
          <p className="muted small">Unknown legs are reported, not hidden: a missing hop means the reach cannot be determined from stored evidence.</p></>}
      </>}
      <h3 className="section-title">Raw evidence</h3>
      <JsonView value={{
        principal: finding.principal,
        contracts: finding.contracts.map(c => ({
          contract: c.contract,
          recovers_via: c.recoversViaEdges.map(e => ({
            id: e.id, type: e.type, status: e.status, freshness: e.freshness,
            provenance: e.provenance,
          })),
          resources: c.resources.map(r => r.id),
        })),
      }} title="View finding evidence (JSON)" />
      <p className="muted small"><a href={`#/inventories/${encodeURIComponent(inventoryId)}`}>Open the inventory this graph was projected from</a></p>
    </div>
  </Panel>;
}
