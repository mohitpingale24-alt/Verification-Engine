/**
 * Network Topology — the inventory security graph itself.
 *
 * A read-only operational page answering "what is in this graph, and how
 * is it connected?" for ONE inventory's security graph. It consumes the
 * genuine projection from `GET /api/v4/inventories/{id}/security-graph`
 * (nodes, edges, provenance, coverage, attribution, freshness) and
 * renders it as it is: every node grouped by node type, every stored
 * edge labelled by its type and provenance, a node with no edges shown
 * as unconnected rather than hidden.
 *
 * What this page does NOT do (deliberate, honest limits):
 * - No inferred edges. Only stored edges from the graph response are
 *   drawn or listed. An edge whose endpoint has no backing node is
 *   listed in the Edges table as an unresolved endpoint and is not
 *   drawn in the graph (it has nowhere to land) — it is labelled,
 *   not dropped.
 * - No invented topology. The layout is the design system's
 *   DependencyGraph (the same renderer the Exposure page uses); it
 *   lays nodes out by stored edges only. Nothing is rearranged to
 *   imply a hierarchy the graph does not record.
 * - No reachability claims and no multi-hop paths. A chain of edges
 *   is not a path the page asserts — P3's attack paths are shelved
 *   under Addendum 322, and this page makes no path claim at all.
 *   The page never says "X can reach Y"; it says "X has a stored
 *   edge to Y".
 * - No risk score, no severity roll-up, no "health" of the graph.
 *   Severity comes from the advisory node itself; the page never
 *   invents a score or a rating.
 * - No claim beyond the graph. A node with no edges is "unconnected
 *   in this graph", never "isolated" in absolute terms. A stale or
 *   superseded edge is shown as such, never dropped as "no link".
 * - No decorative metrics. Every number is a count of real graph
 *   items.
 *
 * The page performs no mutation, so it takes no `readOnly` prop and
 * needs no props from App beyond the optional id. The graph types
 * exported here belong in types.ts when the page lands; they live here
 * so the file is self-contained.
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, RefreshCw, Share2 } from 'lucide-react';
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

/* ---------- Freshness / severity ranks ---------- */

const FRESHNESS_RANK: Record<string, number> = { invalidated: 4, superseded: 3, stale: 2, fresh: 1 };
export function freshnessRank(value: unknown): number {
  return typeof value === 'string' ? (FRESHNESS_RANK[value] ?? 0) : 0;
}
const SEVERITY_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
export function severityRank(value: unknown): number {
  return typeof value === 'string' ? (SEVERITY_RANK[value.toLowerCase()] ?? 0) : 0;
}
export function severityOf(node: GraphNode | null | undefined): string {
  const raw = nodeAttr(node, 'severity');
  return typeof raw === 'string' && raw ? raw.toLowerCase() : 'unknown';
}

/* ---------- Topology derivation (pure functions over the graph response) ---------- */

/**
 * The topology is a grouping of the graph response itself, not a new
 * analysis. `deriveTopology` validates the envelope (schema version 7,
 * scope saved_inventory_evidence — the same response the Exposure page
 * and the P3 correlator read), deduplicates nodes by (type, id) with
 * the last record winning (the projection collapses duplicate node
 * records the same way), and counts what the graph contains. It never
 * throws: a malformed response yields an empty summary and
 * `inputError`, so the page renders the error instead of crashing.
 * No edge is invented, no node is dropped, no reachability is
 * computed.
 */

export const SUPPORTED_SCHEMA_VERSION = 7;
export const SUPPORTED_SCOPE = 'saved_inventory_evidence';
const PROVENANCE_CLASSES = new Set(['observed', 'imported_declaration', 'derived_fact', 'assumption', 'unknown']);
/** The order node-type groups are shown in; types not listed here sort alphabetically after. */
export const NODE_TYPE_ORDER = ['ADVISORY', 'COMPONENT', 'SBOM_SCAN', 'RESOURCE', 'CONTRACT', 'PRINCIPAL', 'DATA_SOURCE', 'SERVICE_IDENTITY'];

export interface TopologyNode {
  type: string; id: string; label: string; kind: string;
  /** Stored edges incident to this node (in + out). */
  edgeCount: number; incoming: number; outgoing: number;
  unconnected: boolean;
  worstFreshness: string; provenanceClasses: string[];
  firstRecordedAt: string | null; lastVerifiedAt: string | null;
}
export interface TopologyEdge {
  id: string; type: string;
  source: { type: string; id: string }; target: { type: string; id: string };
  status: string; freshness: string; provenance: GraphEdgeProvenance;
  /** False when an endpoint has no backing node in this graph. */
  resolves: boolean;
  /** The label the graph draws: the edge's type and its provenance. */
  label: string;
}
export interface NodeTypeGroup {
  type: string; count: number; nodes: TopologyNode[];
}
export interface TopologySummary {
  nodeCount: number; edgeCount: number;
  groups: NodeTypeGroup[];
  edgesByType: { type: string; count: number }[];
  unconnected: TopologyNode[];
  staleEdges: number; supersededEdges: number; invalidatedEdges: number;
  unresolvedEdges: number;
  nodes: TopologyNode[]; edges: TopologyEdge[];
  inputError: string;
}

function nodeKey(type: string, id: string): string {
  return `${type}|${id}`;
}
function edgeNodeKey(endpoint: { type: string; id: string } | null | undefined): string {
  return endpoint && typeof endpoint.type === 'string' && typeof endpoint.id === 'string'
    ? nodeKey(endpoint.type, endpoint.id) : '';
}

/** The provenance classification of a stored edge, or 'unknown' when the edge carries none. */
export function provenanceClassification(edge: GraphEdge | null | undefined): string {
  const raw = edge?.provenance?.classification;
  return typeof raw === 'string' && PROVENANCE_CLASSES.has(raw) ? raw : 'unknown';
}

/** The label the graph draws for an edge: its type and its provenance. */
export function edgeLabel(edge: GraphEdge | null | undefined): string {
  if (!edge || typeof edge.type !== 'string' || !edge.type) return 'Unknown';
  return `${edge.type} · ${provenanceClassification(edge)}`;
}

export function groupNodesByType(nodes: TopologyNode[]): NodeTypeGroup[] {
  const byType = new Map<string, TopologyNode[]>();
  for (const n of nodes) {
    if (!byType.has(n.type)) byType.set(n.type, []);
    byType.get(n.type)!.push(n);
  }
  const order = (type: string): number => {
    const i = NODE_TYPE_ORDER.indexOf(type);
    return i === -1 ? NODE_TYPE_ORDER.length : i;
  };
  return [...byType.entries()]
    .sort(([a], [b]) => order(a) - order(b) || a.localeCompare(b))
    .map(([type, group]) => ({
      type, count: group.length,
      nodes: [...group].sort((a, b) => a.label.localeCompare(b.label) || a.id.localeCompare(b.id)),
    }));
}

export function deriveTopology(graph: SecurityGraph | null | undefined): TopologySummary {
  const empty: TopologySummary = {
    nodeCount: 0, edgeCount: 0, groups: [], edgesByType: [],
    unconnected: [], staleEdges: 0, supersededEdges: 0, invalidatedEdges: 0,
    unresolvedEdges: 0, nodes: [], edges: [], inputError: '',
  };
  if (!graph || typeof graph !== 'object') {
    return { ...empty, inputError: 'The security graph could not be read.' };
  }
  if (graph.schema_version !== SUPPORTED_SCHEMA_VERSION) {
    return { ...empty, inputError: `Unsupported schema version ${safeText(graph.schema_version, 'unknown')} — this page reads schema version ${SUPPORTED_SCHEMA_VERSION}.` };
  }
  if (graph.scope !== SUPPORTED_SCOPE) {
    return { ...empty, inputError: `Unsupported scope ${safeText(graph.scope, 'unknown')} — this page reads the ${SUPPORTED_SCOPE} projection.` };
  }
  const rawNodes = asArray<GraphNode>(graph.nodes);
  const rawEdges = asArray<GraphEdge>(graph.edges);
  // Deduplicate nodes by (type, id), last record wins — the same rule
  // the projection uses for duplicate node records.
  const byKey = new Map<string, GraphNode>();
  for (const n of rawNodes) {
    if (n && typeof n.type === 'string' && typeof n.id === 'string') byKey.set(nodeKey(n.type, n.id), n);
  }
  const nodeKeys = new Set(byKey.keys());
  const incident = new Map<string, GraphEdge[]>();
  for (const e of rawEdges) {
    if (!e || typeof e.type !== 'string') continue;
    for (const endpoint of [e.source, e.target]) {
      const k = edgeNodeKey(endpoint);
      if (!k) continue;
      if (!incident.has(k)) incident.set(k, []);
      incident.get(k)!.push(e);
    }
  }
  const nodes: TopologyNode[] = [...byKey.values()].map(n => {
    const k = nodeKey(n.type, n.id);
    const edges = incident.get(k) ?? [];
    const incoming = edges.filter(e => edgeNodeKey(e.target) === k).length;
    const outgoing = edges.filter(e => edgeNodeKey(e.source) === k).length;
    let worst = 'unknown';
    let worstRank = 0;
    for (const e of edges) {
      const r = freshnessRank(e.freshness);
      if (r > worstRank) { worstRank = r; worst = typeof e.freshness === 'string' ? e.freshness : 'unknown'; }
    }
    const provenanceClasses = [...new Set(edges.map(e => provenanceClassification(e)))].sort();
    const firsts = edges.map(e => e.provenance?.first_recorded_at).filter((v): v is string => typeof v === 'string' && !!v).sort();
    const lasts = edges.map(e => e.provenance?.last_verified_at).filter((v): v is string => typeof v === 'string' && !!v).sort();
    return {
      type: n.type, id: n.id, label: safeText(n.label, n.id), kind: safeLabel(n.kind ?? n.type),
      edgeCount: edges.length, incoming, outgoing,
      unconnected: edges.length === 0,
      worstFreshness: worst, provenanceClasses,
      firstRecordedAt: firsts.length ? firsts[0] : null,
      lastVerifiedAt: lasts.length ? lasts[lasts.length - 1] : null,
    };
  }).sort((a, b) => a.type.localeCompare(b.type) || a.label.localeCompare(b.label) || a.id.localeCompare(b.id));
  const edges: TopologyEdge[] = rawEdges
    .filter(e => e && typeof e.type === 'string' && typeof e.id === 'string')
    .map(e => ({
      id: e.id, type: e.type, source: e.source, target: e.target,
      status: typeof e.status === 'string' ? e.status : 'unknown',
      freshness: typeof e.freshness === 'string' ? e.freshness : 'unknown',
      provenance: e.provenance,
      resolves: nodeKeys.has(edgeNodeKey(e.source)) && nodeKeys.has(edgeNodeKey(e.target)),
      label: edgeLabel(e),
    }))
    .sort((a, b) => a.type.localeCompare(b.type) || a.id.localeCompare(b.id));
  const byType = new Map<string, number>();
  for (const e of edges) byType.set(e.type, (byType.get(e.type) ?? 0) + 1);
  return {
    nodeCount: nodes.length, edgeCount: edges.length,
    groups: groupNodesByType(nodes),
    edgesByType: [...byType.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([type, count]) => ({ type, count })),
    unconnected: nodes.filter(n => n.unconnected),
    staleEdges: edges.filter(e => e.freshness === 'stale').length,
    supersededEdges: edges.filter(e => e.status === 'superseded').length,
    invalidatedEdges: edges.filter(e => e.status === 'invalidated').length,
    unresolvedEdges: edges.filter(e => !e.resolves).length,
    nodes, edges, inputError: '',
  };
}

/**
 * The full graph as the design system's DependencyGraph draws it:
 * every node and every stored edge whose endpoints resolve. Node tone:
 * advisory by severity; resource green when a protecting contract
 * exists in this graph, amber when none does or when the node has no
 * stored edges at all; contract green; any other unconnected node
 * amber. An edge is drawn with its type and provenance as its label.
 * Edges whose endpoints do not resolve are not drawn — they have
 * nowhere to land — and are counted in the tab subtitle instead.
 */
export function topologySubgraph(graph: SecurityGraph | null | undefined): { nodes: DsGraphNode[]; edges: DsGraphEdge[] } {
  const summary = deriveTopology(graph);
  if (summary.inputError) return { nodes: [], edges: [] };
  const rawNodes = asArray<GraphNode>(graph?.nodes);
  const byKey = new Map<string, GraphNode>();
  for (const n of rawNodes) {
    if (n && typeof n?.type === 'string' && typeof n?.id === 'string') byKey.set(nodeKey(n.type, n.id), n);
  }
  const protectedResources = new Set<string>();
  for (const e of summary.edges) {
    if (e.type === 'PROTECTS' && e.status === 'active') protectedResources.add(nodeKey(e.target.type, e.target.id));
  }
  const dsNodes: DsGraphNode[] = summary.nodes.map(n => {
    const raw = byKey.get(nodeKey(n.type, n.id));
    let tone: DsGraphNode['tone'] = 'neutral';
    if (n.type === 'ADVISORY') {
      const sev = raw ? severityOf(raw) : 'unknown';
      tone = sev === 'critical' || sev === 'high' ? 'bad' : sev === 'medium' ? 'warn' : 'neutral';
    } else if (n.type === 'CONTRACT') {
      tone = 'good';
    } else if (n.type === 'RESOURCE') {
      tone = protectedResources.has(nodeKey(n.type, n.id)) ? 'good' : 'warn';
    } else if (n.unconnected) {
      tone = 'warn';
    }
    const detail = n.type === 'ADVISORY'
      ? `Severity ${raw ? severityOf(raw) : 'unknown'}${raw && nodeAttr(raw, 'fixed_version') ? ` · fixed in ${nodeAttr(raw, 'fixed_version')}` : ''}`
      : n.unconnected
        ? 'Unconnected — no stored edges in this graph'
        : n.type === 'RESOURCE'
          ? protectedResources.has(nodeKey(n.type, n.id)) ? 'Protected by a contract in this graph' : 'No protecting contract in this graph'
          : safeText(n.kind);
    return {
      id: n.id, label: n.label, kind: n.kind, tone, detail,
    };
  });
  const dsEdges: DsGraphEdge[] = summary.edges
    .filter(e => e.resolves)
    .map(e => ({ source: e.source.id, target: e.target.id, kind: e.label }));
  return { nodes: dsNodes, edges: dsEdges };
}

/** Stale edges in the whole graph (for the coverage strip + the stale filter). */
export function staleEdgeCount(graph: SecurityGraph | null | undefined): number {
  return deriveTopology(graph).staleEdges;
}
/** Superseded edges in the whole graph — counted, never dropped. */
export function supersededEdgeCount(graph: SecurityGraph | null | undefined): number {
  return deriveTopology(graph).supersededEdges;
}
/** Nodes with no stored edges — shown as unconnected, never hidden. */
export function unconnectedNodes(graph: SecurityGraph | null | undefined): TopologyNode[] {
  return deriveTopology(graph).unconnected;
}

/* ---------- Page ---------- */

const PROVENANCE_OPTIONS = ['observed', 'imported_declaration', 'derived_fact', 'assumption', 'unknown'];
const FRESHNESS_OPTIONS = ['fresh', 'stale', 'superseded', 'invalidated'];
const STATUS_OPTIONS = ['active', 'superseded', 'invalidated'];

export default function NetworkTopology({ id, notify }: {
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
  const [tab, setTab] = useState('topology');
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [freshnessFilter, setFreshnessFilter] = useState('');
  const [provenanceFilter, setProvenanceFilter] = useState('');
  const [unconnectedOnly, setUnconnectedOnly] = useState(false);
  const [selectedNodeId, setSelectedNodeId] = useState('');
  const [selectedEdgeId, setSelectedEdgeId] = useState('');
  const [selectedGraphNodeId, setSelectedGraphNodeId] = useState<string | null>(null);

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
  // view. A silent refetch never unmounts the tables or the inspector;
  // on failure the last good graph stays on screen.
  useEffect(() => {
    const refresh = () => { if (document.visibilityState === 'visible' && selectedId) void loadGraph(selectedId, true); };
    const timer = window.setInterval(refresh, 5000);
    window.addEventListener('focus', refresh);
    return () => { window.clearInterval(timer); window.removeEventListener('focus', refresh); };
  }, [selectedId, loadGraph]);

  const summary = useMemo<TopologySummary | null>(() => graph ? deriveTopology(graph) : null, [graph]);
  const subgraph = useMemo(() => graph ? topologySubgraph(graph) : { nodes: [] as DsGraphNode[], edges: [] as DsGraphEdge[] }, [graph]);
  const nodes = summary?.nodes ?? [];
  const edges = summary?.edges ?? [];
  const unconnectedCount = summary?.unconnected.length ?? 0;
  const staleCount = summary?.staleEdges ?? 0;
  const nodeTypeOptions = summary?.groups.map(g => g.type) ?? [];
  const edgeTypeOptions = summary?.edgesByType.map(e => e.type) ?? [];

  const filteredNodes = useMemo(() => {
    const q = search.trim().toLowerCase();
    return nodes.filter(n => {
      if (typeFilter && n.type !== typeFilter) return false;
      if (unconnectedOnly && !n.unconnected) return false;
      if (q) {
        const hay = [n.id, n.label, n.kind, n.type].filter(Boolean).join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [nodes, search, typeFilter, unconnectedOnly]);

  const filteredEdges = useMemo(() => {
    const q = search.trim().toLowerCase();
    return edges.filter(e => {
      if (typeFilter && e.type !== typeFilter) return false;
      if (statusFilter && e.status !== statusFilter) return false;
      if (freshnessFilter && e.freshness !== freshnessFilter) return false;
      if (provenanceFilter && provenanceClassification(e) !== provenanceFilter) return false;
      if (q) {
        const hay = [e.id, e.type, e.source.id, e.target.id, e.source.type, e.target.type, e.provenance?.evidence_id].filter(Boolean).join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [edges, search, typeFilter, statusFilter, freshnessFilter, provenanceFilter]);

  const selectedNode = useMemo(
    () => nodes.find(n => n.id === selectedNodeId) ?? nodes.find(n => n.id === selectedGraphNodeId) ?? null,
    [nodes, selectedNodeId, selectedGraphNodeId],
  );
  const selectedEdge = useMemo(
    () => edges.find(e => e.id === selectedEdgeId) ?? null,
    [edges, selectedEdgeId],
  );
  const nodeEdges = useMemo(() => {
    if (!selectedNode) return [];
    return edges.filter(e => e.source.id === selectedNode.id || e.target.id === selectedNode.id);
  }, [edges, selectedNode]);

  function selectNode(node: TopologyNode | DsGraphNode | null) {
    setSelectedNodeId(node?.id ?? '');
    setSelectedEdgeId('');
    setSelectedGraphNodeId(node?.id ?? null);
  }
  function selectEdge(edge: TopologyEdge | null) {
    setSelectedEdgeId(edge?.id ?? '');
    setSelectedNodeId('');
    setSelectedGraphNodeId(null);
  }
  function selectGraphNode(node: DsGraphNode) {
    setSelectedGraphNodeId(node.id);
    setSelectedNodeId(node.id);
    setSelectedEdgeId('');
  }
  function clearFilters() {
    setSearch(''); setTypeFilter(''); setStatusFilter(''); setFreshnessFilter(''); setProvenanceFilter(''); setUnconnectedOnly(false);
  }
  const selectedInventory = inventories.find(s => s.id === selectedId);
  const hasFilters = Boolean(search || typeFilter || statusFilter || freshnessFilter || provenanceFilter || unconnectedOnly);

  if (invLoading) return <div className="page-loading"><Spinner text="Loading inventories" /></div>;
  if (invError && !inventories.length) return <><PageHeading title="Network Topology" /><ErrorState message={invError} onRetry={() => void loadInventories()} /></>;
  if (!inventories.length) return <><PageHeading title="Network Topology" description="The inventory security graph itself — every node and stored edge, grouped by node type." /><EmptyState title="No inventory to assess" description="Import or collect an inventory first; the topology is drawn from a saved inventory's security graph." icon={<Share2 size={26} />} /></>;

  return <>
    <PageHeading
      title="Network Topology"
      description="The inventory security graph itself — every node grouped by node type, every stored edge labelled by its type and provenance. A node with no edges is shown as unconnected, not hidden. Nothing here is inferred, scored, or simulated: an edge is drawn only because the graph stores it, and a chain of edges is not a reachability claim."
      action={<>
        <select aria-label="Inventory snapshot" value={selectedId} onChange={e => { setSelectedId(e.target.value); setSelectedNodeId(''); setSelectedEdgeId(''); setSelectedGraphNodeId(null); }} style={{ width: 'auto', minWidth: 240 }}>
          {inventories.map(s => <option key={s.id} value={s.id}>{s.name} · {date(s.created_at)}</option>)}
        </select>
        <button className="button" onClick={() => setGraphVersion(v => v + 1)} disabled={graphLoading || !selectedId}>
          {graphLoading ? <Spinner text="Refreshing" /> : <><RefreshCw size={16} />Refresh</>}
        </button>
      </>}
    />
    <ErrorBanner message={graphError} onRetry={() => setGraphVersion(v => v + 1)} />
    {summary?.inputError && <ErrorBanner message={summary.inputError} onRetry={() => setGraphVersion(v => v + 1)} />}
    {graphLoading && !graph ? <div className="page-loading"><Spinner text="Loading security graph" /></div> : !graph ? <EmptyState title="No security graph for this inventory" description="The graph could not be loaded. Try another inventory, or refresh." icon={<Share2 size={26} />} action={<button className="button" onClick={() => setGraphVersion(v => v + 1)}>Refresh graph</button>} /> : <>
      <div className="metrics compact-metrics">
        <button className="metric" onClick={() => setTab('nodes')} title="Show all nodes"><span>Nodes</span><strong>{formatCount(summary?.nodeCount)}</strong><p>{formatCount(summary?.groups.length)} node types</p></button>
        <button className="metric" onClick={() => setTab('edges')} title="Show all stored edges"><span>Stored edges</span><strong>{formatCount(summary?.edgeCount)}</strong><p>{formatCount(summary?.edgesByType.length)} edge types</p></button>
        <button className="metric" onClick={() => { setUnconnectedOnly(true); setTab('nodes'); }} title="Show nodes with no stored edges"><span>Unconnected nodes</span><strong>{formatCount(unconnectedCount)}</strong><p>shown, not hidden</p></button>
        <button className="metric" onClick={() => { setFreshnessFilter('stale'); setTab('edges'); }} title="Show stale edges"><span>Stale edges</span><strong>{formatCount(staleCount)}</strong><p>{staleCount === 1 ? 'edge is stale — not clean' : 'edges are stale — not clean'}</p></button>
      </div>
      <p className="muted small">
        Inventory {safeText(selectedInventory?.name, selectedId)} · origin {safeLabel(graph.inventory.origin)} · collected {graph.inventory.collected_at ? date(graph.inventory.collected_at) : '—'} · graph as of {date(graph.as_of)} · projection {safeShort(graph.attribution.projection_sha256, 18)}
        {graph.coverage.unpromoted_relationships > 0 && <> · {formatCount(graph.coverage.unpromoted_relationships)} declared relationship{graph.coverage.unpromoted_relationships === 1 ? '' : 's'} never stored</>}
      </p>
      <Panel>
        <Tabs tabs={[
          { key: 'topology', name: 'Topology', count: subgraph.nodes.length },
          { key: 'nodes', name: 'Nodes', count: filteredNodes.length },
          { key: 'edges', name: 'Edges', count: filteredEdges.length },
          { key: 'coverage', name: 'Coverage & assumptions' },
        ]} active={tab} onChange={setTab} />
        {tab === 'topology' && <><Panel title="Network topology" subtitle={`Every node and every stored edge in this graph${summary?.unresolvedEdges ? ` — ${summary.unresolvedEdges} stored edge${summary.unresolvedEdges === 1 ? '' : 's'} whose endpoint has no backing node ${summary.unresolvedEdges === 1 ? 'is' : 'are'} listed in the Edges tab, not drawn` : ''}. Select a node to inspect it.`}>
          <div className="panel-padding">
            {!subgraph.nodes.length
              ? <EmptyState title="No topology to draw" description="This graph has no nodes. Switch to Coverage & assumptions to see what the graph does contain." icon={<Share2 size={26} />} />
              : <DependencyGraph nodes={subgraph.nodes} edges={subgraph.edges} selectedId={selectedGraphNodeId} onSelect={selectGraphNode} title={`${subgraph.nodes.length} nodes · ${subgraph.edges.length} relationships`} />}
            <p className="muted small">Node colours: advisory by severity; resource green when a protecting contract exists in this graph, amber when none does; contract green; any other node with no stored edges amber. Edge labels carry the edge type and its provenance. The graph shows stored edges only — no inferred edge, no reachability claim, no multi-hop path.</p>
            <h3 className="section-title">Node groups</h3>
            <dl className="definition-list">
              {summary?.groups.map(g => <div key={g.type}><dt>{label(g.type)} ({formatCount(g.count)})</dt><dd>{g.nodes.map(n => <button key={n.id} className="table-link" onClick={() => selectNode(n)}>{safeShort(n.label, 28)}</button>).reduce<React.ReactNode[]>((acc, el, i) => i === 0 ? [el] : [...acc, ', ', el], [])}{g.nodes.some(n => n.unconnected) && <> — {g.nodes.filter(n => n.unconnected).length} unconnected</>}</dd></div>)}
            </dl>
            {unconnectedCount > 0 && <p className="muted small">{unconnectedCount} node{unconnectedCount === 1 ? ' is' : 's are'} unconnected in this graph: {summary?.unconnected.map(n => safeText(n.label, n.id)).join(', ')}. {unconnectedCount === 1 ? 'It has' : 'They have'} no stored edges — that is a statement about this graph, not about the real system.</p>}
          </div>
        </Panel>
        <TopologyInspector node={selectedNode} edge={null} nodeEdges={nodeEdges} onClose={() => selectNode(null)} /></>}
        {tab === 'nodes' && <>
          <Panel title="Nodes" subtitle={`${filteredNodes.length} of ${nodes.length} nodes${hasFilters ? ' — filters active' : ''}`}>
            <div className="panel-padding"><Toolbar
              search={{ value: search, onChange: setSearch, placeholder: 'Search node, label, kind, type' }}
              filters={<>
                <SelectFilter label="Type" value={typeFilter} onChange={setTypeFilter} options={[{ value: '', label: 'Any type' }, ...nodeTypeOptions.map(v => ({ value: v, label: label(v) }))]} />
                <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, whiteSpace: 'nowrap' }}><input type="checkbox" checked={unconnectedOnly} onChange={e => setUnconnectedOnly(e.target.checked)} /> Unconnected only</label>
              </>}
              resultCount={`${filteredNodes.length} shown`}
              actions={hasFilters ? <button className="button small-button" onClick={clearFilters}>Clear filters</button> : undefined}
            /></div>
            {graphLoading ? <div className="panel-padding"><Spinner text="Refreshing graph" /></div> : <DataTable<TopologyNode> columns={[
              { key: 'node', header: 'Node', render: n => <><strong>{safeText(n.label)}</strong><small className="mono">{safeShort(n.id, 40)}</small></>, sortValue: n => n.label },
              { key: 'type', header: 'Type', render: n => <StatusBadge value={n.type} />, sortValue: n => n.type },
              { key: 'kind', header: 'Kind', render: n => safeText(n.kind), sortValue: n => n.kind },
              { key: 'edges', header: 'Edges', render: n => <>{formatCount(n.edgeCount)}{n.unconnected ? <small>Unconnected — no stored edges</small> : <small>{formatCount(n.incoming)} in · {formatCount(n.outgoing)} out</small>}</>, sortValue: n => n.edgeCount },
              { key: 'freshness', header: 'Worst freshness', render: n => <StatusBadge value={n.worstFreshness} />, sortValue: n => freshnessRank(n.worstFreshness) },
              { key: 'provenance', header: 'Provenance', render: n => n.provenanceClasses.length ? n.provenanceClasses.map(c => <span key={c} style={{ display: 'block' }}><StatusBadge value={c} /></span>) : '—' },
              { key: 'first', header: 'First recorded', render: n => n.firstRecordedAt ? date(n.firstRecordedAt) : '—', sortValue: n => n.firstRecordedAt ?? '' },
            ]} rows={filteredNodes} onRowClick={selectNode} emptyTitle="No nodes" emptyDescription={nodes.length ? 'No nodes match the current filters. Clear them to see all nodes in this graph.' : 'This graph has no nodes. That is a statement about this graph, not about the real system.'} />}
          </Panel>
          <TopologyInspector node={selectedNode} edge={null} nodeEdges={nodeEdges} onClose={() => selectNode(null)} />
        </>}
        {tab === 'edges' && <>
          <Panel title="Stored edges" subtitle={`${filteredEdges.length} of ${edges.length} edges${hasFilters ? ' — filters active' : ''}`}>
            <div className="panel-padding"><Toolbar
              search={{ value: search, onChange: setSearch, placeholder: 'Search edge, type, endpoint, evidence id' }}
              filters={<>
                <SelectFilter label="Type" value={typeFilter} onChange={setTypeFilter} options={[{ value: '', label: 'Any type' }, ...edgeTypeOptions.map(v => ({ value: v, label: label(v) }))]} />
                <SelectFilter label="Status" value={statusFilter} onChange={setStatusFilter} options={[{ value: '', label: 'Any status' }, ...STATUS_OPTIONS.map(v => ({ value: v, label: label(v) }))]} />
                <SelectFilter label="Freshness" value={freshnessFilter} onChange={setFreshnessFilter} options={[{ value: '', label: 'Any freshness' }, ...FRESHNESS_OPTIONS.map(v => ({ value: v, label: label(v) }))]} />
                <SelectFilter label="Provenance" value={provenanceFilter} onChange={setProvenanceFilter} options={[{ value: '', label: 'Any provenance' }, ...PROVENANCE_OPTIONS.map(v => ({ value: v, label: label(v) }))]} />
              </>}
              resultCount={`${filteredEdges.length} shown`}
              actions={hasFilters ? <button className="button small-button" onClick={clearFilters}>Clear filters</button> : undefined}
            /></div>
            {graphLoading ? <div className="panel-padding"><Spinner text="Refreshing graph" /></div> : <DataTable<TopologyEdge> columns={[
              { key: 'edge', header: 'Edge', render: e => <><strong className="mono">{safeText(e.id)}</strong><small>{e.label}</small></>, sortValue: e => e.id },
              { key: 'type', header: 'Type', render: e => <StatusBadge value={e.type} />, sortValue: e => e.type },
              { key: 'source', header: 'Source', render: e => <><strong>{safeShort(e.source.id, 28)}</strong><small>{safeLabel(e.source.type)}</small></>, sortValue: e => e.source.id },
              { key: 'target', header: 'Target', render: e => <><strong>{safeShort(e.target.id, 28)}</strong><small>{safeLabel(e.target.type)}</small></>, sortValue: e => e.target.id },
              { key: 'status', header: 'Status', render: e => <><StatusBadge value={e.status} />{!e.resolves && <small>Unresolved endpoint — no backing node</small>}</>, sortValue: e => e.status },
              { key: 'freshness', header: 'Freshness', render: e => <StatusBadge value={e.freshness} />, sortValue: e => freshnessRank(e.freshness) },
              { key: 'provenance', header: 'Provenance', render: e => <><StatusBadge value={provenanceClassification(e)} /><small>{safeText(e.provenance?.producer)}</small></>, sortValue: e => provenanceClassification(e) },
              { key: 'first', header: 'First recorded', render: e => e.provenance?.first_recorded_at ? date(e.provenance.first_recorded_at) : '—', sortValue: e => e.provenance?.first_recorded_at ?? '' },
            ]} rows={filteredEdges} onRowClick={selectEdge} emptyTitle="No stored edges" emptyDescription={edges.length ? 'No edges match the current filters. Clear them to see all stored edges in this graph.' : 'This graph has no stored edges. That is a statement about this graph, not about the real system.'} />}
          </Panel>
          <TopologyInspector node={null} edge={selectedEdge} nodeEdges={[]} onClose={() => selectEdge(null)} />
        </>}
        {tab === 'coverage' && <Panel title="Coverage & assumptions" subtitle="What this graph projects, what it leaves out, and the evidence it stands on.">
          <div className="panel-padding">
            <dl className="definition-list">
              <div><dt>Nodes</dt><dd>{formatCount(summary?.nodeCount)} in {formatCount(summary?.groups.length)} types{summary?.groups.map(g => ` — ${label(g.type)} ${formatCount(g.count)}`).join('')}</dd></div>
              <div><dt>Stored edges</dt><dd>{formatCount(summary?.edgeCount)}{summary?.edgesByType.map(e => ` — ${e.type} ${formatCount(e.count)}`).join('')}</dd></div>
              <div><dt>Unconnected nodes</dt><dd>{formatCount(unconnectedCount)} — shown in the graph and the Nodes table, never hidden</dd></div>
              <div><dt>Stale edges</dt><dd>{formatCount(staleCount)} — labelled stale, never dropped</dd></div>
              <div><dt>Superseded edges</dt><dd>{formatCount(summary?.supersededEdges)} — counted, never dropped</dd></div>
              <div><dt>Invalidated edges</dt><dd>{formatCount(summary?.invalidatedEdges)} — counted, never dropped</dd></div>
              <div><dt>Unresolved edges</dt><dd>{formatCount(summary?.unresolvedEdges)} — a stored edge whose endpoint has no backing node; listed in the Edges table, not drawn</dd></div>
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
            <h3 className="section-title">What this graph does not cover</h3>
            <p className="muted small">The &ldquo;assumption&rdquo; provenance class is unpopulated — no edge in the store carries it, and it is never backfilled by guessing. A chain of stored edges is not a reachability claim and not a multi-hop attack path (P3 attack paths are shelved); this page draws edges, not paths. A node with no edges is unconnected in this graph only — the real system may hold links this graph does not record.</p>
          </div>
        </Panel>}
      </Panel>
    </>}
  </>;
}

/* ---------- Topology inspector ---------- */

function TopologyInspector({ node, edge, nodeEdges, onClose }: {
  node: TopologyNode | null; edge: TopologyEdge | null;
  nodeEdges: TopologyEdge[]; onClose: () => void;
}) {
  if (!node && !edge) return <Panel title="Topology inspector" subtitle="Select a node or an edge to inspect it.">
    <EmptyState title="Nothing selected" description="Select a row in the Nodes or Edges table, or a node in the topology graph, to inspect the node or edge and the stored evidence it stands on." icon={<Share2 size={26} />} />
  </Panel>;
  if (edge) return <Panel title="Topology inspector" subtitle={`${safeText(edge.id)} · ${edge.label}`} action={<button className="button small-button" onClick={onClose}>Clear selection</button>}>
    <div className="panel-padding">
      <div className="finding-heading">
        <h3>{safeText(edge.id)}</h3>
        <StatusBadge value={edge.type} />
      </div>
      <p className="muted small">A stored edge — drawn because the graph stores it, not because a path was inferred. The edge says {safeText(edge.source.type)} {safeShort(edge.source.id, 28)} has a stored {edge.type} edge to {safeText(edge.target.type)} {safeShort(edge.target.id, 28)}; it does not say the source can reach the target.</p>
      <dl className="definition-list">
        <div><dt>Type</dt><dd><StatusBadge value={edge.type} /></dd></div>
        <div><dt>Source</dt><dd>{safeText(edge.source.type)} — <small className="mono">{safeShort(edge.source.id, 40)}</small></dd></div>
        <div><dt>Target</dt><dd>{safeText(edge.target.type)} — <small className="mono">{safeShort(edge.target.id, 40)}</small></dd></div>
        <div><dt>Status</dt><dd><StatusBadge value={edge.status} />{edge.status === 'superseded' ? ' — superseded edges are counted, never dropped.' : edge.status === 'invalidated' ? ' — invalidated edges are counted, never dropped.' : ''}</dd></div>
        <div><dt>Freshness</dt><dd><StatusBadge value={edge.freshness} />{edge.freshness === 'stale' ? ' — stale, not clean.' : ''}</dd></div>
        <div><dt>Provenance</dt><dd><StatusBadge value={provenanceClassification(edge)} /> {safeText(edge.provenance?.producer)} · {safeText(edge.provenance?.evidence_kind)} · evidence {safeText(edge.provenance?.evidence_id)}</dd></div>
        <div><dt>First recorded</dt><dd>{edge.provenance?.first_recorded_at ? date(edge.provenance.first_recorded_at) : '—'}</dd></div>
        <div><dt>Last verified</dt><dd>{edge.provenance?.last_verified_at ? date(edge.provenance.last_verified_at) : '—'}</dd></div>
        <div><dt>Endpoint resolves</dt><dd>{edge.resolves ? 'Both endpoints have a backing node in this graph.' : 'An endpoint has no backing node in this graph — the edge is listed, not drawn.'}</dd></div>
      </dl>
      <h3 className="section-title">Raw evidence</h3>
      <JsonView value={edge} title="View edge evidence (JSON)" />
    </div>
  </Panel>;
  return <Panel title="Topology inspector" subtitle={`${safeText(node?.label, node?.id)} · ${safeText(node?.type)} · ${formatCount(node?.edgeCount)} stored edges`} action={<button className="button small-button" onClick={onClose}>Clear selection</button>}>
    <div className="panel-padding">
      <div className="finding-heading">
        <h3>{safeText(node?.label, node?.id)}</h3>
        <StatusBadge value={node?.type ?? ''} />
      </div>
      <p className="muted small">{node?.unconnected ? 'This node has no stored edges in this graph. It is shown as unconnected, not hidden — that is a statement about this graph, not about the real system.' : `This node has ${formatCount(node?.edgeCount)} stored edge${node?.edgeCount === 1 ? '' : 's'} in this graph (${formatCount(node?.incoming)} in, ${formatCount(node?.outgoing)} out).`}</p>
      <dl className="definition-list">
        <div><dt>Type</dt><dd><StatusBadge value={node?.type ?? ''} /></dd></div>
        <div><dt>Kind</dt><dd>{safeText(node?.kind)}</dd></div>
        <div><dt>Node ID</dt><dd className="mono break-word">{safeText(node?.id)}</dd></div>
        <div><dt>Stored edges</dt><dd>{formatCount(node?.edgeCount)}{node?.unconnected ? ' — unconnected' : ` (${formatCount(node?.incoming)} in · ${formatCount(node?.outgoing)} out)`}</dd></div>
        <div><dt>Worst freshness</dt><dd><StatusBadge value={node?.worstFreshness ?? 'unknown'} /></dd></div>
        <div><dt>Provenance</dt><dd>{node?.provenanceClasses.length ? node.provenanceClasses.map(c => <span key={c} style={{ marginRight: 6 }}><StatusBadge value={c} /></span>) : '—'}</dd></div>
        <div><dt>First recorded</dt><dd>{node?.firstRecordedAt ? date(node.firstRecordedAt) : '—'}</dd></div>
        <div><dt>Last verified</dt><dd>{node?.lastVerifiedAt ? date(node.lastVerifiedAt) : '—'}</dd></div>
      </dl>
      {node?.unconnected ? <div className="gap-card"><AlertTriangle size={16} /><div><strong>Unconnected — no stored edges in this graph</strong><p>No stored edge touches this node. It is listed and drawn, not hidden.</p></div></div> : <>
        <h3 className="section-title">Stored edges on this node</h3>
        <dl className="definition-list">
          {nodeEdges.map(e => <div key={e.id}><dt>{e.label}</dt><dd>{e.source.id === node?.id ? '→' : '←'} {safeShort(e.source.id === node?.id ? e.target.id : e.source.id, 36)} · <StatusBadge value={e.status} /> <StatusBadge value={e.freshness} /></dd></div>)}
        </dl>
      </>}
      <h3 className="section-title">Raw evidence</h3>
      <JsonView value={node} title="View node evidence (JSON)" />
    </div>
  </Panel>;
}
