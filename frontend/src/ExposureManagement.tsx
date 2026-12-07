/**
 * Exposure Management — the first of the nine approved P7 pages.
 *
 * An operational page that answers "what is exposed, to what, and how sure
 * are we?" for ONE inventory's security graph. It consumes the genuine
 * projection from GET /api/v4/inventories/{id}/security-graph (nodes,
 * edges, provenance, coverage, attribution, freshness) and derives
 * exposure findings from stored edges only:
 *
 *   ADVISORY --AFFECTS--> COMPONENT --CONTAINS (reversed)--> SBOM_SCAN
 *   --HAS_SCAN (reversed)--> RESOURCE, with CONTRACT --PROTECTS--> RESOURCE
 *   as the protecting-contract check.
 *
 * What this page does NOT do (no P3 attack-path engine exists yet):
 * - No multi-hop attack paths. The blast-radius query (/api/impact) is
 *   single-hop by design (depth > 1 is a 422), and this page reports
 *   exactly that — one hop, labelled as such.
 * - No exposure risk score. Severity comes from the advisory node itself;
 *   the page never invents a score, a rating, or a "risk" number.
 * - No claim beyond the graph. A resource with no PROTECTS edge is
 *   reported as "no protecting contract in this graph", never as
 *   "unprotected" in absolute terms. Stale, superseded and invalidated
 *   edges are shown as such, never dropped as "no link".
 * - No decorative metrics. Every number on the page is a count of real
 *   graph items, and the coverage strip's numbers are clickable filters.
 *
 * Styling follows the existing design system only (components.tsx +
 * design-system/components.tsx + styles.css tokens). No new CSS classes.
 * Light and dark themes come from the [data-theme] tokens, as on every
 * other page. The layout is the standard detail-grid, which collapses to
 * one column at tablet width.
 *
 * G1 hardening: the graph response is untrusted input — labels can be
 * null, attributes can be missing, arrays can be malformed. Every field
 * routes through the safe helpers below, so a malformed graph renders an
 * inspectable "unknown" instead of unmounting the page.
 *
 * Wiring (for the main chat / App.tsx): add an "Exposure" nav item
 * (suggested group: Operate, after Vulnerabilities) and a route
 * `route.page === 'exposure' && <ExposureManagement id={route.id}
 * notify={notify} />`. The page takes no readOnly prop — it performs no
 * mutation, so there is nothing to disable for reviewers. It fetches its
 * own inventory list, so it needs no props from App beyond the optional
 * id. The graph types exported here belong in types.ts when the page
 * lands; they live here so the file is self-contained.
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, RefreshCw, ShieldAlert } from 'lucide-react';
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

/* ---------- Exposure derivation (pure: graph in, findings out) ---------- */

export interface FindingComponent {
  component: GraphNode; affectsEdges: GraphEdge[];
  scans: GraphNode[]; resources: GraphNode[];
}
export interface ExposureFinding {
  /** Row key: the advisory id. */
  id: string;
  advisory: GraphNode | null;
  severity: string; fixedVersion: string | null;
  components: FindingComponent[];
  scans: GraphNode[]; resources: GraphNode[];
  protectingContracts: GraphNode[];
  /** Worst freshness across every edge in the finding's chain. */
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
 * Derive exposure findings from a security-graph response. One finding per
 * ADVISORY node that has at least one AFFECTS edge to a COMPONENT. The
 * chain is followed over stored edges only, one hop at a time, and every
 * hop is kept in the finding so the inspector can cite it:
 * advisory --AFFECTS--> component, scan --CONTAINS--> component,
 * resource --HAS_SCAN--> scan, contract --PROTECTS--> resource.
 * An advisory with no AFFECTS edge is not a finding (nothing is exposed
 * through it in this graph) and is not listed. Nothing is inferred.
 */
export function deriveExposureFindings(graph: SecurityGraph): ExposureFinding[] {
  const nodes = asArray<GraphNode>(graph.nodes);
  const edges = asArray<GraphEdge>(graph.edges);
  const byKey = new Map<string, GraphNode>();
  for (const n of nodes) {
    if (typeof n?.type === 'string' && typeof n?.id === 'string') byKey.set(nodeKey(n.type, n.id), n);
  }
  const affectsByAdvisory = new Map<string, GraphEdge[]>();
  const containsByComponent = new Map<string, GraphEdge[]>();
  const hasScanByScan = new Map<string, GraphEdge[]>();
  const protectsByResource = new Map<string, GraphEdge[]>();
  for (const e of edges) {
    if (!e || typeof e.type !== 'string' || !e.source || !e.target) continue;
    if (e.type === 'AFFECTS' && e.source.type === 'ADVISORY' && e.target.type === 'COMPONENT') {
      const list = affectsByAdvisory.get(e.source.id) ?? [];
      list.push(e); affectsByAdvisory.set(e.source.id, list);
    } else if (e.type === 'CONTAINS' && e.source.type === 'SBOM_SCAN' && e.target.type === 'COMPONENT') {
      const list = containsByComponent.get(e.target.id) ?? [];
      list.push(e); containsByComponent.set(e.target.id, list);
    } else if (e.type === 'HAS_SCAN' && e.source.type === 'RESOURCE' && e.target.type === 'SBOM_SCAN') {
      const list = hasScanByScan.get(e.target.id) ?? [];
      list.push(e); hasScanByScan.set(e.target.id, list);
    } else if (e.type === 'PROTECTS' && e.source.type === 'CONTRACT' && e.target.type === 'RESOURCE') {
      const list = protectsByResource.get(e.target.id) ?? [];
      list.push(e); protectsByResource.set(e.target.id, list);
    }
  }
  const findings: ExposureFinding[] = [];
  for (const [advisoryId, affectsEdges] of [...affectsByAdvisory.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const advisory = byKey.get(nodeKey('ADVISORY', advisoryId)) ?? null;
    const components: FindingComponent[] = [];
    const scanKeys = new Set<string>();
    const resourceKeys = new Set<string>();
    const contractKeys = new Set<string>();
    const chainEdges: GraphEdge[] = [...affectsEdges];
    for (const edge of affectsEdges) {
      const component = byKey.get(nodeKey('COMPONENT', edge.target.id));
      if (!component) continue;
      const containsEdges = containsByComponent.get(edge.target.id) ?? [];
      const scans: GraphNode[] = [];
      for (const ce of containsEdges) {
        const scan = byKey.get(nodeKey('SBOM_SCAN', ce.source.id));
        if (scan) { scans.push(scan); scanKeys.add(nodeKey('SBOM_SCAN', ce.source.id)); }
      }
      chainEdges.push(...containsEdges);
      const resources: GraphNode[] = [];
      for (const scan of scans) {
        const hasScanEdges = hasScanByScan.get(scan.id) ?? [];
        for (const he of hasScanEdges) {
          const resource = byKey.get(nodeKey('RESOURCE', he.source.id));
          if (resource) { resources.push(resource); resourceKeys.add(nodeKey('RESOURCE', he.source.id)); }
        }
        chainEdges.push(...hasScanEdges);
      }
      // De-duplicate the component's resources (one component can reach the
      // same resource through several scans).
      const seen = new Set<string>();
      const uniqueResources = resources.filter(r => {
        const k = nodeKey('RESOURCE', r.id);
        if (seen.has(k)) return false;
        seen.add(k); return true;
      });
      components.push({ component, affectsEdges: affectsEdges.filter(a => a.target.id === edge.target.id), scans, resources: uniqueResources });
    }
    const scans = [...scanKeys].map(k => byKey.get(k)!).filter(Boolean);
    const resources = [...resourceKeys].map(k => byKey.get(k)!).filter(Boolean);
    const protectingContracts: GraphNode[] = [];
    for (const resource of resources) {
      const protectsEdges = protectsByResource.get(resource.id) ?? [];
      chainEdges.push(...protectsEdges);
      for (const pe of protectsEdges) {
        const contract = byKey.get(nodeKey('CONTRACT', pe.source.id));
        if (contract && !contractKeys.has(nodeKey('CONTRACT', pe.source.id))) {
          contractKeys.add(nodeKey('CONTRACT', pe.source.id));
          protectingContracts.push(contract);
        }
      }
    }
    const freshnessCounts: Record<string, number> = {};
    let worst = 'fresh';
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
      id: advisoryId, advisory, severity: severityOf(advisory),
      fixedVersion: typeof nodeAttr(advisory, 'fixed_version') === 'string' ? nodeAttr(advisory, 'fixed_version') as string : null,
      components, scans, resources, protectingContracts,
      worstFreshness: worst, freshnessCounts,
      provenanceClasses: [...provenanceClasses].sort(),
      firstRecordedAt, lastVerifiedAt, edgeCount: chainEdges.length,
    });
  }
  return findings;
}

/** The exposure subgraph for DependencyGraph: advisories, their components,
 *  scans, resources and protecting contracts — real nodes and edges only.
 *  Node tone: advisory by severity (critical/high bad, medium warn),
 *  resource warn when no protecting contract exists in the graph, good
 *  when one does, contract good, everything else neutral. */
export function exposureSubgraph(graph: SecurityGraph, findings: ExposureFinding[]): { nodes: DsGraphNode[]; edges: DsGraphEdge[] } {
  const nodes = asArray<GraphNode>(graph.nodes);
  const edges = asArray<GraphEdge>(graph.edges);
  const byKey = new Map<string, GraphNode>();
  for (const n of nodes) {
    if (typeof n?.type === 'string' && typeof n?.id === 'string') byKey.set(nodeKey(n.type, n.id), n);
  }
  const keepNodes = new Set<string>();
  const keepEdges = new Set<string>();
  const protectedResources = new Set<string>();
  for (const f of findings) {
    keepNodes.add(nodeKey('ADVISORY', f.id));
    for (const c of f.components) {
      keepNodes.add(nodeKey('COMPONENT', c.component.id));
      for (const s of c.scans) keepNodes.add(nodeKey('SBOM_SCAN', s.id));
      for (const r of c.resources) keepNodes.add(nodeKey('RESOURCE', r.id));
    }
    for (const contract of f.protectingContracts) keepNodes.add(nodeKey('CONTRACT', contract.id));
  }
  for (const e of edges) {
    if (!e || typeof e.type !== 'string' || !e.source || !e.target) continue;
    const sk = nodeKey(e.source.type, e.source.id);
    const tk = nodeKey(e.target.type, e.target.id);
    if (keepNodes.has(sk) && keepNodes.has(tk)) keepEdges.add(e.id);
    if (e.type === 'PROTECTS') protectedResources.add(tk);
  }
  const dsNodes: DsGraphNode[] = [...keepNodes].map(k => {
    const n = byKey.get(k)!;
    let tone: DsGraphNode['tone'] = 'neutral';
    if (n.type === 'ADVISORY') {
      const sev = severityOf(n);
      tone = sev === 'critical' || sev === 'high' ? 'bad' : sev === 'medium' ? 'warn' : 'neutral';
    } else if (n.type === 'RESOURCE') {
      tone = protectedResources.has(k) ? 'good' : 'warn';
    } else if (n.type === 'CONTRACT') {
      tone = 'good';
    }
    return {
      id: n.id, label: safeText(n.label, n.id), kind: safeLabel(n.kind ?? n.type),
      tone, detail: n.type === 'ADVISORY'
        ? `Severity ${severityOf(n)}${nodeAttr(n, 'fixed_version') ? ` · fixed in ${nodeAttr(n, 'fixed_version')}` : ''}`
        : n.type === 'RESOURCE'
        ? protectedResources.has(k) ? 'Protected by a contract in this graph' : 'No protecting contract in this graph'
        : safeText(n.kind ?? n.type),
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
const SEVERITY_OPTIONS = ['critical', 'high', 'medium', 'low', 'unknown'];
const IMPACT_BUCKETS: { key: string; label: string }[] = [
  { key: 'components', label: 'Components' },
  { key: 'scans', label: 'SBOM scans' },
  { key: 'releases', label: 'Releases' },
  { key: 'workloads', label: 'Workloads' },
  { key: 'contracts', label: 'Contracts' },
  { key: 'analyses', label: 'Assessments' },
];

export default function ExposureManagement({ id, notify }: {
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
  const [tab, setTab] = useState('findings');
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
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

  const loadGraph = useCallback(async (inventoryId: string, signal?: AbortSignal) => {
    if (!inventoryId) { setGraph(null); return; }
    setGraphLoading(true); setGraphError('');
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
    } catch (e) {
      if ((e as Error).name !== 'AbortError') {
        setGraphError((e as Error).message);
        setGraph(null);
        notify((e as Error).message);
      }
    } finally { setGraphLoading(false); }
  }, [notify]);
  useEffect(() => {
    if (!selectedId) return;
    const controller = new AbortController();
    void loadGraph(selectedId, controller.signal);
    return () => controller.abort();
  }, [selectedId, graphVersion, loadGraph]);
  // Silent 5 s visible-tab refresh, the same interval App.tsx uses for the
  // overview — the graph is a live projection, so a stale view is a wrong
  // view. A silent refetch never unmounts the findings table or the
  // inspector; on failure the last good graph stays on screen.
  useEffect(() => {
    const refresh = () => { if (document.visibilityState === 'visible' && selectedId) void loadGraph(selectedId); };
    const timer = window.setInterval(refresh, 5000);
    window.addEventListener('focus', refresh);
    return () => { window.clearInterval(timer); window.removeEventListener('focus', refresh); };
  }, [selectedId, loadGraph]);

  const findings = useMemo(() => graph ? deriveExposureFindings(graph) : [], [graph]);
  const subgraph = useMemo(() => graph ? exposureSubgraph(graph, findings) : { nodes: [] as DsGraphNode[], edges: [] as DsGraphEdge[] }, [graph, findings]);
  const staleCount = useMemo(() => graph ? staleEdgeCount(graph) : 0, [graph]);
  const advisoryCount = useMemo(() => graph ? asArray<GraphNode>(graph.nodes).filter(n => n?.type === 'ADVISORY').length : 0, [graph]);
  const affectedComponents = useMemo(() => new Set(findings.flatMap(f => f.components.map(c => c.component.id))).size, [findings]);
  const affectedResources = useMemo(() => new Set(findings.flatMap(f => f.resources.map(r => r.id))).size, [findings]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings.filter(f => {
      if (severityFilter && f.severity !== severityFilter) return false;
      if (freshnessFilter && f.worstFreshness !== freshnessFilter) return false;
      if (provenanceFilter && !f.provenanceClasses.includes(provenanceFilter)) return false;
      if (q) {
        const hay = [
          f.id, f.severity, f.fixedVersion ?? '',
          ...f.components.map(c => `${safeText(c.component.label, '')} ${attrText(c.component, 'name', '')} ${c.component.id}`),
          ...f.resources.map(r => `${safeText(r.label, '')} ${r.id}`),
          ...f.scans.map(s => `${safeText(s.label, '')} ${s.id}`),
        ].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, search, severityFilter, freshnessFilter, provenanceFilter]);

  const selectedFinding = useMemo(
    () => filtered.find(f => f.id === selectedFindingId) ?? findings.find(f => f.id === selectedFindingId) ?? null,
    [filtered, findings, selectedFindingId],
  );

  // Single-hop blast radius for the selected advisory. The endpoint is
  // single-hop by design; the panel labels it as such and lists the
  // unknown legs the server reports, so a missing hop reads as "unknown",
  // never as "no impact".
  useEffect(() => {
    if (!selectedFinding) { setImpact(null); setImpactError(''); return; }
    const controller = new AbortController();
    setImpactLoading(true); setImpactError(''); setImpact(null);
    const query = new URLSearchParams({
      entity_type: 'ADVISORY', entity_id: selectedFinding.id, depth: '1',
    });
    api<ImpactResult>(`/impact?${query}`, { signal: controller.signal })
      .then(result => { if (!controller.signal.aborted) setImpact(result); })
      .catch(e => { if (!controller.signal.aborted && (e as Error).name !== 'AbortError') setImpactError((e as Error).message); })
      .finally(() => { if (!controller.signal.aborted) setImpactLoading(false); });
    return () => controller.abort();
  }, [selectedFinding?.id]);

  function selectFinding(finding: ExposureFinding | null) {
    setSelectedFindingId(finding?.id ?? '');
    setSelectedGraphNodeId(finding?.id ?? null);
  }
  function selectGraphNode(node: DsGraphNode) {
    setSelectedGraphNodeId(node.id);
    // A graph node belongs to the first finding that contains it; an
    // advisory node is its own finding. Selecting a node never invents a
    // finding — if no finding contains it, the inspector keeps the last
    // selected finding and the node is shown in the graph inspector.
    const owner = findings.find(f =>
      f.id === node.id
      || f.components.some(c => c.component.id === node.id)
      || f.scans.some(s => s.id === node.id)
      || f.resources.some(r => r.id === node.id)
      || f.protectingContracts.some(c => c.id === node.id));
    if (owner) setSelectedFindingId(owner.id);
  }
  function clearFilters() {
    setSearch(''); setSeverityFilter(''); setFreshnessFilter(''); setProvenanceFilter('');
  }
  const selectedInventory = inventories.find(s => s.id === selectedId);
  const hasFilters = Boolean(search || severityFilter || freshnessFilter || provenanceFilter);

  if (invLoading) return <div className="page-loading"><Spinner text="Loading inventories" /></div>;
  if (invError && !inventories.length) return <><PageHeading title="Exposure Management" /><ErrorState message={invError} onRetry={() => void loadInventories()} /></>;
  if (!inventories.length) return <><PageHeading title="Exposure Management" description="Exposure findings are derived from an inventory's security graph." /><EmptyState title="No inventory to assess" description="Import or collect an inventory first; exposure findings are derived from a saved inventory's security graph." icon={<ShieldAlert size={26} />} /></>;

  return <>
    <PageHeading
      title="Exposure Management"
      description="Exposure findings derived from one inventory's security graph — advisories, the components they affect, and the resources those components reach. Every finding cites the stored edges it stands on; nothing here is scored or simulated."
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
    {graphLoading && !graph ? <div className="page-loading"><Spinner text="Loading security graph" /></div> : !graph ? <EmptyState title="No security graph for this inventory" description="The graph could not be loaded. Try another inventory, or refresh." icon={<ShieldAlert size={26} />} action={<button className="button" onClick={() => setGraphVersion(v => v + 1)}>Refresh graph</button>} /> : <>
      <div className="metrics compact-metrics">
        <button className="metric" onClick={() => { setSeverityFilter(''); setFreshnessFilter(''); setProvenanceFilter(''); setTab('findings'); }} title="Show all findings"><span>Advisories in graph</span><strong>{advisoryCount.toLocaleString()}</strong><p>{findings.length.toLocaleString()} with affected components</p></button>
        <button className="metric" onClick={() => { setSeverityFilter(''); setFreshnessFilter(''); setProvenanceFilter(''); setTab('findings'); }} title="Show all findings"><span>Affected components</span><strong>{affectedComponents.toLocaleString()}</strong><p>{affectedResources.toLocaleString()} affected resources</p></button>
        <button className="metric" onClick={() => { setFreshnessFilter('stale'); setTab('findings'); }} title="Show findings whose evidence includes a stale edge"><span>Stale edges</span><strong>{staleCount.toLocaleString()}</strong><p>{staleCount === 1 ? 'edge is stale — not clean' : 'edges are stale — not clean'}</p></button>
        <button className="metric" onClick={() => setTab('coverage')} title="Open coverage and assumptions"><span>Projected edges</span><strong>{formatCount(graph.coverage.projected_relationships)}</strong><p>{formatCount(graph.coverage.declared_relationships)} declared · {formatCount(graph.coverage.unresolved_relationships)} unresolved</p></button>
      </div>
      <p className="muted small">
        Inventory {safeText(selectedInventory?.name, selectedId)} · origin {safeLabel(graph.inventory.origin)} · collected {graph.inventory.collected_at ? date(graph.inventory.collected_at) : '—'} · graph as of {date(graph.as_of)} · projection {safeShort(graph.attribution.projection_sha256, 18)}
        {graph.coverage.unpromoted_relationships > 0 && <> · {formatCount(graph.coverage.unpromoted_relationships)} declared relationship{graph.coverage.unpromoted_relationships === 1 ? '' : 's'} never stored</>}
      </p>
      <Panel>
        <Tabs tabs={[
          { key: 'findings', name: 'Findings', count: filtered.length },
          { key: 'graph', name: 'Exposure graph', count: subgraph.nodes.length },
          { key: 'coverage', name: 'Coverage & assumptions' },
        ]} active={tab} onChange={setTab} />
        {tab === 'findings' && <>
          <Panel title="Exposure findings" subtitle={`${filtered.length} of ${findings.length} findings${hasFilters ? ' — filters active' : ''}`}>
            <div className="panel-padding"><Toolbar
              search={{ value: search, onChange: setSearch, placeholder: 'Search advisory, component, resource' }}
              filters={<>
                <SelectFilter label="Severity" value={severityFilter} onChange={setSeverityFilter} options={[{ value: '', label: 'All severities' }, ...SEVERITY_OPTIONS.map(v => ({ value: v, label: label(v) }))]} />
                <SelectFilter label="Freshness" value={freshnessFilter} onChange={setFreshnessFilter} options={[{ value: '', label: 'Any freshness' }, ...FRESHNESS_OPTIONS.map(v => ({ value: v, label: label(v) }))]} />
                <SelectFilter label="Provenance" value={provenanceFilter} onChange={setProvenanceFilter} options={[{ value: '', label: 'Any provenance' }, ...PROVENANCE_OPTIONS.map(v => ({ value: v, label: label(v) }))]} />
              </>}
              resultCount={`${filtered.length} shown`}
              actions={hasFilters ? <button className="button small-button" onClick={clearFilters}>Clear filters</button> : undefined}
            /></div>
            {graphLoading ? <div className="panel-padding"><Spinner text="Refreshing graph" /></div> : <DataTable<ExposureFinding> columns={[
              { key: 'advisory', header: 'Advisory', render: f => <><strong>{safeText(f.id)}</strong>{f.advisory?.label && f.advisory.label !== f.id && <small>{safeText(f.advisory.label)}</small>}</>, sortValue: f => f.id },
              { key: 'severity', header: 'Severity', render: f => <StatusBadge value={f.severity} />, sortValue: f => severityRank(f.severity) },
              { key: 'components', header: 'Affected components', render: f => <>{formatCount(f.components.length)}<small>{f.components.slice(0, 2).map(c => safeText(c.component.label, c.component.id)).join(', ')}{f.components.length > 2 ? ` +${f.components.length - 2} more` : ''}</small></>, sortValue: f => f.components.length },
              { key: 'resources', header: 'Affected resources', render: f => <>{formatCount(f.resources.length)}<small>{f.protectingContracts.length ? `${f.protectingContracts.length} protecting contract${f.protectingContracts.length === 1 ? '' : 's'}` : 'No protecting contract in this graph'}</small></>, sortValue: f => f.resources.length },
              { key: 'freshness', header: 'Worst freshness', render: f => <><StatusBadge value={f.worstFreshness} /><small>{f.edgeCount} evidence edge{f.edgeCount === 1 ? '' : 's'}</small></>, sortValue: f => freshnessRank(f.worstFreshness) },
              { key: 'provenance', header: 'Provenance', render: f => f.provenanceClasses.length ? f.provenanceClasses.map(c => <span key={c} style={{ display: 'block' }}><StatusBadge value={c} /></span>) : '—' },
              { key: 'first', header: 'First recorded', render: f => f.firstRecordedAt ? date(f.firstRecordedAt) : '—', sortValue: f => f.firstRecordedAt ?? '' },
            ]} rows={filtered} onRowClick={selectFinding} emptyTitle="No exposure findings" emptyDescription={findings.length ? 'No findings match the current filters. Clear them to see all findings for this inventory.' : 'This graph has no advisory with an AFFECTS edge to a component — nothing is exposed through a recorded advisory here. That is a statement about this graph, not a clean bill of health.'} />}
          </Panel>
          <FindingInspector finding={selectedFinding} inventoryId={selectedId} impact={impact} impactLoading={impactLoading} impactError={impactError} onClose={() => selectFinding(null)} />
        </>}
        {tab === 'graph' && <Panel title="Exposure graph" subtitle="Advisories, affected components, their scans and resources, and protecting contracts — real nodes and edges from this graph only. Select a node to inspect its finding.">
          <div className="panel-padding">
            {!subgraph.nodes.length
              ? <EmptyState title="No exposure graph to draw" description="This graph has no advisory with an AFFECTS edge to a component, so there is no exposure subgraph. Switch to Coverage & assumptions to see what the graph does contain." icon={<ShieldAlert size={26} />} />
              : <DependencyGraph nodes={subgraph.nodes} edges={subgraph.edges} selectedId={selectedGraphNodeId} onSelect={selectGraphNode} title={`${subgraph.nodes.length} nodes · ${subgraph.edges.length} relationships`} />}
            <p className="muted small">Node colours: advisory by severity; resource green when a protecting contract exists in this graph, amber when none does; contract green. The graph shows the exposure subgraph only — not the full inventory graph.</p>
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
            <h3 className="section-title">What this graph does not cover</h3>
            <p className="muted small">COLLECTED_FROM and DATA_SOURCE legs need collection-run evidence and are not projected yet. Evidence-review and evidence-monitor legs need their own evidence kinds and are not projected yet. The “assumption” provenance class is unpopulated — no edge in the store carries it, and it is never backfilled by guessing. Multi-hop attack paths and a blast radius beyond one hop do not exist yet (P3); the impact panel on a finding is single-hop only.</p>
          </div>
        </Panel>}
      </Panel>
    </>}
  </>;
}

/* ---------- Evidence inspector ---------- */

function FindingInspector({ finding, inventoryId, impact, impactLoading, impactError, onClose }: {
  finding: ExposureFinding | null; inventoryId: string;
  impact: ImpactResult | null; impactLoading: boolean; impactError: string;
  onClose: () => void;
}) {
  if (!finding) return <Panel title="Evidence inspector" subtitle="Select a finding to inspect its evidence.">
    <EmptyState title="No finding selected" description="Select a row in the findings table, or a node in the exposure graph, to inspect the advisory, its affected components and resources, and the stored edges the finding stands on." icon={<ShieldAlert size={26} />} />
  </Panel>;
  const affectedByBucket = impact ? IMPACT_BUCKETS.map(b => ({
    ...b, ids: asArray<string>(impact.affected?.[b.key]),
  })) : [];
  return <Panel title="Evidence inspector" subtitle={`${safeText(finding.id)} · ${finding.edgeCount} evidence edges`} action={<button className="button small-button" onClick={onClose}>Clear selection</button>}>
    <div className="panel-padding">
      <div className="finding-heading">
        <h3>{safeText(finding.id)}</h3>
        <StatusBadge value={finding.severity} />
      </div>
      <dl className="definition-list">
        <div><dt>Advisory</dt><dd>{safeText(finding.advisory?.label, finding.id)}</dd></div>
        <div><dt>Fixed version</dt><dd>{finding.fixedVersion ? <span className="mono">{finding.fixedVersion}</span> : 'No fixed version recorded'}</dd></div>
        <div><dt>Worst freshness</dt><dd><StatusBadge value={finding.worstFreshness} /> <span className="muted small">{Object.entries(finding.freshnessCounts).map(([k, v]) => `${v} ${k}`).join(' · ')}</span></dd></div>
        <div><dt>Provenance</dt><dd>{finding.provenanceClasses.length ? finding.provenanceClasses.map(c => <span key={c} style={{ marginRight: 6 }}><StatusBadge value={c} /></span>) : '—'}</dd></div>
        <div><dt>First recorded</dt><dd>{finding.firstRecordedAt ? date(finding.firstRecordedAt) : '—'}</dd></div>
        <div><dt>Last verified</dt><dd>{finding.lastVerifiedAt ? date(finding.lastVerifiedAt) : '—'}</dd></div>
        <div><dt>Affected components</dt><dd>{finding.components.length ? finding.components.map(c => <span key={c.component.id} style={{ display: 'block' }} title={c.component.id}>{safeText(c.component.label, c.component.id)} <small className="mono">{safeShort(c.component.id, 24)}</small></span>) : 'None recorded'}</dd></div>
        <div><dt>Affected resources</dt><dd>{finding.resources.length ? finding.resources.map(r => <span key={r.id} style={{ display: 'block' }} title={r.id}>{safeText(r.label, r.id)} <small className="mono">{safeShort(r.id, 24)}</small></span>) : 'None recorded — the affected components have no recorded scan or resource in this graph'}</dd></div>
        <div><dt>Protecting contracts</dt><dd>{finding.protectingContracts.length ? finding.protectingContracts.map(c => <span key={c.id} style={{ display: 'block' }}>{safeText(c.label, c.id)} <small>{attrText(c, 'version', '')}</small></span>) : 'No protecting contract in this graph'}</dd></div>
      </dl>
      <h3 className="section-title">Affected entities — single hop</h3>
      {impactLoading ? <Spinner text="Loading single-hop impact" /> : impactError ? <ErrorBanner message={impactError} /> : !impact ? <p className="muted small">No impact result for this advisory yet.</p> : <>
        {impact.advisory_freshness === 'stale' && <div className="error-banner" role="alert">The advisory link is stale — this finding is not clean.</div>}
        <dl className="definition-list">
          {affectedByBucket.map(b => <div key={b.key}><dt>{b.label}</dt><dd>{b.ids.length ? `${b.ids.length} — ${b.ids.slice(0, 3).map(x => safeShort(x, 28)).join(', ')}${b.ids.length > 3 ? ` +${b.ids.length - 3} more` : ''}` : 'None'}</dd></div>)}
          <div><dt>Generated</dt><dd>{date(impact.generated_at)}</dd></div>
        </dl>
        {impact.unknown.length > 0 && <><h3 className="section-title">Unknown legs</h3>
          {impact.unknown.map((u, i) => <div className="gap-card" key={i}><AlertTriangle size={16} /><div><strong>{safeText(u.missing_link)}</strong><p>{safeText(u.reason)}</p><small>Would need: {safeText(u.would_need)}</small></div></div>)}
          <p className="muted small">Unknown legs are reported, not hidden: a missing hop means the impact cannot be determined from stored evidence.</p></>}
      </>}
      <h3 className="section-title">Raw evidence</h3>
      <JsonView value={{
        advisory: finding.advisory,
        components: finding.components.map(c => ({
          component: c.component,
          affects: c.affectsEdges.map(e => ({
            id: e.id, type: e.type, status: e.status, freshness: e.freshness,
            provenance: e.provenance,
          })),
          scans: c.scans.map(s => s.id), resources: c.resources.map(r => r.id),
        })),
        protecting_contracts: finding.protectingContracts.map(c => c.id),
      }} title="View finding evidence (JSON)" />
      <p className="muted small"><a href={`#/inventories/${encodeURIComponent(inventoryId)}`}>Open the inventory this graph was projected from</a></p>
    </div>
  </Panel>;
}
