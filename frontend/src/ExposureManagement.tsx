/**
 * Exposure Management — the first of the nine approved P7 pages,
 * reworked to the P3 shared evidence contract (slice 2).
 *
 * An operational page that answers "what is exposed, to what, and how
 * sure are we?" for ONE inventory's security graph. It consumes the
 * genuine projection from GET /api/v4/inventories/{id}/security-graph
 * (nodes, edges, provenance, coverage, attribution, freshness) and
 * derives exposure findings from stored edges only — by a client-side
 * mirror of the P3 correlator (`correlate_exposure`, backend/app/
 * exposure.py, slice 2, Addendum 329 PASS), over the SAME schema-6
 * inventory graph response the correlator reads.
 *
 * The derivation follows the correlator's rules exactly:
 *
 *   ADVISORY --AFFECTS--> COMPONENT --CONTAINS (reversed)--> SBOM_SCAN
 *   --HAS_SCAN (reversed)--> RESOURCE, and when the scanned resource
 *   is not a release artifact, exactly ONE stored CONTAINS hop from
 *   that resource to a release artifact (slice 1b, Addendum 322).
 *
 * Findings have a level. "release" — the vulnerability is attributed
 * to a release artifact, only with deployment evidence (a direct
 * HAS_SCAN edge from the release, or one followed CONTAINS hop).
 * "instance" — the vulnerability is exposed on the scanned resource
 * itself, emitted exactly when release attribution cannot be
 * established (unknown: no hop to a release; ambiguous: the
 * deployment evidence disagrees), and never dropped because the
 * release leg is missing. When attribution IS established the finding
 * is the release-level one — the same exposure is not reported twice
 * at two levels for one leg.
 *
 * The two namings are reconciled, not shrunk (Addendum 327). The
 * page's i-web naming IS the instance-level finding; the correlator's
 * release naming IS the release-level finding; same exposure, linked
 * by followed_hop. On the P7 graph the correlator returns 2
 * release-level findings and 0 instance-level ones, and this page
 * shows the same 2 release-level findings — but it preserves the
 * protecting-contract display for i-web (the followed hop's
 * intermediate resource) alongside the followed hop, because that is
 * the deployment context that makes the finding actionable. The page
 * is NOT narrowed merely to make the counts match.
 *
 * UNKNOWN with reason and would_need where the link is missing or
 * ambiguous; dedupe by (advisory, component, scan, affected), direct
 * wins over followed, alternates recorded; provenance and
 * worst-of-chain freshness on every finding; every finding states it
 * is a detected exposure, not a verified modeled attack path — in its
 * statement and its assumptions. The statement and the first
 * assumption are LEVEL-AWARE (Addendum 329 wording finding): a
 * release finding says "scanned release artifact"; an instance
 * finding says "scanned resource". (The correlator's own
 * MODELED_STATEMENT / ASSUMPTIONS[0] still say "scanned release
 * artifact" on instance findings — a wording defect on the P3 side,
 * fixed here in the mirror; the correlator should adopt the same
 * wording when it is next revised.)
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
 * other page.
 *
 * G1 hardening: the graph response is untrusted input — labels can be
 * null, attributes can be missing, arrays can be malformed. Every field
 * routes through the safe helpers below, so a malformed graph renders an
 * inspectable "unknown" instead of unmounting the page. The derivation
 * itself never throws: a malformed response yields no findings and a
 * visible error, and a correlation above the 500-finding bound yields
 * no findings and a visible bound error (fail-closed, mirroring the
 * correlator's ExposureLimitError).
 *
 * Client-side mirror vs backend endpoint: the page CAN honestly mirror
 * the correlator client-side — the correlator is a pure function over
 * the exact graph response the page already fetches, deterministic and
 * bounded — so the mirror is the interim. A backend endpoint serving
 * correlator findings would be the cleaner long-term path (a single
 * source of truth, no drift risk between the two implementations), and
 * the page should consume it when it exists; the mirror is built so
 * the derivation functions can be replaced by a fetch without
 * touching the UI. No endpoint is invented here.
 *
 * Wiring (for the main chat / App.tsx): unchanged from the first
 * landing — nav item "Exposure Management" in the Operate group after
 * Vulnerabilities, route `route.page === 'exposure' &&
 * <ExposureManagement id={route.id} notify={notify} />`. The page
 * takes no readOnly prop — it performs no mutation, so there is
 * nothing to disable for reviewers. It fetches its own inventory
 * list, so it needs no props from App beyond the optional id. The
 * graph types exported here belong in types.ts when the page lands;
 * they live here so the file is self-contained.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, RefreshCw, ShieldAlert } from 'lucide-react';
import { api, send } from './api';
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

/* ---------- Exposure derivation (client-side mirror of the P3 correlator) ---------- */

/**
 * A faithful TypeScript port of the P3 correlator's `correlate_exposure`
 * (backend/app/exposure.py, slice 2) over the same schema-6 inventory
 * graph response. The rules are the correlator's, not the page's:
 * levels, release attribution, followed hop, dedupe with direct-wins
 * and alternate paths, per-edge provenance, worst-of-chain freshness,
 * the 500-finding bound. Two deliberate differences, both recorded:
 * (a) the statement and the first assumption are LEVEL-AWARE here
 * (Addendum 329 wording finding — the correlator's own strings still
 * say "scanned release artifact" on instance findings); (b) the
 * mirror never throws — a malformed response yields no findings and
 * `inputError`, and a correlation above the bound yields no findings
 * and `limitError` (fail-closed, mirroring ExposureLimitError).
 * The finding id is the dedupe tuple (advisory|component|scan|
 * affected), not the correlator's sha256 of the same tuple — the
 * browser has no synchronous sha256, and the tuple is the key the
 * dedupe actually uses.
 */

export const SUPPORTED_SCHEMA_VERSION = 7;
export const SUPPORTED_SCOPE = 'saved_inventory_evidence';
export const MAX_FINDINGS = 500;
const MAX_ALTERNATE_PATHS = 10;
const RELEASE_KIND = 'release_artifact';
const PROVENANCE_CLASSES = new Set(['observed', 'imported_declaration', 'derived_fact', 'assumption', 'unknown']);

export type ExposureLevel = 'release' | 'instance';
export type AttributionStatus = 'attributed' | 'unknown' | 'ambiguous';

export interface ReleaseAttribution {
  status: AttributionStatus;
  releases: string[];
  candidates: string[];
  reason: string | null;
  wouldNeed: string | null;
}
export interface UnknownLeg {
  missing_link: string; reason: string; would_need: string;
}
export interface FollowedHop {
  intermediate: GraphNode | null;
  edgeId: string;
  relType: string;
}
export interface AlternatePath {
  edgeIds: string[];
  followedHop: FollowedHop | null;
}
export interface ExposureFinding {
  /** Row key: the dedupe tuple advisory|component|scan|affected. */
  id: string;
  level: ExposureLevel;
  /** The affected resource: the attributed release, or the scanned
   *  resource on an instance finding. */
  affected: GraphNode | null;
  advisory: GraphNode | null;
  severity: string; fixedVersion: string | null;
  component: GraphNode | null;
  scan: GraphNode | null;
  /** The HAS_SCAN source — the resource the scan actually ran on. */
  scannedResource: GraphNode | null;
  followedHop: FollowedHop | null;
  /** Contracts that PROTECT the scanned resource (the deployment
   *  context that makes the finding actionable). Active edges only. */
  protectingContracts: GraphNode[];
  releaseAttribution: ReleaseAttribution;
  unknownLegs: UnknownLeg[];
  assumptions: string[];
  statement: string;
  /** Worst freshness across every chain edge. */
  freshness: string;
  edgeFreshness: Record<string, string>;
  provenance: Record<string, string>;
  provenanceClasses: string[];
  firstRecordedAt: string | null; lastVerifiedAt: string | null;
  edgeCount: number;
  chainEdgeIds: string[];
  alternatePaths: AlternatePath[];
  alternatePathsTruncated: boolean;
}
export interface ExposureCorrelation {
  findings: ExposureFinding[];
  coverage: {
    instanceFindings: number; releaseFindings: number;
    findingsViaFollowedHop: number; ambiguousAttributions: number;
    duplicatePathsMerged: number; excludedChainLinks: number;
    unresolvedChainLinks: number; scannedWithoutRelease: number;
  };
  /** A malformed graph response (never throws — G1). */
  inputError: string | null;
  /** The 500-finding bound was exceeded; findings is empty. */
  limitError: boolean;
}

function nodeKey(type: string, id: string): string {
  return `${type}|${id}`;
}
function edgeSortKey(edge: GraphEdge): string {
  return typeof edge.id === 'string' ? edge.id : '';
}
function provenanceClassification(edge: GraphEdge): string {
  const c = edge.provenance && typeof edge.provenance.classification === 'string'
    ? edge.provenance.classification : 'unknown';
  return PROVENANCE_CLASSES.has(c) ? c : 'unknown';
}

/** Level-aware modeled statement (Addendum 329 wording finding). */
export function modeledStatement(level: ExposureLevel): string {
  const subject = level === 'release' ? 'the scanned release artifact' : 'the scanned resource';
  return `Detected exposure over stored evidence — not an observed compromise and not a verified modeled attack path. The vulnerable component version is present in ${subject}; this finding does not state that the vulnerability was reached, exploited, or that any workload is compromised.`;
}
function assumptionsFor(level: ExposureLevel, followedHop: FollowedHop | null, affectedId: string): string[] {
  const subject = level === 'release' ? 'the scanned release artifact' : 'the scanned resource';
  const list = [
    `The component version recorded in the scan is the version present in ${subject}.`,
    'Exposure means presence in the scanned artifact, not reachability or exploitability of the vulnerability in any running workload.',
    'No workload is named: no stored edge links a release to a workload.',
    'A finding is a detected exposure over stored evidence, not an observed compromise and not a verified modeled attack path.',
  ];
  if (followedHop) {
    list.push(`Followed hop: the scan ran against ${followedHop.intermediate ? followedHop.intermediate.id : 'unknown'}, which CONTAINS ${affectedId} (edge ${followedHop.edgeId}); the finding is formed on the release through this one stored hop, not as a direct scan of the release.`);
  }
  return list;
}
const WORKLOAD_UNKNOWN: UnknownLeg = {
  missing_link: 'release -> workload',
  reason: 'No stored edge links this release to a workload; the release\u2019s blast radius on workloads cannot be determined from stored evidence.',
  would_need: 'CONTAINS or DEPENDS_ON edge from a workload to this release',
};

export function deriveExposureFindings(graph: SecurityGraph): ExposureCorrelation {
  const emptyCoverage = {
    instanceFindings: 0, releaseFindings: 0, findingsViaFollowedHop: 0,
    ambiguousAttributions: 0, duplicatePathsMerged: 0, excludedChainLinks: 0,
    unresolvedChainLinks: 0, scannedWithoutRelease: 0,
  };
  const fail = (inputError: string | null, limitError = false): ExposureCorrelation => ({
    findings: [], coverage: { ...emptyCoverage }, inputError, limitError,
  });
  if (!graph || typeof graph !== 'object') return fail('Exposure correlation needs an inventory security-graph response object');
  const nodesIn = asArray<GraphNode>(graph.nodes);
  const edgesIn = asArray<GraphEdge>(graph.edges);
  if (!Array.isArray(graph.nodes) || !Array.isArray(graph.edges)) {
    return fail('Inventory security-graph response needs list \u2018nodes\u2019 and \u2018edges\u2019');
  }
  if (graph.schema_version !== SUPPORTED_SCHEMA_VERSION) {
    return fail(`Unsupported security-graph schema version: ${String(graph.schema_version)} (this correlator supports ${SUPPORTED_SCHEMA_VERSION})`);
  }
  if (graph.scope !== SUPPORTED_SCOPE) {
    return fail(`Unsupported security-graph scope: ${String(graph.scope)} (this correlator takes an inventory security graph, scope \u2018${SUPPORTED_SCOPE}\u2019)`);
  }

  // Node map: first record wins, duplicates counted, unparsable counted.
  const nodes = new Map<string, GraphNode>();
  let unparsable = 0;
  let duplicates = 0;
  for (const raw of nodesIn) {
    if (!raw || typeof raw.type !== 'string' || typeof raw.id !== 'string') { unparsable += 1; continue; }
    const key = nodeKey(raw.type, raw.id);
    if (nodes.has(key)) { duplicates += 1; continue; }
    nodes.set(key, raw);
  }
  void unparsable; void duplicates;

  // Chain edges, bucketed by role. An edge only counts for its role
  // when its endpoints have the exact types the allowed triples give.
  // Only status "active" forms a chain; anything else is excluded
  // (counted, never silently dropped).
  const affects: GraphEdge[] = [];
  const contains: GraphEdge[] = [];
  const hasScan: GraphEdge[] = [];
  const hasScanScanned: GraphEdge[] = [];
  const resourceContains: GraphEdge[] = [];
  const excluded: { edge_id: string | null; rel_type: string; status: string; reason: string }[] = [];
  let nonReleaseHasScan = 0;
  for (const raw of edgesIn) {
    if (!raw || typeof raw.type !== 'string' || !raw.source || !raw.target
        || typeof raw.source.type !== 'string' || typeof raw.source.id !== 'string'
        || typeof raw.target.type !== 'string' || typeof raw.target.id !== 'string') {
      unparsable += 1; continue;
    }
    const sourceKey = nodeKey(raw.source.type, raw.source.id);
    const relType = raw.type;
    let role: string | null = null;
    if (relType === 'AFFECTS' && raw.source.type === 'ADVISORY' && raw.target.type === 'COMPONENT') role = 'affects';
    else if (relType === 'CONTAINS' && raw.source.type === 'SBOM_SCAN' && raw.target.type === 'COMPONENT') role = 'contains';
    else if (relType === 'HAS_SCAN' && raw.source.type === 'RESOURCE' && raw.target.type === 'SBOM_SCAN') role = 'has_scan';
    else if (relType === 'CONTAINS' && raw.source.type === 'RESOURCE' && raw.target.type === 'RESOURCE') role = 'resource_contains';
    if (role === null) continue;
    if (role === 'resource_contains') { resourceContains.push(raw); continue; }
    if (raw.status !== 'active') {
      excluded.push({
        edge_id: typeof raw.id === 'string' ? raw.id : null, rel_type: relType, status: raw.status,
        reason: `Only active edges form an exposure chain; a ${raw.status} edge is historical, not current evidence.`,
      });
      continue;
    }
    if (role === 'affects') affects.push(raw);
    else if (role === 'contains') contains.push(raw);
    else {
      const sourceNode = nodes.get(sourceKey);
      if (!sourceNode || sourceNode.kind !== RELEASE_KIND) {
        nonReleaseHasScan += 1;
        hasScanScanned.push(raw);
        continue;
      }
      hasScan.push(raw);
    }
  }
  void nonReleaseHasScan;

  // Index the CONTAINS and HAS_SCAN legs by their shared node.
  const scansForComponent = new Map<string, GraphEdge[]>();
  for (const e of contains) {
    const list = scansForComponent.get(nodeKey(e.target.type, e.target.id)) ?? [];
    list.push(e); scansForComponent.set(nodeKey(e.target.type, e.target.id), list);
  }
  const releasesForScan = new Map<string, GraphEdge[]>();
  for (const e of hasScan) {
    const list = releasesForScan.get(nodeKey(e.target.type, e.target.id)) ?? [];
    list.push(e); releasesForScan.set(nodeKey(e.target.type, e.target.id), list);
  }
  const scannedForScan = new Map<string, GraphEdge[]>();
  for (const e of hasScanScanned) {
    const list = scannedForScan.get(nodeKey(e.target.type, e.target.id)) ?? [];
    list.push(e); scannedForScan.set(nodeKey(e.target.type, e.target.id), list);
  }

  const unresolved: { edge_id: string | null; rel_type: string; role: string; reason: string }[] = [];
  const unresolvedEdge = (edge: GraphEdge, role: string, reason: string) => {
    unresolved.push({ edge_id: typeof edge.id === 'string' ? edge.id : null, rel_type: edge.type, role, reason });
  };
  const excludedEdge = (edge: GraphEdge, reason: string) => {
    excluded.push({ edge_id: typeof edge.id === 'string' ? edge.id : null, rel_type: edge.type, status: edge.status, reason });
  };

  // Slice 1b — followed-hop pass (once, before any finding is built).
  // For each scanned non-release resource, look at its RESOURCE ->
  // RESOURCE CONTAINS edges: an active one to a release artifact is a
  // followed hop; a superseded / invalidated one is excluded (counted,
  // not followed); one to a non-release is counted, not followed; one
  // whose target node is absent is unresolved. A scanned resource with
  // no hop to a release is counted, never a release finding.
  // Keyed by scan key, then by scanned-resource key (nested maps —
  // the keys are TYPE|id pairs, so a flat joined string would split
  // ambiguously).
  type Hop = { edge: GraphEdge; releaseKey: string };
  const followedHops = new Map<string, Map<string, Hop[]>>();
  const scannedWithoutRelease: { scan_id: string; resource_id: string; has_scan_edge_id: string | null; reason: string }[] = [];
  let containsNotToRelease = 0;
  const seenFollowedEdge = new Set<string>();
  for (const [scanKey, scannedEdges] of scannedForScan) {
    for (const scannedEdge of scannedEdges) {
      const resourceKey = nodeKey(scannedEdge.source.type, scannedEdge.source.id);
      const hopsForScan = followedHops.get(scanKey);
      if (hopsForScan?.has(resourceKey) || scannedWithoutRelease.some(
        entry => entry.scan_id === scannedEdge.target.id && entry.resource_id === scannedEdge.source.id)) continue;
      let foundHop = false;
      for (const containsEdge of resourceContains) {
        const sourceKey = nodeKey(containsEdge.source.type, containsEdge.source.id);
        if (sourceKey !== resourceKey) continue;
        const targetKey = nodeKey(containsEdge.target.type, containsEdge.target.id);
        const targetNode = nodes.get(targetKey);
        if (!targetNode) {
          if (typeof containsEdge.id === 'string' && !seenFollowedEdge.has(containsEdge.id)) {
            seenFollowedEdge.add(containsEdge.id);
            unresolvedEdge(containsEdge, 'followed_contains', 'Release node absent from the response; the followed hop cannot be correlated.');
          }
          continue;
        }
        if (targetNode.kind !== RELEASE_KIND) {
          if (typeof containsEdge.id === 'string' && !seenFollowedEdge.has(containsEdge.id)) {
            seenFollowedEdge.add(containsEdge.id);
            containsNotToRelease += 1;
          }
          continue;
        }
        if (containsEdge.status !== 'active') {
          if (typeof containsEdge.id === 'string' && !seenFollowedEdge.has(containsEdge.id)) {
            seenFollowedEdge.add(containsEdge.id);
            excludedEdge(containsEdge, `Only active edges form an exposure chain; a ${containsEdge.status} followed hop is historical, not current evidence.`);
          }
          continue;
        }
        const perScan = followedHops.get(scanKey) ?? new Map<string, Hop[]>();
        const hops = perScan.get(resourceKey) ?? [];
        hops.push({ edge: containsEdge, releaseKey: targetKey });
        perScan.set(resourceKey, hops);
        followedHops.set(scanKey, perScan);
        foundHop = true;
      }
      if (!foundHop && !(followedHops.get(scanKey)?.has(resourceKey))) {
        scannedWithoutRelease.push({
          scan_id: scannedEdge.target.id, resource_id: scannedEdge.source.id,
          has_scan_edge_id: typeof scannedEdge.id === 'string' ? scannedEdge.id : null,
          reason: 'The scanned resource has no active CONTAINS edge to a release artifact; the scan cannot be followed onto a release.',
        });
      }
    }
  }
  void containsNotToRelease;

  // Slice 2 — per-scan deployment ambiguity (computed once per scan).
  // Direct: two or more releases claim the scan directly. Followed:
  // the non-release scanned resources yield different release sets.
  // Identical sets — including all-empty — are not ambiguous. Direct
  // and followed ambiguity are independent.
  const directReleasesByScan = new Map<string, Set<string>>();
  for (const e of hasScan) {
    const set = directReleasesByScan.get(nodeKey(e.target.type, e.target.id)) ?? new Set<string>();
    set.add(nodeKey(e.source.type, e.source.id));
    directReleasesByScan.set(nodeKey(e.target.type, e.target.id), set);
  }
  const followedSetsByScan = new Map<string, Map<string, Set<string>>>();
  for (const [scanKey, perResource] of followedHops) {
    const sets = new Map<string, Set<string>>();
    for (const [resourceKey, hops] of perResource) {
      sets.set(resourceKey, new Set(hops.map(h => h.releaseKey)));
    }
    followedSetsByScan.set(scanKey, sets);
  }
  interface ScanAmbiguity { directAmbiguous: boolean; directCandidates: string[]; followedAmbiguous: boolean; followedCandidates: string[] }
  const scanAmbiguity = new Map<string, ScanAmbiguity>();
  for (const scanKey of new Set([...directReleasesByScan.keys(), ...followedSetsByScan.keys()])) {
    const direct = directReleasesByScan.get(scanKey) ?? new Set<string>();
    const sets = followedSetsByScan.get(scanKey) ?? new Map<string, Set<string>>();
    const distinct = new Set([...sets.values()].map(s => [...s].sort().join(',')));
    const followedCandidates = new Set<string>();
    for (const releases of sets.values()) for (const key of releases) followedCandidates.add(key.split('|').slice(1).join('|'));
    scanAmbiguity.set(scanKey, {
      directAmbiguous: direct.size >= 2,
      directCandidates: [...direct].map(k => k.split('|').slice(1).join('|')).sort(),
      followedAmbiguous: distinct.size > 1,
      followedCandidates: [...followedCandidates].sort(),
    });
  }
  const noAmbiguity: ScanAmbiguity = { directAmbiguous: false, directCandidates: [], followedAmbiguous: false, followedCandidates: [] };

  // Protecting contracts: active PROTECTS edges only (a superseded /
  // invalidated contract does not protect). Keyed by protected
  // resource id.
  const protectsByResource = new Map<string, GraphEdge[]>();
  for (const e of edgesIn) {
    if (!e || e.type !== 'PROTECTS' || e.source?.type !== 'CONTRACT' || e.target?.type !== 'RESOURCE') continue;
    if (e.status !== 'active') continue;
    const list = protectsByResource.get(e.target.id) ?? [];
    list.push(e); protectsByResource.set(e.target.id, list);
  }

  const findingsByKey = new Map<string, ExposureFinding>();
  const pathsByKey = new Map<string, AlternatePath>();
  let duplicatePathsMerged = 0;
  const ambiguousAttributions: { advisory_id: string; component_id: string; scan_id: string; kind: string; candidates: string[]; reason: string }[] = [];
  const seenAmbiguity = new Set<string>();

  const recordAlternate = (finding: ExposureFinding, current: AlternatePath, next: AlternatePath) => {
    duplicatePathsMerged += 1;
    const edgeIds = next.edgeIds.join(',');
    const seen = new Set([current.edgeIds.join(','), ...finding.alternatePaths.map(p => p.edgeIds.join(','))]);
    if (seen.has(edgeIds)) return;
    if (finding.alternatePaths.length >= MAX_ALTERNATE_PATHS) { finding.alternatePathsTruncated = true; return; }
    finding.alternatePaths.push(next);
  };
  const placeFinding = (chainKey: string, finding: ExposureFinding, path: AlternatePath) => {
    const existing = findingsByKey.get(chainKey);
    if (!existing) { findingsByKey.set(chainKey, finding); pathsByKey.set(chainKey, path); return; }
    if (path.followedHop === null && existing.followedHop !== null) {
      recordAlternate(finding, path, pathsByKey.get(chainKey)!);
      findingsByKey.set(chainKey, finding);
      pathsByKey.set(chainKey, path);
      return;
    }
    recordAlternate(existing, pathsByKey.get(chainKey)!, path);
  };

  const buildFinding = (
    chain: GraphEdge[], advisoryKey: string, componentKey: string, scanKey: string,
    affectedKey: string, scannedKey: string,
    advisoryNode: GraphNode | null, componentNode: GraphNode | null, affectedNode: GraphNode | null,
    scannedNode: GraphNode | null, level: ExposureLevel, followedHop: FollowedHop | null,
    releaseAttribution: ReleaseAttribution,
  ): ExposureFinding => {
    const freshness = chain.some(e => e.freshness === 'stale') ? 'stale' : 'fresh';
    const roles = ['affects', 'contains', 'has_scan', 'followed_contains'].slice(0, chain.length);
    const edgeFreshness: Record<string, string> = {};
    const provenance: Record<string, string> = {};
    roles.forEach((role, i) => {
      edgeFreshness[role] = typeof chain[i].freshness === 'string' ? chain[i].freshness : 'unknown';
      provenance[role] = provenanceClassification(chain[i]);
    });
    const provenanceClasses = [...new Set(Object.values(provenance))].sort();
    let firstRecordedAt: string | null = null;
    let lastVerifiedAt: string | null = null;
    for (const e of chain) {
      const p = e.provenance;
      if (p && typeof p.first_recorded_at === 'string' && (!firstRecordedAt || p.first_recorded_at < firstRecordedAt)) firstRecordedAt = p.first_recorded_at;
      if (p && typeof p.last_verified_at === 'string' && (!lastVerifiedAt || p.last_verified_at > lastVerifiedAt)) lastVerifiedAt = p.last_verified_at;
    }
    const protectingContracts: GraphNode[] = [];
    const seenContracts = new Set<string>();
    for (const pe of protectsByResource.get(scannedKey.split('|').slice(1).join('|')) ?? []) {
      const contract = nodes.get(nodeKey('CONTRACT', pe.source.id));
      if (contract && !seenContracts.has(contract.id)) { seenContracts.add(contract.id); protectingContracts.push(contract); }
    }
    const unknownLegs: UnknownLeg[] = [{ ...WORKLOAD_UNKNOWN }];
    if (releaseAttribution.status === 'unknown' && releaseAttribution.reason) {
      unknownLegs.push({ missing_link: 'release attribution', reason: releaseAttribution.reason, would_need: releaseAttribution.wouldNeed ?? 'A CONTAINS edge from the scanned resource to a release_artifact.' });
    } else if (releaseAttribution.status === 'ambiguous' && releaseAttribution.reason) {
      unknownLegs.push({ missing_link: 'release attribution', reason: releaseAttribution.reason, would_need: releaseAttribution.wouldNeed ?? 'A single deployment link that identifies which release the scan was of.' });
    }
    return {
      id: [advisoryKey, componentKey, scanKey, affectedKey].map(k => k.split('|').slice(1).join('|')).join('|'),
      level, affected: affectedNode, advisory: advisoryNode,
      severity: severityOf(advisoryNode),
      fixedVersion: typeof nodeAttr(advisoryNode, 'fixed_version') === 'string' ? nodeAttr(advisoryNode, 'fixed_version') as string : null,
      component: componentNode, scan: nodes.get(scanKey) ?? null, scannedResource: scannedNode,
      followedHop, protectingContracts, releaseAttribution, unknownLegs,
      assumptions: assumptionsFor(level, followedHop, affectedKey.split('|').slice(1).join('|')),
      statement: modeledStatement(level),
      freshness, edgeFreshness, provenance, provenanceClasses,
      firstRecordedAt, lastVerifiedAt, edgeCount: chain.length,
      chainEdgeIds: chain.map(e => typeof e.id === 'string' ? e.id : ''),
      alternatePaths: [], alternatePathsTruncated: false,
    };
  };

  const sortedById = <T extends GraphEdge>(list: T[]): T[] => [...list].sort((a, b) => edgeSortKey(a).localeCompare(edgeSortKey(b)));

  for (const affectsEdge of sortedById(affects)) {
    const advisoryKey = nodeKey(affectsEdge.source.type, affectsEdge.source.id);
    const componentKey = nodeKey(affectsEdge.target.type, affectsEdge.target.id);
    const advisoryNode = nodes.get(advisoryKey) ?? null;
    const componentNode = nodes.get(componentKey) ?? null;
    if (!advisoryNode) { unresolvedEdge(affectsEdge, 'affects', 'Advisory node absent from the response; the edge cannot be correlated.'); continue; }
    if (!componentNode) { unresolvedEdge(affectsEdge, 'affects', 'Component node absent from the response; the edge cannot be correlated.'); continue; }
    for (const containsEdge of sortedById(scansForComponent.get(componentKey) ?? [])) {
      const scanKey = nodeKey(containsEdge.source.type, containsEdge.source.id);
      const scanNode = nodes.get(scanKey) ?? null;
      if (!scanNode) { unresolvedEdge(containsEdge, 'contains', 'Scan node absent from the response; the edge cannot be correlated.'); continue; }
      const ambiguity = scanAmbiguity.get(scanKey) ?? noAmbiguity;
      // Record the ambiguity once per (advisory, component, scan).
      if (ambiguity.directAmbiguous || ambiguity.followedAmbiguous) {
        const ambKey = [advisoryKey, componentKey, scanKey].map(k => k.split('|').slice(1).join('|')).join('|');
        if (!seenAmbiguity.has(ambKey)) {
          seenAmbiguity.add(ambKey);
          const kind = ambiguity.directAmbiguous && ambiguity.followedAmbiguous ? 'both'
            : ambiguity.directAmbiguous ? 'direct' : 'followed';
          ambiguousAttributions.push({
            advisory_id: advisoryKey.split('|').slice(1).join('|'),
            component_id: componentKey.split('|').slice(1).join('|'),
            scan_id: scanKey.split('|').slice(1).join('|'),
            kind,
            candidates: [...new Set([...ambiguity.directCandidates, ...ambiguity.followedCandidates])].sort(),
            reason: 'The deployment evidence disagrees about which release this scan was of; no release is guessed.',
          });
        }
      }
      // Direct release findings first: a direct finding for the same
      // (advisory, component, scan, release) wins over a followed one.
      // Suppressed whole when the direct attribution itself is ambiguous.
      if (!ambiguity.directAmbiguous) {
        for (const hasScanEdge of sortedById(releasesForScan.get(scanKey) ?? [])) {
          const releaseKey = nodeKey(hasScanEdge.source.type, hasScanEdge.source.id);
          const releaseNode = nodes.get(releaseKey) ?? null;
          if (!releaseNode) { unresolvedEdge(hasScanEdge, 'has_scan', 'Release node absent from the response; the edge cannot be correlated.'); continue; }
          const chainKey = [advisoryKey, componentKey, scanKey, releaseKey].map(k => k.split('|').slice(1).join('|')).join('|');
          const finding = buildFinding(
            [affectsEdge, containsEdge, hasScanEdge], advisoryKey, componentKey, scanKey,
            releaseKey, releaseKey, advisoryNode, componentNode, releaseNode, releaseNode,
            'release', null,
            { status: 'attributed', releases: [releaseKey.split('|').slice(1).join('|')], candidates: [], reason: 'Direct HAS_SCAN edge from the release to the scan.', wouldNeed: null },
          );
          placeFinding(chainKey, finding, { edgeIds: finding.chainEdgeIds, followedHop: null });
        }
      }
      // Slice 2: one finding per scanned non-release resource — a
      // release finding when its leg attributes a release, an instance
      // finding when it cannot (unknown or ambiguous).
      for (const scannedEdge of sortedById(scannedForScan.get(scanKey) ?? [])) {
        const resourceKey = nodeKey(scannedEdge.source.type, scannedEdge.source.id);
        const resourceNode = nodes.get(resourceKey) ?? null;
        if (!resourceNode) {
          unresolvedEdge(scannedEdge, 'has_scan', 'Scanned resource node absent from the response; the edge cannot be correlated.');
          continue;
        }
        const hops = followedHops.get(scanKey)?.get(resourceKey) ?? [];
        if (ambiguity.followedAmbiguous) {
          const chainKey = [advisoryKey, componentKey, scanKey, resourceKey].map(k => k.split('|').slice(1).join('|')).join('|');
          const finding = buildFinding(
            [affectsEdge, containsEdge, scannedEdge], advisoryKey, componentKey, scanKey,
            resourceKey, resourceKey, advisoryNode, componentNode, resourceNode, resourceNode,
            'instance', null,
            { status: 'ambiguous', releases: [], candidates: ambiguity.followedCandidates,
              reason: 'Two or more scanned resources for this scan yield different release sets; the scan\u2019s deployment cannot be determined from stored evidence.',
              wouldNeed: 'A single deployment link that identifies which release the scan was of.' },
          );
          placeFinding(chainKey, finding, { edgeIds: finding.chainEdgeIds, followedHop: null });
        } else if (hops.length) {
          for (const hop of [...hops].sort((a, b) => edgeSortKey(a.edge).localeCompare(edgeSortKey(b.edge)))) {
            const releaseNode = nodes.get(hop.releaseKey) ?? null;
            if (!releaseNode) continue;
            const chainKey = [advisoryKey, componentKey, scanKey, hop.releaseKey].map(k => k.split('|').slice(1).join('|')).join('|');
            const followedHop: FollowedHop = {
              intermediate: resourceNode, edgeId: typeof hop.edge.id === 'string' ? hop.edge.id : '', relType: 'CONTAINS',
            };
            const finding = buildFinding(
              [affectsEdge, containsEdge, scannedEdge, hop.edge], advisoryKey, componentKey, scanKey,
              hop.releaseKey, resourceKey, advisoryNode, componentNode, releaseNode, resourceNode,
              'release', followedHop,
              { status: 'attributed', releases: [hop.releaseKey.split('|').slice(1).join('|')], candidates: [],
                reason: `One stored CONTAINS edge from the scanned resource ${resourceKey.split('|').slice(1).join('|')} to the release.`, wouldNeed: null },
            );
            placeFinding(chainKey, finding, { edgeIds: finding.chainEdgeIds, followedHop });
          }
        } else {
          const chainKey = [advisoryKey, componentKey, scanKey, resourceKey].map(k => k.split('|').slice(1).join('|')).join('|');
          const finding = buildFinding(
            [affectsEdge, containsEdge, scannedEdge], advisoryKey, componentKey, scanKey,
            resourceKey, resourceKey, advisoryNode, componentNode, resourceNode, resourceNode,
            'instance', null,
            { status: 'unknown', releases: [], candidates: [],
              reason: 'The scanned resource has no active CONTAINS edge to a release artifact; the scan cannot be followed onto a release.',
              wouldNeed: `CONTAINS edge from ${resourceKey.split('|').slice(1).join('|')} to a release_artifact.` },
          );
          placeFinding(chainKey, finding, { edgeIds: finding.chainEdgeIds, followedHop: null });
        }
      }
    }
  }

  if (findingsByKey.size > MAX_FINDINGS) {
    return {
      findings: [],
      coverage: { ...emptyCoverage, excludedChainLinks: excluded.length, unresolvedChainLinks: unresolved.length, scannedWithoutRelease: scannedWithoutRelease.length },
      inputError: null, limitError: true,
    };
  }
  const findings = [...findingsByKey.keys()].sort().map(k => findingsByKey.get(k)!);
  return {
    findings,
    coverage: {
      instanceFindings: findings.filter(f => f.level === 'instance').length,
      releaseFindings: findings.filter(f => f.level === 'release').length,
      findingsViaFollowedHop: findings.filter(f => f.followedHop !== null).length,
      ambiguousAttributions: ambiguousAttributions.length,
      duplicatePathsMerged,
      excludedChainLinks: excluded.length,
      unresolvedChainLinks: unresolved.length,
      scannedWithoutRelease: scannedWithoutRelease.length,
    },
    inputError: null, limitError: false,
  };
}

/** The exposure subgraph for DependencyGraph: the findings' chains —
 *  advisories, components, scans, affected resources, the followed
 *  hop's intermediate resource, and protecting contracts — real nodes
 *  and edges only. Node tone: advisory by severity (critical/high
 *  bad, medium warn), resource warn when no protecting contract exists
 *  in the graph, good when one does, contract good, principal /
 *  intermediate amber. */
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
  for (const e of edges) {
    if (e?.type === 'PROTECTS' && e.status === 'active') protectedResources.add(nodeKey(e.target.type, e.target.id));
  }
  for (const f of findings) {
    if (f.advisory) keepNodes.add(nodeKey('ADVISORY', f.advisory.id));
    if (f.component) keepNodes.add(nodeKey('COMPONENT', f.component.id));
    if (f.scan) keepNodes.add(nodeKey('SBOM_SCAN', f.scan.id));
    if (f.affected) keepNodes.add(nodeKey('RESOURCE', f.affected.id));
    if (f.scannedResource) keepNodes.add(nodeKey('RESOURCE', f.scannedResource.id));
    if (f.followedHop?.intermediate) keepNodes.add(nodeKey('RESOURCE', f.followedHop.intermediate.id));
    for (const c of f.protectingContracts) keepNodes.add(nodeKey('CONTRACT', c.id));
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
const LEVEL_OPTIONS = ['release', 'instance'];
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
  const [levelFilter, setLevelFilter] = useState('');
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

  // Ref the poll effect reads: the findings tab (table + inspector) the
  // 5 s tick must not re-project under an active keyboard pass.
  const findingsRef = useRef<HTMLDivElement | null>(null);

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
  // view. A silent refetch never unmounts the findings table or the
  // inspector; on failure the last good graph stays on screen. But a
  // refetch re-projects the findings and rebuilds the table rows, which
  // destroys the focused node and drops the user to the top of the page —
  // so, as in the Assessments fix, the tick is skipped while focus is
  // inside the findings tab. The list can go stale under the user's
  // fingers (a newly-stale finding won't show until focus leaves or the
  // user hits Refresh graph); that is a freshness tradeoff for keyboard
  // reachability, and the operator can always refresh.
  useEffect(() => {
    const refresh = () => {
      if (document.visibilityState !== 'visible' || !selectedId) return;
      if (findingsRef.current && findingsRef.current.contains(document.activeElement)) return;
      void loadGraph(selectedId, true);
    };
    const timer = window.setInterval(refresh, 5000);
    window.addEventListener('focus', refresh);
    return () => { window.clearInterval(timer); window.removeEventListener('focus', refresh); };
  }, [selectedId, loadGraph]);

  const correlation = useMemo<ExposureCorrelation | null>(() => graph ? deriveExposureFindings(graph) : null, [graph]);
  const findings = correlation?.findings ?? [];
  const subgraph = useMemo(() => graph ? exposureSubgraph(graph, findings) : { nodes: [] as DsGraphNode[], edges: [] as DsGraphEdge[] }, [graph, findings]);
  const staleCount = useMemo(() => graph ? staleEdgeCount(graph) : 0, [graph]);
  const releaseCount = correlation?.coverage.releaseFindings ?? 0;
  const instanceCount = correlation?.coverage.instanceFindings ?? 0;

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings.filter(f => {
      if (levelFilter && f.level !== levelFilter) return false;
      if (severityFilter && f.severity !== severityFilter) return false;
      if (freshnessFilter && f.freshness !== freshnessFilter) return false;
      if (provenanceFilter && !f.provenanceClasses.includes(provenanceFilter)) return false;
      if (q) {
        const hay = [
          f.advisory?.id, f.advisory?.label, f.component ? attrText(f.component, 'name') : '',
          f.affected?.id, f.affected?.label, f.scannedResource?.id, f.scannedResource?.label,
          ...f.protectingContracts.map(c => c.id), ...f.protectingContracts.map(c => c.label ?? ''),
        ].filter(Boolean).join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, search, levelFilter, severityFilter, freshnessFilter, provenanceFilter]);

  const selectedFinding = useMemo(
    () => filtered.find(f => f.id === selectedFindingId) ?? findings.find(f => f.id === selectedFindingId) ?? null,
    [filtered, findings, selectedFindingId],
  );

  // Single-hop blast radius for the selected finding's advisory. The
  // endpoint is single-hop by design; the panel labels it as such and
  // lists the unknown legs the server reports, so a missing hop reads
  // as "unknown", never as "no impact".
  useEffect(() => {
    if (!selectedFinding?.advisory) { setImpact(null); setImpactError(''); return; }
    const controller = new AbortController();
    setImpactLoading(true); setImpactError(''); setImpact(null);
    const query = new URLSearchParams({
      entity_type: 'ADVISORY', entity_id: selectedFinding.advisory.id, depth: '1',
    });
    api<ImpactResult>(`/impact?${query}`, { signal: controller.signal })
      .then(result => { if (!controller.signal.aborted) setImpact(result); })
      .catch(e => { if (!controller.signal.aborted && (e as Error).name !== 'AbortError') setImpactError((e as Error).message); })
      .finally(() => { if (!controller.signal.aborted) setImpactLoading(false); });
    return () => controller.abort();
  }, [selectedFinding?.advisory?.id]);

  function selectFinding(finding: ExposureFinding | null) {
    setSelectedFindingId(finding?.id ?? '');
    setSelectedGraphNodeId(finding?.advisory?.id ?? null);
  }
  function selectGraphNode(node: DsGraphNode) {
    setSelectedGraphNodeId(node.id);
    // A graph node belongs to the first finding that contains it; an
    // advisory node is its own finding. Selecting a node never invents a
    // finding — if no finding contains it, the inspector keeps the last
    // selected finding and the node is shown in the graph inspector.
    const owner = findings.find(f =>
      f.advisory?.id === node.id
      || f.component?.id === node.id
      || f.scan?.id === node.id
      || f.affected?.id === node.id
      || f.scannedResource?.id === node.id
      || f.protectingContracts.some(c => c.id === node.id));
    if (owner) setSelectedFindingId(owner.id);
  }
  function clearFilters() {
    setSearch(''); setLevelFilter(''); setSeverityFilter(''); setFreshnessFilter(''); setProvenanceFilter('');
  }
  const selectedInventory = inventories.find(s => s.id === selectedId);
  const hasFilters = Boolean(search || levelFilter || severityFilter || freshnessFilter || provenanceFilter);

  if (invLoading) return <div className="page-loading"><Spinner text="Loading inventories" /></div>;
  if (invError && !inventories.length) return <><PageHeading title="Exposure Management" /><ErrorState message={invError} onRetry={() => void loadInventories()} /></>;
  if (!inventories.length) return <><PageHeading title="Exposure Management" description="Exposure findings are derived from an inventory's security graph." /><EmptyState title="No inventory to assess" description="Import or collect an inventory first; exposure findings are derived from a saved inventory's security graph." icon={<ShieldAlert size={26} />} /></>;

  return <>
    <PageHeading
      title="Exposure Management"
      description="Exposure findings derived from one inventory's security graph — which release or scanned resource each vulnerability touches, how the finding was attributed, and the evidence it stands on. Every finding cites the stored edges it stands on; nothing here is scored or simulated."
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
    {correlation?.inputError && <ErrorBanner message={correlation.inputError} onRetry={() => setGraphVersion(v => v + 1)} />}
    {correlation?.limitError && (
      <ErrorBanner message={`Exposure correlation exceeded the ${MAX_FINDINGS}-finding bound; no findings are shown rather than a partial result. Narrow the inventory or contact the P3 owner.`} />
    )}
    {graphLoading && !graph ? <div className="page-loading"><Spinner text="Loading security graph" /></div> : !graph ? <EmptyState title="No security graph for this inventory" description="The graph could not be loaded. Try another inventory, or refresh." icon={<ShieldAlert size={26} />} action={<button className="button" onClick={() => setGraphVersion(v => v + 1)}>Refresh graph</button>} /> : <>
      <div className="metrics compact-metrics">
        <button className="metric" onClick={() => { setLevelFilter('release'); setTab('findings'); }} title="Show release-level findings"><span>Release findings</span><strong>{releaseCount.toLocaleString()}</strong><p>{instanceCount.toLocaleString()} instance finding{instanceCount === 1 ? '' : 's'} alongside</p></button>
        <button className="metric" onClick={() => { setLevelFilter('instance'); setTab('findings'); }} title="Show instance-level findings"><span>Instance findings</span><strong>{instanceCount.toLocaleString()}</strong><p>release attribution not established</p></button>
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
        {tab === 'findings' && <div ref={findingsRef}>
          <Panel title="Exposure findings" subtitle={`${filtered.length} of ${findings.length} findings${hasFilters ? ' — filters active' : ''}`}>
            <div className="panel-padding"><Toolbar
              search={{ value: search, onChange: setSearch, placeholder: 'Search advisory, component, resource, contract' }}
              filters={<>
                <SelectFilter label="Level" value={levelFilter} onChange={setLevelFilter} options={[{ value: '', label: 'Any level' }, ...LEVEL_OPTIONS.map(v => ({ value: v, label: label(v) }))]} />
                <SelectFilter label="Severity" value={severityFilter} onChange={setSeverityFilter} options={[{ value: '', label: 'All severities' }, ...SEVERITY_OPTIONS.map(v => ({ value: v, label: label(v) }))]} />
                <SelectFilter label="Freshness" value={freshnessFilter} onChange={setFreshnessFilter} options={[{ value: '', label: 'Any freshness' }, ...FRESHNESS_OPTIONS.map(v => ({ value: v, label: label(v) }))]} />
                <SelectFilter label="Provenance" value={provenanceFilter} onChange={setProvenanceFilter} options={[{ value: '', label: 'Any provenance' }, ...PROVENANCE_OPTIONS.map(v => ({ value: v, label: label(v) }))]} />
              </>}
              resultCount={`${filtered.length} shown`}
              actions={hasFilters ? <button className="button small-button" onClick={clearFilters}>Clear filters</button> : undefined}
            /></div>
            {graphLoading ? <div className="panel-padding"><Spinner text="Refreshing graph" /></div> : <DataTable<ExposureFinding> columns={[
              { key: 'advisory', header: 'Advisory', render: f => <><strong>{safeText(f.advisory?.id)}</strong>{f.advisory?.label && f.advisory.label !== f.advisory.id && <small>{safeText(f.advisory.label)}</small>}</>, sortValue: f => f.advisory?.id ?? '' },
              { key: 'level', header: 'Level', render: f => <StatusBadge value={f.level} />, sortValue: f => f.level === 'release' ? 0 : 1 },
              { key: 'severity', header: 'Severity', render: f => <StatusBadge value={f.severity} />, sortValue: f => severityRank(f.severity) },
              { key: 'affected', header: 'Affected', render: f => <><strong>{safeShort(f.affected?.label ?? f.affected?.id, 28)}</strong><small>{f.followedHop ? `scanned on ${safeShort(f.scannedResource?.label ?? f.scannedResource?.id, 22)} · via CONTAINS ${f.followedHop.edgeId}` : f.level === 'release' ? 'scanned directly' : 'scanned resource'}</small></>, sortValue: f => f.affected?.id ?? '' },
              { key: 'contracts', header: 'Protecting contracts', render: f => <>{formatCount(f.protectingContracts.length)}<small>{f.protectingContracts.length ? `${f.protectingContracts.length} protecting contract${f.protectingContracts.length === 1 ? '' : 's'} — ${f.protectingContracts.map(c => safeText(c.label, c.id)).join(', ')}` : 'No protecting contract in this graph'}</small></>, sortValue: f => f.protectingContracts.length },
              { key: 'freshness', header: 'Worst freshness', render: f => <><StatusBadge value={f.freshness} /><small>{f.edgeCount} evidence edge{f.edgeCount === 1 ? '' : 's'}</small></>, sortValue: f => freshnessRank(f.freshness) },
              { key: 'provenance', header: 'Provenance', render: f => f.provenanceClasses.length ? f.provenanceClasses.map(c => <span key={c} style={{ display: 'block' }}><StatusBadge value={c} /></span>) : '—' },
              { key: 'first', header: 'First recorded', render: f => f.firstRecordedAt ? date(f.firstRecordedAt) : '—', sortValue: f => f.firstRecordedAt ?? '' },
            ]} rows={filtered} onRowClick={selectFinding} emptyTitle="No exposure findings" emptyDescription={findings.length ? 'No findings match the current filters. Clear them to see all findings for this inventory.' : 'This graph has no advisory with an AFFECTS edge to a component — nothing is exposed through a recorded advisory here. That is a statement about this graph, not a clean bill of health.'} />}
          </Panel>
          <FindingInspector finding={selectedFinding} inventoryId={selectedId} impact={impact} impactLoading={impactLoading} impactError={impactError} onClose={() => selectFinding(null)} />
        </div>}
        {tab === 'graph' && <Panel title="Exposure graph" subtitle="The findings’ chains, the followed hops and the protecting contracts — real nodes and edges from this graph only. Select a node to inspect its finding.">
          <div className="panel-padding">
            {!subgraph.nodes.length
              ? <EmptyState title="No exposure graph to draw" description="This graph has no exposure findings, so there is no exposure subgraph. Switch to Coverage & assumptions to see what the graph does contain." icon={<ShieldAlert size={26} />} />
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
              <div><dt>Release findings</dt><dd>{releaseCount} — attributed to a release artifact with deployment evidence</dd></div>
              <div><dt>Instance findings</dt><dd>{instanceCount} — exposed on the scanned resource; release attribution not established</dd></div>
              <div><dt>Findings via a followed hop</dt><dd>{formatCount(correlation?.coverage.findingsViaFollowedHop)}</dd></div>
              <div><dt>Ambiguous attributions</dt><dd>{formatCount(correlation?.coverage.ambiguousAttributions)} — deployment evidence disagrees; no release guessed</dd></div>
              <div><dt>Duplicate paths merged</dt><dd>{formatCount(correlation?.coverage.duplicatePathsMerged)}</dd></div>
              <div><dt>Excluded chain links</dt><dd>{formatCount(correlation?.coverage.excludedChainLinks)} — superseded / invalidated edges, counted not dropped</dd></div>
              <div><dt>Unresolved chain links</dt><dd>{formatCount(correlation?.coverage.unresolvedChainLinks)}</dd></div>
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
            <p className="muted small">The &ldquo;assumption&rdquo; provenance class is unpopulated — no edge in the store carries it, and it is never backfilled by guessing. Multi-hop attack paths and a blast radius beyond one hop do not exist yet (P3); the impact panel on a finding is single-hop only. A finding is a detected exposure over stored evidence, not a verified modeled attack path.</p>
          </div>
        </Panel>}
      </Panel>
    </>}
  </>;
}

/* ---------- Evidence inspector ---------- */

function DefensivePreview({ finding, inventoryId }: { finding: ExposureFinding; inventoryId: string }) {
  const [owner, setOwner] = useState(false);
  const [result, setResult] = useState<{ before: { findings: unknown[] }; after: { findings: unknown[] }; changed: boolean } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    api<{ can_manage_team: boolean }>('/team/access', { signal: controller.signal })
      .then(access => setOwner(access.can_manage_team))
      .catch(() => {});
    return () => controller.abort();
  }, []);
  if (!owner || !finding.chainEdgeIds.length) return null;

  async function preview() {
    setBusy(true);
    setError('');
    setResult(null);
    try {
      setResult(await send<NonNullable<typeof result>>(
        `/v4/inventories/${encodeURIComponent(inventoryId)}/defensive-counterfactual`,
        'POST', { remove_edge_ids: finding.chainEdgeIds },
      ));
    } catch (failure) {
      setError((failure as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return <>
    <button className="button small-button" type="button" disabled={busy} onClick={() => void preview()}>
      {busy ? 'Comparing…' : 'Preview without these evidence links'}
    </button>
    {error && <p className="error-text" role="alert">{error}</p>}
    {result && <p role="status">Modeled findings across this inventory · {result.before.findings.length} before · {result.after.findings.length} after · {result.changed ? 'Exposure comparison changed' : 'Exposure comparison unchanged'}</p>}
  </>;
}

function FindingInspector({ finding, inventoryId, impact, impactLoading, impactError, onClose }: {
  finding: ExposureFinding | null; inventoryId: string;
  impact: ImpactResult | null; impactLoading: boolean; impactError: string;
  onClose: () => void;
}) {
  if (!finding) return <Panel title="Evidence inspector" subtitle="Select a finding to inspect its evidence.">
    <EmptyState title="No finding selected" description="Select a row in the findings table, or a node in the exposure graph, to inspect the advisory, the affected release or resource, and the stored edges the finding stands on." icon={<ShieldAlert size={26} />} />
  </Panel>;
  const affectedByBucket = impact ? IMPACT_BUCKETS.map(b => ({
    ...b, ids: asArray<string>(impact.affected?.[b.key]),
  })) : [];
  const ecosystem = typeof nodeAttr(finding.component, 'ecosystem') === 'string' ? nodeAttr(finding.component, 'ecosystem') as string : '';
  return <Panel title="Evidence inspector" subtitle={`${safeText(finding.advisory?.id)} · ${finding.level} · ${finding.edgeCount} evidence edges`} action={<button className="button small-button" onClick={onClose}>Clear selection</button>}>
    <div className="panel-padding">
      <div className="finding-heading">
        <h3>{safeText(finding.advisory?.id)}</h3>
        <StatusBadge value={finding.severity} />
      </div>
      <p className="muted small">{finding.statement}</p>
      <dl className="definition-list">
        <div><dt>Level</dt><dd><StatusBadge value={finding.level} /> {finding.level === 'release' ? 'The vulnerability is attributed to a release artifact, with deployment evidence.' : 'The vulnerability is exposed on the scanned resource itself; release attribution could not be established.'}</dd></div>
        <div><dt>Affected</dt><dd>{safeText(finding.affected?.label, finding.affected?.id)} ({safeText(finding.affected?.kind)}) — <small className="mono">{safeShort(finding.affected?.id, 40)}</small></dd></div>
        <div><dt>Scanned resource</dt><dd>{safeText(finding.scannedResource?.label, finding.scannedResource?.id)} ({safeText(finding.scannedResource?.kind)}) — <small className="mono">{safeShort(finding.scannedResource?.id, 40)}</small></dd></div>
        {finding.followedHop && <div><dt>Followed hop</dt><dd>The scan ran against {safeText(finding.followedHop.intermediate?.label, finding.followedHop.intermediate?.id)}, which CONTAINS {safeText(finding.affected?.label, finding.affected?.id)} (edge {finding.followedHop.edgeId}). The finding is formed on the release through this one stored hop, not as a direct scan of the release.</dd></div>}
        <div><dt>Release attribution</dt><dd><StatusBadge value={finding.releaseAttribution.status} /> {safeText(finding.releaseAttribution.reason)}{finding.releaseAttribution.releases.length ? ` Releases: ${finding.releaseAttribution.releases.join(', ')}.` : ''}{finding.releaseAttribution.candidates.length ? ` Candidates: ${finding.releaseAttribution.candidates.join(', ')}.` : ''}{finding.releaseAttribution.wouldNeed ? ` Would need: ${finding.releaseAttribution.wouldNeed}` : ''}</dd></div>
        <div><dt>Fixed version</dt><dd>{finding.fixedVersion ? <span className="mono">{finding.fixedVersion}</span> : 'No fixed version recorded'}</dd></div>
        <div><dt>Component</dt><dd>{finding.component ? `${attrText(finding.component, 'name')} ${attrText(finding.component, 'version')}` : '—'}{ecosystem ? ` (${ecosystem})` : ''}</dd></div>
        <div><dt>Scan</dt><dd>{safeText(finding.scan?.label, finding.scan?.id)} — <small className="mono">{safeShort(finding.scan?.id, 40)}</small></dd></div>
        <div><dt>Protecting contracts</dt><dd>{finding.protectingContracts.length ? finding.protectingContracts.map(c => <span key={c.id} style={{ display: 'block' }}>{safeText(c.label, c.id)} <small>{attrText(c, 'version', '')}</small></span>) : 'No protecting contract in this graph'}</dd></div>
        <div><dt>Worst freshness</dt><dd><StatusBadge value={finding.freshness} /> <span className="muted small">{Object.entries(finding.edgeFreshness).map(([role, v]) => `${role}: ${v}`).join(' · ')}</span></dd></div>
        <div><dt>Provenance</dt><dd>{finding.provenanceClasses.length ? finding.provenanceClasses.map(c => <span key={c} style={{ marginRight: 6 }}><StatusBadge value={c} /></span>) : '—'}</dd></div>
        <div><dt>Evidence edges</dt><dd className="mono">{finding.chainEdgeIds.join(', ') || '—'}</dd></div>
        <div><dt>First recorded</dt><dd>{finding.firstRecordedAt ? date(finding.firstRecordedAt) : '—'}</dd></div>
        <div><dt>Last verified</dt><dd>{finding.lastVerifiedAt ? date(finding.lastVerifiedAt) : '—'}</dd></div>
        {finding.alternatePaths.length > 0 && <div><dt>Alternate paths merged</dt><dd>{finding.alternatePaths.length} alternate path{finding.alternatePaths.length === 1 ? '' : 's'} reach the same (advisory, component, scan, affected) tuple; the direct path wins.{finding.alternatePathsTruncated ? ' (further alternates truncated at 10)' : ''} Edge ids: {finding.alternatePaths.map(p => p.edgeIds.join(' + ')).join('; ')}.</dd></div>}
      </dl>
      <h3 className="section-title">Unknown legs</h3>
      {finding.unknownLegs.map((u, i) => <div className="gap-card" key={i}><AlertTriangle size={16} /><div><strong>{safeText(u.missing_link)}</strong><p>{safeText(u.reason)}</p><small>Would need: {safeText(u.would_need)}</small></div></div>)}
      <p className="muted small">Unknown legs are reported, not hidden: a missing hop means the exposure cannot be determined from stored evidence.</p>
      <h3 className="section-title">Assumptions</h3>
      <ul>
        {finding.assumptions.map((a, i) => <li key={i}>{a}</li>)}
      </ul>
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
      <DefensivePreview key={`${inventoryId}:${finding.id}`} finding={finding} inventoryId={inventoryId} />
      <h3 className="section-title">Raw evidence</h3>
      <JsonView value={{
        level: finding.level,
        affected_resource: finding.affected,
        scanned_resource: finding.scannedResource,
        followed_hop: finding.followedHop,
        release_attribution: finding.releaseAttribution,
        vulnerability: {
          advisory_id: finding.advisory?.id, severity: finding.severity,
          fixed_version: finding.fixedVersion, component: finding.component,
        },
        evidence: { edge_ids: finding.chainEdgeIds, scan_id: finding.scan?.id },
        freshness: finding.freshness, edge_freshness: finding.edgeFreshness,
        provenance: finding.provenance, assumptions: finding.assumptions,
        unknown: finding.unknownLegs, statement: finding.statement,
        alternate_paths: finding.alternatePaths,
        alternate_paths_truncated: finding.alternatePathsTruncated,
        protecting_contracts: finding.protectingContracts.map(c => c.id),
      }} title="View finding evidence (JSON)" />
      <p className="muted small"><a href={`#/inventories/${encodeURIComponent(inventoryId)}`}>Open the inventory this graph was projected from</a></p>
    </div>
  </Panel>;
}
