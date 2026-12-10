/**
 * Blast Radius — from one advisory, the set of affected releases and,
 * through stored edges only, the contracts and analyses linked to
 * them, with every member citing its evidence.
 *
 * The page consumes the same schema-7 inventory security-graph
 * response as the Exposure page and runs a client-side mirror of the
 * P3 slice-4 function `blast_radius()` (backend/app/blast_radius.py,
 * Addendum 329 PASS, landed 3185ff5), which itself starts from the
 * slice-2 correlator (`correlate_exposure`). The mirror is faithful
 * to both: the correlator's levels, release attribution, followed hop
 * and dedupe (ported from the Exposure page's mirror, same rules),
 * then the slice-4 expansion — components and scans from every
 * finding, releases from release-level findings only, workloads via a
 * stored CONTAINS/DEPENDS_ON edge from a workload-kind resource to an
 * affected release, contracts via a stored PROTECTS edge to an
 * affected release, analyses via a stored ASSESSES edge to a radius
 * contract, one hop at a time, each member citing its edge id.
 *
 * The honest limits, carried from the P3 plan (slice 4) and enforced
 * here:
 * - Stored edges only. No inferred edge, no COMPROMISED edge, no
 *   score / ranking / likelihood — a radius is a set with evidence,
 *   not a number.
 * - Workload membership only via a stored CONTAINS/DEPENDS_ON edge
 *   from a workload-kind resource (ec2_instance / ebs_volume /
 *   container) to an affected release. The radius never infers it.
 *   A release with no workload edge lists the workload leg as
 *   unknown, never as empty-and-clean.
 * - Instance findings contribute component + scan only — no release,
 *   no contract/analysis expansion.
 * - Unknown legs use the entity graph's wording (`release ->
 *   workload`, `advisory -> contract/analysis`, `entity record`).
 * - Stale is labelled, not dropped: a stale AFFECTS edge still puts
 *   its release in the radius, labelled stale.
 * - Only active edges put members in the radius; superseded /
 *   invalidated edges are counted, never listed.
 * - Caps fail closed at 500 members: past the cap the page returns
 *   no radius and a visible bound error, never a partial result.
 * - The P7 case must reproduce: GHSA's release has workload i-web
 *   but no contract — contract-1 protects i-web, the scanned
 *   instance, not the release, so it is NOT in the radius. The
 *   advisory -> contract/analysis leg is unknown. PYSEC's release is
 *   labelled stale.
 *
 * The page performs no mutation. Everything is GETs over the
 * inventory security graph (plus the impact query for the inspector,
 * single-hop only, the same as the Exposure page).
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, RefreshCw, ShieldAlert } from 'lucide-react';
import { api } from './api';
import {
  DataTable, date, DependencyGraph, EmptyState, ErrorBanner, ErrorState, JsonView, Panel,
  PageHeading, SelectFilter, Spinner, StatusBadge, Tabs, Toolbar, label, short,
} from './components';
import type { Snapshot } from './types';
import type { GraphNode as DsGraphNode, GraphEdge as DsGraphEdge } from './components';

// ------------------------------------------------------------------ types

export interface GraphNode {
  type: string;
  id: string;
  kind?: string;
  label?: string;
  source_record_id?: string;
  attributes?: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  type: string;
  source: { type: string; id: string };
  target: { type: string; id: string };
  status: string;
  freshness: string;
  provenance?: {
    classification?: string; producer?: string; producer_ref?: string;
    evidence_kind?: string; evidence_id?: string;
    first_recorded_at?: string | null; last_verified_at?: string | null;
  };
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

// ------------------------------------------------------------ safe helpers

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

function attrTextOrNull(node: GraphNode | null | undefined, key: string): string | null {
  const raw = nodeAttr(node, key);
  return typeof raw === 'string' && raw ? raw : null;
}

// ------------------------------------------------- freshness / severity ranks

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

// ----------------------- correlator mirror (slice 2, as in the Exposure page)

/**
 * A faithful TypeScript port of the P3 correlator's `correlate_exposure`
 * (backend/app/exposure.py, slice 2) over the same schema-7 inventory
 * graph response — the same rules as the Exposure page's mirror:
 * levels, release attribution, followed hop, dedupe with direct-wins
 * and alternate paths, per-edge provenance, worst-of-chain freshness,
 * the 500-finding bound. Two deliberate differences, both recorded:
 * (a) the statement and the first assumption are LEVEL-AWARE here
 * (Addendum 329 wording finding); (b) the mirror never throws — a
 * malformed response yields no findings and `inputError`, and a
 * correlation above the bound yields no findings and `limitError`
 * (fail-closed, mirroring ExposureLimitError). The finding id is the
 * dedupe tuple (advisory|component|scan|affected), not the
 * correlator's sha256 of the same tuple — the browser has no
 * synchronous sha256, and the tuple is the key the dedupe actually
 * uses. The blast radius reads only the findings; the mirror is
 * included whole so the radius is derived from the same evidence as
 * the Exposure page, not from a second implementation.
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

// ------------------------- blast-radius mirror (slice 4, blast_radius.py)

/**
 * A faithful TypeScript port of the P3 slice-4 function
 * `blast_radius()` (backend/app/blast_radius.py) over the same
 * schema-7 inventory graph response, starting from the slice-2
 * correlator mirror above. The rules are the function's, not the
 * page's:
 * - Components and scans from every finding; releases from
 *   release-level findings only; workloads via a stored
 *   CONTAINS/DEPENDS_ON edge from a workload-kind resource to an
 *   affected release; contracts via a stored PROTECTS edge to an
 *   affected release; analyses via a stored ASSESSES edge to a radius
 *   contract — one hop at a time, each member citing its edge id.
 * - A stale AFFECTS edge still puts its release in the radius,
 *   labelled stale. Only active edges put members in the radius;
 *   superseded / invalidated edges are counted, never listed.
 * - Unknown legs use the entity graph's wording. An advisory with no
 *   findings returns an empty radius with a note, not an empty claim.
 * - Caps fail closed at 500 members: past the cap the mirror returns
 *   no radius and `limitError`, never a partial result (mirroring
 *   BlastRadiusLimitError).
 * - The statement follows the radius's content: release wording when
 *   it has releases (or is empty, the default), instance wording when
 *   it has only instance findings.
 * Two deliberate differences, both recorded: (a) the mirror never
 * throws — a malformed response yields no radius and `inputError`,
 * mirroring the correlator's fail-closed shape; (b) finding ids are
 * the dedupe tuple, not the correlator's sha256 (see the correlator
 * mirror above).
 */

export const WORKLOAD_KINDS = new Set(['ec2_instance', 'ebs_volume', 'container']);
export const WORKLOAD_EDGE_TYPES = new Set(['CONTAINS', 'DEPENDS_ON']);
export const RADIUS_BUCKETS = ['components', 'scans', 'releases', 'workloads', 'contracts', 'analyses'] as const;
export type RadiusBucket = (typeof RADIUS_BUCKETS)[number];
export const MAX_MEMBERS = 500;

export interface RadiusComponent {
  id: string; name: string | null; version: string | null; ecosystem: string | null;
  evidenceEdgeIds: string[]; freshness: string;
}
export interface RadiusScan {
  id: string; evidenceEdgeIds: string[]; freshness: string;
}
export interface RadiusRelease {
  id: string; evidenceEdgeIds: string[]; findingIds: string[]; freshness: string;
}
export interface RadiusWorkload {
  id: string; kind: string | null; evidenceEdgeIds: string[]; releaseIds: string[]; freshness: string;
}
export interface RadiusContract {
  id: string; evidenceEdgeIds: string[]; releaseIds: string[]; freshness: string;
}
export interface RadiusAnalysis {
  id: string; evidenceEdgeIds: string[]; contractIds: string[]; freshness: string;
}
export interface RadiusAffected {
  components: RadiusComponent[];
  scans: RadiusScan[];
  releases: RadiusRelease[];
  workloads: RadiusWorkload[];
  contracts: RadiusContract[];
  analyses: RadiusAnalysis[];
}
export interface BlastRadius {
  schemaVersion: number; scope: string;
  advisoryId: string; advisoryFreshness: string;
  affected: RadiusAffected;
  unknown: UnknownLeg[];
  statement: string;
  assumptions: string[];
  note: string | null;
  coverage: {
    findings: number;
    members: Record<RadiusBucket, number>;
    excludedNonActiveEdges: number;
    unresolvedLinks: number;
  };
}
export interface BlastRadiusResult {
  radius: BlastRadius | null;
  /** A malformed graph response or a bad advisory id (never throws). */
  inputError: string | null;
  /** The 500-member bound was exceeded; radius is null. */
  limitError: boolean;
}

function mergeEdgeIds(current: string[], extra: string[]): string[] {
  return [...new Set([...current, ...extra])].sort();
}

function freshnessOf(edgeIds: string[], byId: Map<string, GraphEdge>): string {
  return edgeIds.some(id => byId.get(id)?.freshness === 'stale') ? 'stale' : 'fresh';
}

/** The slice-4 expansion of one advisory over a graph response. */
export function deriveBlastRadius(graph: SecurityGraph, advisoryId: string): BlastRadiusResult {
  const fail = (inputError: string | null, limitError = false): BlastRadiusResult => ({ radius: null, inputError, limitError });
  if (!advisoryId || typeof advisoryId !== 'string') return fail('blast_radius needs a non-empty advisory_id.');
  const correlation = deriveExposureFindings(graph);
  if (correlation.inputError) return fail(correlation.inputError);
  if (correlation.limitError) return fail(null, true);
  const findings = correlation.findings.filter(f => f.advisory?.id === advisoryId);

  const nodes = new Map<string, GraphNode>();
  for (const n of asArray<GraphNode>(graph.nodes)) {
    if (n && typeof n.type === 'string' && typeof n.id === 'string' && !nodes.has(nodeKey(n.type, n.id))) {
      nodes.set(nodeKey(n.type, n.id), n);
    }
  }
  const byId = new Map<string, GraphEdge>();
  const byTarget = new Map<string, GraphEdge[]>();
  for (const e of asArray<GraphEdge>(graph.edges)) {
    if (!e || typeof e !== 'object') continue;
    if (typeof e.id === 'string' && !byId.has(e.id)) byId.set(e.id, e);
    if (e.target && typeof e.target.type === 'string' && typeof e.target.id === 'string') {
      const key = nodeKey(e.target.type, e.target.id);
      const list = byTarget.get(key) ?? [];
      list.push(e); byTarget.set(key, list);
    }
  }

  const components = new Map<string, RadiusComponent>();
  const scans = new Map<string, RadiusScan>();
  const releases = new Map<string, RadiusRelease>();
  let excludedNonActive = 0;
  let unresolved = 0;

  for (const finding of findings) {
    const chainIds = finding.chainEdgeIds;
    const affectsId = chainIds.length > 0 ? chainIds[0] : null;
    const affectsFreshness = finding.edgeFreshness['affects'] ?? 'fresh';
    const componentId = finding.component?.id ?? '';
    const component = components.get(componentId) ?? {
      id: componentId,
      name: finding.component ? attrTextOrNull(finding.component, 'name') : null,
      version: finding.component ? attrTextOrNull(finding.component, 'version') : null,
      ecosystem: finding.component ? attrTextOrNull(finding.component, 'ecosystem') : null,
      evidenceEdgeIds: [] as string[],
      freshness: 'fresh',
    };
    if (affectsId) component.evidenceEdgeIds = mergeEdgeIds(component.evidenceEdgeIds, [affectsId]);
    if (affectsFreshness === 'stale') component.freshness = 'stale';
    components.set(componentId, component);

    const scanId = finding.scan?.id ?? '';
    const scanMember = scans.get(scanId) ?? { id: scanId, evidenceEdgeIds: [] as string[], freshness: 'fresh' };
    const scanEdges = chainIds.slice(1, 3).filter(id => id !== null && id !== undefined && id !== '') as string[];
    scanMember.evidenceEdgeIds = mergeEdgeIds(scanMember.evidenceEdgeIds, scanEdges);
    if (freshnessOf(scanEdges, byId) === 'stale') scanMember.freshness = 'stale';
    scans.set(scanId, scanMember);

    if (finding.level === 'release' && finding.affected) {
      const releaseId = finding.affected.id;
      const release = releases.get(releaseId) ?? {
        id: releaseId, evidenceEdgeIds: [] as string[], findingIds: [] as string[], freshness: 'fresh',
      };
      release.evidenceEdgeIds = mergeEdgeIds(release.evidenceEdgeIds, chainIds);
      release.findingIds = mergeEdgeIds(release.findingIds, [finding.id]);
      if (finding.freshness === 'stale') release.freshness = 'stale';
      releases.set(releaseId, release);
    }
  }

  const releaseIds = [...releases.keys()].sort();

  const workloads = new Map<string, RadiusWorkload>();
  const contracts = new Map<string, RadiusContract>();
  const analyses = new Map<string, RadiusAnalysis>();

  const followContracts = (targetId: string, targetType: string, relTypes: Set<string>, sourceType: string) => {
    for (const edge of byTarget.get(nodeKey(targetType, targetId)) ?? []) {
      if (!relTypes.has(edge.type)) continue;
      if (edge.source?.type !== sourceType) continue;
      if (edge.status !== 'active') { excludedNonActive += 1; continue; }
      const sourceNode = nodes.get(nodeKey(sourceType, edge.source.id));
      if (!sourceNode) { unresolved += 1; continue; }
      const member = contracts.get(edge.source.id) ?? {
        id: edge.source.id, evidenceEdgeIds: [] as string[], releaseIds: [] as string[], freshness: 'fresh',
      };
      member.evidenceEdgeIds = mergeEdgeIds(member.evidenceEdgeIds, edge.id ? [edge.id] : []);
      member.releaseIds = mergeEdgeIds(member.releaseIds, [targetId]);
      if (edge.freshness === 'stale') member.freshness = 'stale';
      contracts.set(edge.source.id, member);
    }
  };
  const followAnalyses = (targetId: string, targetType: string, relTypes: Set<string>, sourceType: string) => {
    for (const edge of byTarget.get(nodeKey(targetType, targetId)) ?? []) {
      if (!relTypes.has(edge.type)) continue;
      if (edge.source?.type !== sourceType) continue;
      if (edge.status !== 'active') { excludedNonActive += 1; continue; }
      const sourceNode = nodes.get(nodeKey(sourceType, edge.source.id));
      if (!sourceNode) { unresolved += 1; continue; }
      const member = analyses.get(edge.source.id) ?? {
        id: edge.source.id, evidenceEdgeIds: [] as string[], contractIds: [] as string[], freshness: 'fresh',
      };
      member.evidenceEdgeIds = mergeEdgeIds(member.evidenceEdgeIds, edge.id ? [edge.id] : []);
      member.contractIds = mergeEdgeIds(member.contractIds, [targetId]);
      if (edge.freshness === 'stale') member.freshness = 'stale';
      analyses.set(edge.source.id, member);
    }
  };

  // Workloads: a workload-kind resource with a CONTAINS/DEPENDS_ON
  // edge to an affected release. The source node decides the kind —
  // a release_artifact pointing at a release is not a workload.
  for (const releaseId of releaseIds) {
    for (const edge of byTarget.get(nodeKey('RESOURCE', releaseId)) ?? []) {
      if (!WORKLOAD_EDGE_TYPES.has(edge.type)) continue;
      if (edge.source?.type !== 'RESOURCE') continue;
      if (edge.status !== 'active') { excludedNonActive += 1; continue; }
      const sourceNode = nodes.get(nodeKey('RESOURCE', edge.source.id));
      if (!sourceNode) { unresolved += 1; continue; }
      if (!WORKLOAD_KINDS.has(sourceNode.kind ?? '')) continue;
      const member = workloads.get(edge.source.id) ?? {
        id: edge.source.id, kind: sourceNode.kind ?? null,
        evidenceEdgeIds: [] as string[], releaseIds: [] as string[], freshness: 'fresh',
      };
      member.evidenceEdgeIds = mergeEdgeIds(member.evidenceEdgeIds, edge.id ? [edge.id] : []);
      member.releaseIds = mergeEdgeIds(member.releaseIds, [releaseId]);
      if (edge.freshness === 'stale') member.freshness = 'stale';
      workloads.set(edge.source.id, member);
    }
  }

  // Contracts: a CONTRACT with a PROTECTS edge to an affected release.
  for (const releaseId of releaseIds) {
    followContracts(releaseId, 'RESOURCE', new Set(['PROTECTS']), 'CONTRACT');
  }
  // Analyses: an ANALYSIS with an ASSESSES edge to a radius contract.
  for (const contractId of [...contracts.keys()].sort()) {
    followAnalyses(contractId, 'CONTRACT', new Set(['ASSESSES']), 'ANALYSIS');
  }

  const affected: RadiusAffected = {
    components: [...components.values()].sort((a, b) => a.id.localeCompare(b.id)),
    scans: [...scans.values()].sort((a, b) => a.id.localeCompare(b.id)),
    releases: [...releases.values()].sort((a, b) => a.id.localeCompare(b.id)),
    workloads: [...workloads.values()].sort((a, b) => a.id.localeCompare(b.id)),
    contracts: [...contracts.values()].sort((a, b) => a.id.localeCompare(b.id)),
    analyses: [...analyses.values()].sort((a, b) => a.id.localeCompare(b.id)),
  };
  const members: Record<RadiusBucket, number> = {
    components: affected.components.length,
    scans: affected.scans.length,
    releases: affected.releases.length,
    workloads: affected.workloads.length,
    contracts: affected.contracts.length,
    analyses: affected.analyses.length,
  };
  const totalMembers = RADIUS_BUCKETS.reduce((sum, b) => sum + members[b], 0);
  if (totalMembers > MAX_MEMBERS) {
    return fail(null, true);
  }

  const unknown: UnknownLeg[] = [];
  if (!nodes.has(nodeKey('ADVISORY', advisoryId))) {
    unknown.push({
      missing_link: 'entity record',
      reason: 'Could not resolve the entity in this graph',
      would_need: 'A saved record with this canonical identity',
    });
  }
  if (!affected.workloads.length) {
    unknown.push({
      missing_link: 'release -> workload',
      reason: 'Evidence could not establish an affected workload',
      would_need: 'CONTAINS or DEPENDS_ON edge from a workload to the release',
    });
  }
  if (!affected.contracts.length && !affected.analyses.length) {
    unknown.push({
      missing_link: 'advisory -> contract/analysis',
      reason: 'Evidence could not establish an affected assessment',
      would_need: 'An evidenced release-to-workload and recovery contract relationship',
    });
  }

  const hasRelease = findings.some(f => f.level === 'release');
  const statement = modeledStatement(hasRelease || !findings.length ? 'release' : 'instance');
  const note = findings.length
    ? null
    : `No findings for advisory ${advisoryId}; nothing to put in the radius.`;
  const advisoryFreshness = findings.some(f => (f.edgeFreshness['affects'] ?? 'fresh') === 'stale') ? 'stale' : 'fresh';

  return {
    radius: {
      schemaVersion: SUPPORTED_SCHEMA_VERSION,
      scope: 'vulnerability_blast_radius',
      advisoryId,
      advisoryFreshness,
      affected,
      unknown,
      statement,
      assumptions: findings.length
        ? findings[0].assumptions
        : [
          'The component version recorded in the scan is the version present in the scanned release artifact.',
          'Exposure means presence in the scanned artifact, not reachability or exploitability of the vulnerability in any running workload.',
          'No workload is named: no stored edge links a release to a workload.',
          'A finding is a detected exposure over stored evidence, not an observed compromise and not a verified modeled attack path.',
        ],
      note,
      coverage: {
        findings: findings.length,
        members,
        excludedNonActiveEdges: excludedNonActive,
        unresolvedLinks: unresolved,
      },
    },
    inputError: null,
    limitError: false,
  };
}

/** Radius advisory rows for the advisory table. */
export interface RadiusAdvisoryRow {
  /** Row key: the advisory id. */
  id: string;
  advisory: GraphNode;
  severity: string;
  fixedVersion: string | null;
  releaseCount: number;
  workloadCount: number;
  contractCount: number;
  analysisCount: number;
  memberCount: number;
  freshness: string;
  unknownCount: number;
  /** The advisory's per-advisory radius (or null when it could not
   *  be derived — the row still lists the advisory). */
  radius: BlastRadius | null;
}

export function radiusAdvisoryRows(graph: SecurityGraph): RadiusAdvisoryRow[] {
  const nodes = asArray<GraphNode>(graph.nodes);
  const advisories = nodes.filter(n => n?.type === 'ADVISORY').sort((a, b) => a.id.localeCompare(b.id));
  return advisories.map(advisory => {
    const { radius } = deriveBlastRadius(graph, advisory.id);
    const counts = radius?.coverage.members ?? {
      components: 0, scans: 0, releases: 0, workloads: 0, contracts: 0, analyses: 0,
    };
    return {
      id: advisory.id,
      advisory,
      severity: severityOf(advisory),
      fixedVersion: typeof nodeAttr(advisory, 'fixed_version') === 'string' ? nodeAttr(advisory, 'fixed_version') as string : null,
      releaseCount: counts.releases,
      workloadCount: counts.workloads,
      contractCount: counts.contracts,
      analysisCount: counts.analyses,
      memberCount: (radius?.coverage.members ? RADIUS_BUCKETS.reduce((s, b) => s + counts[b], 0) : 0),
      freshness: radius?.advisoryFreshness ?? 'unknown',
      unknownCount: radius?.unknown.length ?? 0,
      radius,
    };
  });
}

// --------------------------------------------------------- radius subgraph

/** The radius subgraph for DependencyGraph: the selected advisory's
 *  radius members — advisory, components, scans, releases, workloads,
 *  contracts, analyses — and the stored edges between them, real nodes
 *  and edges only. Node tone: advisory by severity, release warn when
 *  no contract protects it in the radius and good when one does,
 *  workload warn when it is in the radius (affected), contract good.
 *  A contract that protects the scanned instance but not the release
 *  is NOT a radius member and is not drawn — the P7 case. */
export function radiusSubgraph(graph: SecurityGraph, radius: BlastRadius | null): { nodes: DsGraphNode[]; edges: DsGraphEdge[] } {
  const nodes = asArray<GraphNode>(graph.nodes);
  const edges = asArray<GraphEdge>(graph.edges);
  const byKey = new Map<string, GraphNode>();
  for (const n of nodes) {
    if (typeof n?.type === 'string' && typeof n?.id === 'string') byKey.set(nodeKey(n.type, n.id), n);
  }
  if (!radius) return { nodes: [], edges: [] };
  const keepNodes = new Set<string>();
  keepNodes.add(nodeKey('ADVISORY', radius.advisoryId));
  for (const m of radius.affected.components) keepNodes.add(nodeKey('COMPONENT', m.id));
  for (const m of radius.affected.scans) keepNodes.add(nodeKey('SBOM_SCAN', m.id));
  for (const m of radius.affected.releases) keepNodes.add(nodeKey('RESOURCE', m.id));
  for (const m of radius.affected.workloads) keepNodes.add(nodeKey('RESOURCE', m.id));
  for (const m of radius.affected.contracts) keepNodes.add(nodeKey('CONTRACT', m.id));
  for (const m of radius.affected.analyses) keepNodes.add(nodeKey('ANALYSIS', m.id));
  const keepEdges = new Set<string>();
  for (const e of edges) {
    if (!e || typeof e.type !== 'string' || !e.source || !e.target) continue;
    const sk = nodeKey(e.source.type, e.source.id);
    const tk = nodeKey(e.target.type, e.target.id);
    if (keepNodes.has(sk) && keepNodes.has(tk)) keepEdges.add(e.id);
  }
  const protectedReleases = new Set(radius.affected.contracts.flatMap(c => c.releaseIds.map(r => nodeKey('RESOURCE', r))));
  const dsNodes: DsGraphNode[] = [...keepNodes].map(k => {
    const n = byKey.get(k)!;
    let tone: DsGraphNode['tone'] = 'neutral';
    if (n.type === 'ADVISORY') {
      const sev = severityOf(n);
      tone = sev === 'critical' || sev === 'high' ? 'bad' : sev === 'medium' ? 'warn' : 'neutral';
    } else if (n.type === 'RESOURCE') {
      tone = protectedReleases.has(k) ? 'good' : 'warn';
    } else if (n.type === 'CONTRACT' || n.type === 'ANALYSIS') {
      tone = 'good';
    }
    return {
      id: n.id, label: safeText(n.label, n.id), kind: safeLabel(n.kind ?? n.type),
      tone, detail: n.type === 'ADVISORY'
        ? `Severity ${severityOf(n)}${nodeAttr(n, 'fixed_version') ? ` · fixed in ${nodeAttr(n, 'fixed_version')}` : ''}`
        : n.type === 'RESOURCE' && n.kind === 'release_artifact'
        ? protectedReleases.has(k) ? 'Protected by a contract in this radius' : 'No protecting contract in this radius'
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

// --------------------------------------------------------------- page

const SEVERITY_OPTIONS = ['critical', 'high', 'medium', 'low', 'unknown'];
const FRESHNESS_OPTIONS = ['fresh', 'stale', 'superseded', 'invalidated'];
const IMPACT_BUCKETS: { key: string; label: string }[] = [
  { key: 'components', label: 'Components' },
  { key: 'scans', label: 'SBOM scans' },
  { key: 'releases', label: 'Releases' },
  { key: 'workloads', label: 'Workloads' },
  { key: 'contracts', label: 'Contracts' },
  { key: 'analyses', label: 'Assessments' },
];
const RADIUS_BUCKET_LABELS: { key: RadiusBucket; label: string }[] = [
  { key: 'components', label: 'Components' },
  { key: 'scans', label: 'SBOM scans' },
  { key: 'releases', label: 'Releases' },
  { key: 'workloads', label: 'Workloads' },
  { key: 'contracts', label: 'Contracts' },
  { key: 'analyses', label: 'Assessments' },
];

export default function BlastRadius({ id, notify }: {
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
  const [tab, setTab] = useState('advisories');
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [freshnessFilter, setFreshnessFilter] = useState('');
  const [selectedAdvisoryId, setSelectedAdvisoryId] = useState('');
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
  // Silent 5 s visible-tab refresh, the same interval App.tsx uses for
  // the overview — the graph is a live projection, so a stale view is a
  // wrong view. A silent refetch never unmounts the table or the
  // inspector; on failure the last good graph stays on screen.
  useEffect(() => {
    const refresh = () => { if (document.visibilityState === 'visible' && selectedId) void loadGraph(selectedId, true); };
    const timer = window.setInterval(refresh, 5000);
    window.addEventListener('focus', refresh);
    return () => { window.clearInterval(timer); window.removeEventListener('focus', refresh); };
  }, [selectedId, loadGraph]);

  const correlation = useMemo<ExposureCorrelation | null>(() => graph ? deriveExposureFindings(graph) : null, [graph]);
  const rows = useMemo<RadiusAdvisoryRow[]>(() => graph ? radiusAdvisoryRows(graph) : [], [graph]);
  const staleCount = useMemo(() => graph ? staleEdgeCount(graph) : 0, [graph]);
  const releaseCount = correlation?.coverage.releaseFindings ?? 0;
  const instanceCount = correlation?.coverage.instanceFindings ?? 0;

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return rows.filter(r => {
      if (severityFilter && r.severity !== severityFilter) return false;
      if (freshnessFilter && r.freshness !== freshnessFilter) return false;
      if (q) {
        const hay = [r.advisory.id, r.advisory.label ?? '', r.fixedVersion ?? ''].filter(Boolean).join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [rows, search, severityFilter, freshnessFilter]);

  const selectedRow = useMemo(
    () => filtered.find(r => r.advisory.id === selectedAdvisoryId) ?? rows.find(r => r.advisory.id === selectedAdvisoryId) ?? null,
    [filtered, rows, selectedAdvisoryId],
  );
  const selectedRadius = selectedRow?.radius ?? null;
  const subgraph = useMemo(() => graph ? radiusSubgraph(graph, selectedRadius) : { nodes: [] as DsGraphNode[], edges: [] as DsGraphEdge[] }, [graph, selectedRadius]);

  // Single-hop impact for the selected advisory. The endpoint is
  // single-hop by design; the panel labels it as such and lists the
  // unknown legs the server reports, so a missing hop reads as
  // "unknown", never as "no impact".
  useEffect(() => {
    if (!selectedRow?.advisory) { setImpact(null); setImpactError(''); return; }
    const controller = new AbortController();
    setImpactLoading(true); setImpactError(''); setImpact(null);
    const query = new URLSearchParams({
      entity_type: 'ADVISORY', entity_id: selectedRow.advisory.id, depth: '1',
    });
    api<ImpactResult>(`/impact?${query}`, { signal: controller.signal })
      .then(result => { if (!controller.signal.aborted) setImpact(result); })
      .catch(e => { if (!controller.signal.aborted && (e as Error).name !== 'AbortError') setImpactError((e as Error).message); })
      .finally(() => { if (!controller.signal.aborted) setImpactLoading(false); });
    return () => controller.abort();
  }, [selectedRow?.advisory?.id]);

  function selectRow(row: RadiusAdvisoryRow | null) {
    setSelectedAdvisoryId(row?.advisory.id ?? '');
    setSelectedGraphNodeId(row?.advisory.id ?? null);
  }
  function selectGraphNode(node: DsGraphNode) {
    setSelectedGraphNodeId(node.id);
    const owner = rows.find(r =>
      r.advisory.id === node.id
      || r.radius?.affected.components.some(c => c.id === node.id)
      || r.radius?.affected.scans.some(s => s.id === node.id)
      || r.radius?.affected.releases.some(s => s.id === node.id)
      || r.radius?.affected.workloads.some(s => s.id === node.id)
      || r.radius?.affected.contracts.some(s => s.id === node.id)
      || r.radius?.affected.analyses.some(s => s.id === node.id));
    if (owner) setSelectedAdvisoryId(owner.advisory.id);
  }
  function clearFilters() {
    setSearch(''); setSeverityFilter(''); setFreshnessFilter('');
  }
  const selectedInventory = inventories.find(s => s.id === selectedId);
  const hasFilters = Boolean(search || severityFilter || freshnessFilter);
  const totalMembers = rows.reduce((sum, r) => sum + r.memberCount, 0);
  const totalWorkloads = rows.reduce((sum, r) => sum + r.workloadCount, 0);
  const totalReleases = rows.reduce((sum, r) => sum + r.releaseCount, 0);

  if (invLoading) return <div className="page-loading"><Spinner text="Loading inventories" /></div>;
  if (invError && !inventories.length) return <><PageHeading title="Blast Radius" /><ErrorState message={invError} onRetry={() => void loadInventories()} /></>;
  if (!inventories.length) return <><PageHeading title="Blast Radius" description="A blast radius is derived from an inventory's security graph." /><EmptyState title="No inventory to assess" description="Import or collect an inventory first; a blast radius is derived from a saved inventory's security graph." icon={<ShieldAlert size={26} />} /></>;

  return <>
    <PageHeading
      title="Blast Radius"
      description="From one advisory, the set of affected releases — and, through stored edges only, the contracts and analyses linked to them. Every member cites the stored edge it stands on; a radius is a set with evidence, not a score. Workloads are listed only where a stored edge links them to an affected release; anything the evidence cannot establish is shown as unknown, never as clean."
      action={<>
        <select aria-label="Inventory snapshot" value={selectedId} onChange={e => { setSelectedId(e.target.value); setSelectedAdvisoryId(''); setSelectedGraphNodeId(null); }} style={{ width: 'auto', minWidth: 240 }}>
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
      <ErrorBanner message={`Exposure correlation exceeded the ${MAX_FINDINGS}-finding bound; no radius is shown rather than a partial result. Narrow the inventory or contact the P3 owner.`} />
    )}
    {graphLoading && !graph ? <div className="page-loading"><Spinner text="Loading security graph" /></div> : !graph ? <EmptyState title="No security graph for this inventory" description="The graph could not be loaded. Try another inventory, or refresh." icon={<ShieldAlert size={26} />} action={<button className="button" onClick={() => setGraphVersion(v => v + 1)}>Refresh graph</button>} /> : <>
      <div className="metrics compact-metrics">
        <button className="metric" onClick={() => setTab('advisories')} title="Show advisories"><span>Advisories</span><strong>{rows.length.toLocaleString()}</strong><p>{releaseCount.toLocaleString()} release finding{releaseCount === 1 ? '' : 's'} · {instanceCount.toLocaleString()} instance</p></button>
        <button className="metric" onClick={() => setTab('advisories')} title="Show advisories"><span>Releases in radii</span><strong>{totalReleases.toLocaleString()}</strong><p>{totalWorkloads.toLocaleString()} workload{totalWorkloads === 1 ? '' : 's'} reached by a stored edge</p></button>
        <button className="metric" onClick={() => setTab('advisories')} title="Show advisories"><span>Radius members</span><strong>{totalMembers.toLocaleString()}</strong><p>across all advisories in this graph</p></button>
        <button className="metric" onClick={() => { setFreshnessFilter('stale'); setTab('advisories'); }} title="Show advisories whose evidence includes a stale edge"><span>Stale edges</span><strong>{staleCount.toLocaleString()}</strong><p>{staleCount === 1 ? 'edge is stale — not clean' : 'edges are stale — not clean'}</p></button>
      </div>
      <p className="muted small">
        Inventory {safeText(selectedInventory?.name, selectedId)} · origin {safeLabel(graph.inventory.origin)} · collected {graph.inventory.collected_at ? date(graph.inventory.collected_at) : '—'} · graph as of {date(graph.as_of)} · projection {safeShort(graph.attribution.projection_sha256, 18)}
        {graph.coverage.unpromoted_relationships > 0 && <> · {formatCount(graph.coverage.unpromoted_relationships)} declared relationship{graph.coverage.unpromoted_relationships === 1 ? '' : 's'} never stored</>}
      </p>
      <Panel>
        <Tabs tabs={[
          { key: 'advisories', name: 'Advisories', count: filtered.length },
          { key: 'graph', name: 'Radius graph', count: subgraph.nodes.length },
          { key: 'coverage', name: 'Coverage & assumptions' },
        ]} active={tab} onChange={setTab} />
        {tab === 'advisories' && <>
          <Panel title="Advisories" subtitle={`${filtered.length} of ${rows.length} advisories${hasFilters ? ' — filters active' : ''}`}>
            <div className="panel-padding"><Toolbar
              search={{ value: search, onChange: setSearch, placeholder: 'Search advisory, fixed version' }}
              filters={<>
                <SelectFilter label="Severity" value={severityFilter} onChange={setSeverityFilter} options={[{ value: '', label: 'All severities' }, ...SEVERITY_OPTIONS.map(v => ({ value: v, label: label(v) }))]} />
                <SelectFilter label="Freshness" value={freshnessFilter} onChange={setFreshnessFilter} options={[{ value: '', label: 'Any freshness' }, ...FRESHNESS_OPTIONS.map(v => ({ value: v, label: label(v) }))]} />
              </>}
              resultCount={`${filtered.length} shown`}
              actions={hasFilters ? <button className="button small-button" onClick={clearFilters}>Clear filters</button> : undefined}
            /></div>
            {graphLoading ? <div className="panel-padding"><Spinner text="Refreshing graph" /></div> : <DataTable<RadiusAdvisoryRow> columns={[
              { key: 'advisory', header: 'Advisory', render: r => <><strong>{safeText(r.advisory.id)}</strong>{r.advisory.label && r.advisory.label !== r.advisory.id && <small>{safeText(r.advisory.label)}</small>}</>, sortValue: r => r.advisory.id },
              { key: 'severity', header: 'Severity', render: r => <StatusBadge value={r.severity} />, sortValue: r => severityRank(r.severity) },
              { key: 'fixed', header: 'Fixed version', render: r => r.fixedVersion ? <span className="mono">{r.fixedVersion}</span> : 'No fixed version recorded', sortValue: r => r.fixedVersion ?? '' },
              { key: 'releases', header: 'Releases', render: r => <>{formatCount(r.releaseCount)}<small>{r.releaseCount === 1 ? 'affected release' : 'affected releases'}</small></>, sortValue: r => r.releaseCount },
              { key: 'workloads', header: 'Workloads', render: r => <>{formatCount(r.workloadCount)}<small>{r.workloadCount ? 'reached by a stored edge' : 'no workload edge — unknown, not clean'}</small></>, sortValue: r => r.workloadCount },
              { key: 'contracts', header: 'Contracts', render: r => <>{formatCount(r.contractCount)}<small>{r.contractCount ? 'protecting a release in the radius' : 'no contract protects a release here'}</small></>, sortValue: r => r.contractCount },
              { key: 'analyses', header: 'Analyses', render: r => <>{formatCount(r.analysisCount)}<small>{r.analysisCount ? 'assessing a radius contract' : 'no assessment in the radius'}</small></>, sortValue: r => r.analysisCount },
              { key: 'members', header: 'Members', render: r => <>{formatCount(r.memberCount)}<small>across all buckets</small></>, sortValue: r => r.memberCount },
              { key: 'freshness', header: 'Advisory freshness', render: r => <><StatusBadge value={r.freshness} /><small>{r.unknownCount} unknown leg{r.unknownCount === 1 ? '' : 's'}</small></>, sortValue: r => freshnessRank(r.freshness) },
            ]} rows={filtered} onRowClick={selectRow} emptyTitle="No advisories" emptyDescription={rows.length ? 'No advisories match the current filters. Clear them to see all advisories for this inventory.' : 'This graph has no advisory node — nothing to put in a radius. That is a statement about this graph, not a clean bill of health.'} />}
          </Panel>
          <RadiusInspector row={selectedRow} inventoryId={selectedId} impact={impact} impactLoading={impactLoading} impactError={impactError} onClose={() => selectRow(null)} />
        </>}
        {tab === 'graph' && <Panel title="Radius graph" subtitle="The selected advisory's radius — advisory, components, scans, releases, workloads, contracts and analyses, and the stored edges between them. Select a node to inspect its advisory.">
          <div className="panel-padding">
            {!selectedRadius ? <EmptyState title="No advisory selected" description="Select an advisory in the Advisories tab to draw its radius graph." icon={<ShieldAlert size={26} />} />
            : !subgraph.nodes.length
            ? <EmptyState title="Empty radius" description="This advisory has no findings, so there is no radius to draw. Switch to Coverage & assumptions to see what the graph does contain." icon={<ShieldAlert size={26} />} />
            : <DependencyGraph nodes={subgraph.nodes} edges={subgraph.edges} selectedId={selectedGraphNodeId} onSelect={selectGraphNode} title={`${subgraph.nodes.length} nodes · ${subgraph.edges.length} relationships`} />}
            <p className="muted small">Node colours: advisory by severity; release green when a contract protects it in this radius, amber when none does; workload amber (affected); contract and analysis green. The graph shows the selected advisory's radius only — not the full inventory graph. A contract that protects the scanned instance but not the release is not a radius member and is not drawn.</p>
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
            <p className="muted small">The &ldquo;assumption&rdquo; provenance class is unpopulated — no edge in the store carries it, and it is never backfilled by guessing. A radius is a set with evidence, not a score: no impact score, no likelihood, no ranking. Multi-hop attack paths do not exist (P3); the impact panel on an advisory is single-hop only. A radius member is a stored-evidence statement, not an observed compromise.</p>
          </div>
        </Panel>}
      </Panel>
    </>}
  </>;
}

// ----------------------------------------------------- evidence inspector

function RadiusInspector({ row, inventoryId, impact, impactLoading, impactError, onClose }: {
  row: RadiusAdvisoryRow | null; inventoryId: string;
  impact: ImpactResult | null; impactLoading: boolean; impactError: string;
  onClose: () => void;
}) {
  if (!row) return <Panel title="Radius inspector" subtitle="Select an advisory to inspect its blast radius.">
    <EmptyState title="No advisory selected" description="Select a row in the advisories table, or a node in the radius graph, to inspect the affected releases, workloads, contracts and analyses — and the stored edges each member stands on." icon={<ShieldAlert size={26} />} />
  </Panel>;
  const radius = row.radius;
  if (!radius) return <Panel title="Radius inspector" subtitle={`${safeText(row.advisory.id)} · radius could not be derived`}>
    <EmptyState title="Radius could not be derived" description="The graph response could not be correlated for this advisory. Refresh the graph, or check the correlation error above." icon={<ShieldAlert size={26} />} />
  </Panel>;
  const affectedByBucket = impact ? IMPACT_BUCKETS.map(b => ({
    ...b, ids: asArray<string>(impact.affected?.[b.key]),
  })) : [];
  const memberRows = RADIUS_BUCKET_LABELS.flatMap(b => {
    const members = radius.affected[b.key];
    return members.map(m => ({ id: `${b.key}|${m.id}`, bucket: b.label, member: m }));
  });
  return <Panel title="Radius inspector" subtitle={`${safeText(row.advisory.id)} · ${row.memberCount} members · ${radius.coverage.findings} finding${radius.coverage.findings === 1 ? '' : 's'}`} action={<button className="button small-button" onClick={onClose}>Clear selection</button>}>
    <div className="panel-padding">
      <div className="finding-heading">
        <h3>{safeText(row.advisory.id)}</h3>
        <StatusBadge value={row.severity} />
      </div>
      <p className="muted small">{radius.statement}</p>
      {radius.note && <p className="muted small">{radius.note}</p>}
      <dl className="definition-list">
        <div><dt>Advisory freshness</dt><dd><StatusBadge value={radius.advisoryFreshness} /> {radius.advisoryFreshness === 'stale' ? 'At least one AFFECTS edge is stale — the radius is not clean.' : 'The advisory links are fresh.'}</dd></div>
        <div><dt>Fixed version</dt><dd>{row.fixedVersion ? <span className="mono">{row.fixedVersion}</span> : 'No fixed version recorded'}</dd></div>
        <div><dt>Members</dt><dd>{RADIUS_BUCKET_LABELS.map(b => `${radius.coverage.members[b.key]} ${b.label.toLowerCase()}`).join(' · ')}</dd></div>
        <div><dt>Excluded non-active edges</dt><dd>{formatCount(radius.coverage.excludedNonActiveEdges)} — superseded / invalidated edges, counted not listed</dd></div>
        <div><dt>Unresolved links</dt><dd>{formatCount(radius.coverage.unresolvedLinks)}</dd></div>
      </dl>
      <h3 className="section-title">Radius members</h3>
      {memberRows.length ? <DataTable<{ id: string; bucket: string; member: RadiusComponent | RadiusScan | RadiusRelease | RadiusWorkload | RadiusContract | RadiusAnalysis }> columns={[
        { key: 'bucket', header: 'Bucket', render: r => <StatusBadge value={r.bucket} />, sortValue: r => r.bucket },
        { key: 'member', header: 'Member', render: r => <><strong>{safeShort(('name' in r.member && r.member.name) ? `${r.member.name} ${r.member.version ?? ''}` : r.member.id, 40)}</strong><small className="mono">{safeShort(r.member.id, 44)}</small></>, sortValue: r => r.member.id },
        { key: 'links', header: 'Linked to', render: r => {
          const m = r.member;
          if ('findingIds' in m) return <small>{m.findingIds.length} finding{m.findingIds.length === 1 ? '' : 's'}</small>;
          if ('releaseIds' in m) return <small>{m.releaseIds.length} release{m.releaseIds.length === 1 ? '' : 's'} — {m.releaseIds.map(x => safeShort(x, 22)).join(', ')}</small>;
          if ('contractIds' in m) return <small>{m.contractIds.length} contract{m.contractIds.length === 1 ? '' : 's'} — {m.contractIds.map(x => safeShort(x, 22)).join(', ')}</small>;
          return <small>—</small>;
        } },
        { key: 'freshness', header: 'Freshness', render: r => <StatusBadge value={r.member.freshness} />, sortValue: r => freshnessRank(r.member.freshness) },
        { key: 'evidence', header: 'Evidence edges', render: r => <span className="mono">{r.member.evidenceEdgeIds.join(', ') || '—'}</span> },
      ]} rows={memberRows} emptyTitle="Empty radius" emptyDescription="This advisory has no findings, so its radius is empty." /> : <p className="muted small">This advisory has no findings, so its radius is empty.</p>}
      <h3 className="section-title">Unknown legs</h3>
      {radius.unknown.length ? radius.unknown.map((u, i) => <div className="gap-card" key={i}><AlertTriangle size={16} /><div><strong>{safeText(u.missing_link)}</strong><p>{safeText(u.reason)}</p><small>Would need: {safeText(u.would_need)}</small></div></div>) : <p className="muted small">No unknown legs: the evidence establishes a workload, a contract or an analysis for this advisory.</p>}
      <p className="muted small">Unknown legs are reported, not hidden: a missing hop means the radius cannot be determined from stored evidence. In particular, a contract that protects the scanned instance but not the release is not a radius member — the radius names the release, and the instance's contract is not silently substituted.</p>
      <h3 className="section-title">Assumptions</h3>
      <ul>
        {radius.assumptions.map((a, i) => <li key={i}>{a}</li>)}
      </ul>
      <h3 className="section-title">Affected entities — single hop</h3>
      {impactLoading ? <Spinner text="Loading single-hop impact" /> : impactError ? <ErrorBanner message={impactError} /> : !impact ? <p className="muted small">No impact result for this advisory yet.</p> : <>
        {impact.advisory_freshness === 'stale' && <div className="error-banner" role="alert">The advisory link is stale — this radius is not clean.</div>}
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
        schema_version: radius.schemaVersion,
        scope: radius.scope,
        advisory_id: radius.advisoryId,
        advisory_freshness: radius.advisoryFreshness,
        affected: radius.affected,
        unknown: radius.unknown,
        statement: radius.statement,
        assumptions: radius.assumptions,
        note: radius.note,
        coverage: radius.coverage,
      }} title="View radius (JSON)" />
      <p className="muted small"><a href={`#/inventories/${encodeURIComponent(inventoryId)}`}>Open the inventory this graph was projected from</a></p>
    </div>
  </Panel>;
}
