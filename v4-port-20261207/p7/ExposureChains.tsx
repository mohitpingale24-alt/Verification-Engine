/**
 * Exposure Chains — for each vulnerability that is actually exposed
 * in one inventory's security graph, what stored evidence the
 * exposure rests on, what stored edge would break it, and what is in
 * its blast radius.
 *
 * The page consumes the same schema-7 inventory security-graph
 * response as the Exposure page and runs a client-side mirror of all
 * four P3 functions (Addendum 346, D2(a)):
 * - `correlate_exposure` (slice 2) — the finding chains, ported
 *   from the Exposure page's mirror, same rules.
 * - `cut_sets` (slice 3) — the removal story, verified by re-run.
 * - `blast_radius` (slice 4) — the impact story, ported from the
 *   Blast Radius page's mirror.
 * - `counterfactual` (slice 5) — the Mac's LANDED module (Addendum
 *   345), not the VM copy: ALLOWED_TRIPLES validation and the
 *   20-advisory cap. No what-if view in v1 (D3(c)); the mirror is
 *   built and verified here, ready for the what-if increment.
 *
 * The name is the ruling (D1(c)): the page shows no attack path, so
 * it is not called one. The heading carries the modeled statement in
 * full on every view.
 *
 * The honest limits, carried from the P3 plan and the Attack Paths
 * design, and enforced here:
 * - Stored edges only. No traversal beyond a finding's own chain
 *   edges (plus the one typed CONTAINS hop the Addendum 322 ruling
 *   allows, which is part of the finding, not a traversal). No
 *   composing two findings' chains into a longer path. No
 *   entry-point-to-target path search of any kind.
 * - No entry point, no COMPROMISED edge, no inferred edge, no
 *   score, no likelihood, no ranking of findings or cut sets by
 *   cost or likelihood. Severity comes from the advisory node only;
 *   cut sets are ordered smallest-first (size, then edge id — the
 *   module's deterministic order, not a ranking).
 * - A cut set is a statement about stored evidence — which stored
 *   edges a finding depends on. It is NOT a recommendation to
 *   delete, invalidate, or remove any edge, and it is not an action
 *   to take. The page shows the statement with every set and offers
 *   no button, no affordance, no workflow that removes an edge.
 * - A workload is never a finding's affected resource. A workload
 *   appears only where a stored edge puts it there — in the radius,
 *   never as a finding's affected resource.
 * - No "protected / unprotected" verdict: a resource with no
 *   PROTECTS edge is "no protecting contract in this graph", never
 *   "unprotected" in absolute terms.
 * - Stale is a label, not a filter (D7(a)): stale findings are
 *   shown alongside fresh ones, labelled stale. Only superseded /
 *   invalidated edges stop forming current chains, and they are
 *   counted, never dropped silently.
 * - Bounds fail closed with fixed defaults (D6(a)): 500 findings,
 *   500 members, 3 / 500 / 10,000 for cut sets, 500 delta edges,
 *   20 advisories for a counterfactual. Past a bound the page shows
 *   the bound error and no partial result.
 * - The SERVICE_IDENTITY boundary (design §5): the correlator keys
 *   HAS_SCAN on source type RESOURCE, so a HAS_SCAN or CONTAINS
 *   edge from a service identity would be ignored — no finding, no
 *   chain, no cut set, no radius. No collector writes such an edge
 *   today; if one ever does, P3 must be extended first. The
 *   Coverage tab says so.
 * - The P7 case must reproduce: 2 release findings (GHSA fresh,
 *   PYSEC stale) via followed hop e1 from i-web; GHSA and PYSEC
 *   each have 4 size-1 cut sets ({e1}, {e2}/{e3}, {e4}, {e5}), 5
 *   evaluations; radii with i-web workload and no contract.
 *
 * The page performs no mutation. Everything is GETs over the
 * inventory security graph (plus the impact query for the
 * inspector, single-hop only, the same as the Exposure page).
 *
 * Cut sets and radii are computed LAZILY, one advisory at a time,
 * on selection — never eagerly for every advisory on graph load.
 * The D2 measurement is why (derivation harness, clean realistic
 * 2,000-node / 4,000-edge graph, 500 release findings): the
 * correlator takes ~0.1 s and one advisory's radius ~0.1 s, but one
 * advisory's cut-set enumeration takes ~48–65 s (577 correlator
 * re-runs over the whole graph) — the 5 s D2 gate FAILS. The
 * enumeration is correct (1 set, 577 evaluations, no limit error),
 * but it is too slow to run in the browser on a large graph, so the
 * hybrid fallback (D2(c): serve cut_sets from an endpoint) is
 * required as follow-up backend work, needing its own MacBook
 * verification before the page can consume it. The page mitigates
 * within its own scope: the correlator runs once per load, the
 * expensive per-advisory work runs only when the user selects that
 * advisory, with a loading state while it runs, and the results are
 * cached per graph. Enumerating every advisory eagerly on load took
 * 369 s for 100 advisories on the same graph and froze the page.
 * A lazy-effect bug was found and fixed in this build: the first
 * version's cleanup cleared the pending timer when the effect
 * re-ran on the computing state, so the computation never ran and
 * the inspector stayed on its loading state. In-flight advisories
 * are now tracked in refs, and the effects do not depend on the
 * computing state.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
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

// --------------------------- cut-sets mirror (slice 3, cut_sets.py)

/**
 * A faithful TypeScript port of the P3 slice-3 function `cut_sets()`
 * (backend/app/cut_sets.py — the Mac's landed version is
 * byte-identical to the VM copy, md5 9d68224d…, verified 2026-12-07)
 * over the same schema-7 inventory graph response, starting from the
 * slice-2 correlator mirror above. The rules are the function's, not
 * the page's:
 * - A cut set is a minimal set of stored chain edges whose removal
 *   eliminates a finding. Minimal means no proper subset also
 *   eliminates it — that is CHECKED, by re-running the correlator
 *   with each proper subset removed, never asserted from the
 *   construction. The enumerator searches by increasing size and
 *   prunes supersets of found cut sets; every re-run is recorded,
 *   so the minimality check reads real re-run outcomes.
 * - Only ACTIVE edges can be cut. A chain edge with no id cannot be
 *   named or removed by id; it is listed as uncuttable, never
 *   silently skipped.
 * - Deterministic: candidates sorted by edge id, combinations in
 *   lexicographic order, the first path recorded wins.
 * - Honest about collateral: a set names every finding it
 *   eliminates — the target, plus any other finding that shares the
 *   cut edges. Collateral is stated, never hidden. Minimality is
 *   judged on the target alone.
 * - Unknowns stay unknown: if a target finding's attribution is
 *   UNKNOWN or ambiguous, the set eliminates the instance finding
 *   only and says nothing about any release — it does not cut
 *   around the unknown.
 * - Bounds fail closed (max_set_size 3, max_sets 500,
 *   max_evaluations 10,000): past a bound the mirror returns no
 *   cut sets and `limitError`, never a partial result (mirroring
 *   CutSetLimitError). An unknown finding id, a non-active edge, or
 *   a non-stored edge is rejected (mirroring ExposureError) as
 *   `inputError`.
 * - A cut set is a statement about stored evidence — which stored
 *   edges a finding depends on. It is NOT a recommendation to
 *   delete, invalidate, or remove any edge, and it is never
 *   presented as an action to take. The page shows the statement
 *   with every set and offers no affordance on it.
 * Two deliberate differences, both recorded: (a) the mirror never
 * throws — a bad target yields no cut sets and `inputError`,
 * mirroring the correlator's fail-closed shape; (b) finding ids
 * are the dedupe tuple, not the correlator's sha256 (see the
 * correlator mirror above). The evaluation count is reproduced
 * exactly: re-runs are cached by the removed-edge set (the empty
 * set is re-run once, then cached), and the count is what the
 * module reports.
 */

export const MAX_SET_SIZE = 3;
export const MAX_SETS = 500;
export const MAX_EVALUATIONS = 10_000;
const CHAIN_ROLES = ['affects', 'contains', 'has_scan', 'followed_contains'] as const;

export const CUT_SET_STATEMENT =
  'A cut set is a statement about stored evidence — which stored edges a finding depends on. ' +
  'It is NOT a recommendation to delete, invalidate, or remove any edge, and it is not an action to take.';

export interface CutSetEdge {
  edgeId: string; relType: string; role: string; evidenceId: string | null;
}
export interface ShortFinding {
  id: string; level: ExposureLevel; advisoryId: string;
  affectedResource: GraphNode | null; releaseAttributionStatus: AttributionStatus;
}
export interface CutSet {
  edges: CutSetEdge[];
  findingIds: string[];
  targetFindingIds: string[];
  findings: ShortFinding[];
  meaning: string;
  attributionNote: string | null;
  verified: { eliminates: boolean; minimal: boolean; byRerun: boolean };
}
export interface CutSetsResult {
  schemaVersion: number; scope: string;
  target: { advisoryId: string | null; findingIds: string[] };
  findings: ShortFinding[];
  cutSets: CutSet[];
  statement: string;
  attributionNote: string | null;
  uncuttableChainEdges: { role: string; relType: string | null; reason: string }[];
  note: string | null;
  evaluations: number;
}
export interface DeriveCutSetsResult {
  result: CutSetsResult | null;
  /** A bad target (unknown finding, bad bound) — never throws. */
  inputError: string | null;
  /** A bound was exceeded; result is null, never partial. */
  limitError: boolean;
}
export interface VerifyCutSetResult {
  eliminates: boolean; minimal: boolean;
  eliminatedFindingIds: string[]; survivingFindingIds: string[];
  properSubsetsChecked: number; nonMinimalWitness: string[] | null;
  evaluations: number;
}
export interface VerifyCutSetOutcome {
  result: VerifyCutSetResult | null;
  inputError: string | null;
}

function shortFinding(finding: ExposureFinding): ShortFinding {
  return {
    id: finding.id,
    level: finding.level,
    advisoryId: finding.advisory?.id ?? '',
    affectedResource: finding.affected,
    releaseAttributionStatus: finding.releaseAttribution.status,
  };
}

function cutAttributionNote(findings: ExposureFinding[]): string | null {
  const unknown = findings.filter(f => f.releaseAttribution.status === 'unknown');
  const ambiguous = findings.filter(f => f.releaseAttribution.status === 'ambiguous');
  if (ambiguous.length) {
    return 'The attribution of these findings is AMBIGUOUS: the deployment evidence disagrees about which release the scan was of. ' +
      'Cutting eliminates the instance finding(s) only; it says nothing about any release, and it does not resolve the ambiguity.';
  }
  if (unknown.length) {
    return 'The release attribution of these findings is UNKNOWN: no stored edge follows the scan onto a release. ' +
      'Cutting eliminates the instance finding(s) only; it says nothing about any release.';
  }
  return null;
}

function describeCutEdge(edge: GraphEdge, role: string): string {
  const sourceId = edge.source?.id ?? '';
  const targetId = edge.target?.id ?? '';
  const evidenceId = edge.provenance && typeof edge.provenance.evidence_id === 'string'
    ? edge.provenance.evidence_id : null;
  const suffix = evidenceId ? ` (evidence ${evidenceId})` : '';
  if (role === 'affects') return `the advisory link from ${sourceId} to component ${targetId}${suffix}`;
  if (role === 'contains') return `the scan link from ${sourceId} to component ${targetId}${suffix}`;
  if (role === 'has_scan') return `the scan link from ${sourceId} to scan ${targetId}${suffix}`;
  if (role === 'followed_contains') return `the followed CONTAINS hop from ${sourceId} to release ${targetId}${suffix}`;
  return `the ${edge.type} edge ${edge.id}${suffix}`;
}

function graphWithoutEdges(graph: SecurityGraph, edgeIds: Set<string>): SecurityGraph {
  return {
    ...graph,
    edges: asArray<GraphEdge>(graph.edges).filter(e => !(e && typeof e.id === 'string' && edgeIds.has(e.id))),
  };
}

function combos<T>(items: T[], size: number): T[][] {
  if (size === 0) return [[]];
  if (size > items.length) return [];
  const out: T[][] = [];
  const walk = (start: number, acc: T[]) => {
    if (acc.length === size) { out.push([...acc]); return; }
    for (let i = start; i <= items.length - (size - acc.length); i += 1) {
      acc.push(items[i]);
      walk(i + 1, acc);
      acc.pop();
    }
  };
  walk(0, []);
  return out;
}

/** The slice-3 enumeration of one advisory (or an explicit finding list) over a graph response. */
export function deriveCutSets(
  graph: SecurityGraph,
  opts: { advisoryId?: string | null; findingIds?: string[] | null; maxSetSize?: number; maxSets?: number; maxEvaluations?: number },
): DeriveCutSetsResult {
  const fail = (inputError: string | null, limitError = false): DeriveCutSetsResult => ({ result: null, inputError, limitError });
  const maxSetSize = opts.maxSetSize ?? MAX_SET_SIZE;
  const maxSets = opts.maxSets ?? MAX_SETS;
  const maxEvaluations = opts.maxEvaluations ?? MAX_EVALUATIONS;
  const advisoryId = opts.advisoryId ?? null;
  const findingIds = opts.findingIds ?? null;
  if (maxSetSize < 1) return fail('max_set_size must be at least 1.');
  if (maxSets < 1) return fail('max_sets must be at least 1.');
  if (maxEvaluations < 1) return fail('max_evaluations must be at least 1.');
  if ((advisoryId === null) === (findingIds === null)) {
    return fail('cut_sets needs exactly one target: advisory_id or finding_ids.');
  }
  const correlation = deriveExposureFindings(graph);
  if (correlation.inputError) return fail(correlation.inputError);
  if (correlation.limitError) return fail(null, true);
  const findings = correlation.findings;
  let target: ExposureFinding[];
  if (advisoryId !== null) {
    target = findings.filter(f => f.advisory?.id === advisoryId);
  } else {
    const wanted = new Set(findingIds!);
    const knownIds = new Set(findings.map(f => f.id));
    const unknownIds = [...wanted].filter(id => !knownIds.has(id)).sort();
    if (unknownIds.length) return fail(`Unknown finding id(s): ${unknownIds.join(', ')}.`);
    target = findings.filter(f => wanted.has(f.id));
  }
  const targetIds = target.map(f => f.id).sort();
  const targetSet = new Set(targetIds);

  const records = new Map<string, GraphEdge>();
  for (const e of asArray<GraphEdge>(graph.edges)) {
    if (e && typeof e.id === 'string' && !records.has(e.id)) records.set(e.id, e);
  }
  // Candidates: the union of the target findings' chain edges, active
  // only. A chain edge with no id cannot be named or removed by id;
  // it is listed as uncuttable, never silently skipped.
  const edgeRoles = new Map<string, string>();
  const uncuttable: { role: string; relType: string | null; reason: string }[] = [];
  const candidates = new Set<string>();
  for (const finding of target) {
    finding.chainEdgeIds.forEach((edgeId, i) => {
      const role = CHAIN_ROLES[i] ?? 'affects';
      if (!edgeId) {
        uncuttable.push({
          role, relType: null,
          reason: 'This chain edge has no id; it cannot be named in a cut set or removed by id.',
        });
        return;
      }
      const record = records.get(edgeId);
      if (record && record.status === 'active') candidates.add(edgeId);
      if (!edgeRoles.has(edgeId)) edgeRoles.set(edgeId, role);
    });
  }
  const candidateList = [...candidates].sort();

  let note: string | null = null;
  if (!target.length) {
    note = advisoryId !== null
      ? 'No findings for this target; nothing to cut.'
      : 'No findings for the given ids; nothing to cut.';
  }

  // Size-ordered enumeration with superset pruning. Every re-run is
  // recorded (the finding ids it returns), so the minimality check
  // reads real re-run outcomes.
  let evaluations = 0;
  const evaluated = new Map<string, Set<string>>();
  const baselineIds = new Set(findings.map(f => f.id));
  const rerunIds = (ids: Set<string>): Set<string> | null => {
    const key = [...ids].sort().join(',');
    const cached = evaluated.get(key);
    if (cached) return cached;
    evaluations += 1;
    if (evaluations > maxEvaluations) return null;
    const rerun = deriveExposureFindings(graphWithoutEdges(graph, ids));
    if (rerun.inputError || rerun.limitError) return new Set();
    const result = new Set(rerun.findings.map(f => f.id));
    evaluated.set(key, result);
    return result;
  };
  const eliminates = (ids: Set<string>): boolean | null => {
    const result = rerunIds(ids);
    if (result === null) return null;
    return [...targetSet].every(id => !result.has(id));
  };
  const isMinimal = (ids: Set<string>): boolean | null => {
    const sorted = [...ids].sort();
    for (let size = 0; size < sorted.length; size += 1) {
      for (const combo of combos(sorted, size)) {
        const subset = new Set(combo);
        const result = eliminates(subset);
        if (result === null) return null;
        if (result) return false;
      }
    }
    return true;
  };

  const found: Set<string>[] = [];
  for (let size = 1; size <= maxSetSize; size += 1) {
    for (const combo of combos(candidateList, size)) {
      const comboSet = new Set(combo);
      if (found.some(known => [...known].every(id => comboSet.has(id)))) continue;
      const doesEliminate = eliminates(comboSet);
      if (doesEliminate === null) return fail(null, true);
      if (!doesEliminate) continue;
      const minimal = isMinimal(comboSet);
      if (minimal === null) return fail(null, true);
      if (!minimal) continue;
      found.push(comboSet);
      if (found.length > maxSets) {
        return fail(null, true);
      }
    }
  }

  const byId = new Map(findings.map(f => [f.id, f]));
  const resultSets: CutSet[] = [];
  for (const comboSet of found) {
    const edges: CutSetEdge[] = [...comboSet].sort().map(edgeId => {
      const record = records.get(edgeId)!;
      const provenance = record.provenance;
      return {
        edgeId,
        relType: record.type,
        role: edgeRoles.get(edgeId) ?? 'affects',
        evidenceId: provenance && typeof provenance.evidence_id === 'string' ? provenance.evidence_id : null,
      };
    });
    const eliminatedIds = [...baselineIds].filter(id => !evaluated.get([...comboSet].sort().join(','))!.has(id)).sort();
    const eliminated = eliminatedIds.map(id => byId.get(id)!).filter(Boolean);
    const descriptions = edges.map(e => describeCutEdge(records.get(e.edgeId)!, e.role));
    const findingDescriptions = eliminated.map(f => `${f.advisory?.id ?? ''} on ${f.affected?.id ?? ''} (${f.level})`);
    const meaning = `Removing ${descriptions.join('; ')} eliminates ${findingDescriptions.join('; ')}. ` +
      `Without ${descriptions[0]}, the chain cannot form. ` +
      'This describes which stored evidence the finding depends on; it is not a recommendation to delete, invalidate, or remove any edge.';
    resultSets.push({
      edges,
      findingIds: eliminatedIds,
      targetFindingIds: targetIds,
      findings: eliminated.map(shortFinding),
      meaning,
      attributionNote: cutAttributionNote(eliminated),
      verified: { eliminates: true, minimal: true, byRerun: true },
    });
  }
  if (!found.length && target.length) {
    note = `No cut set of size <= ${maxSetSize} eliminates these ${target.length} finding(s); a larger set may be needed.`;
  }

  return {
    result: {
      schemaVersion: SUPPORTED_SCHEMA_VERSION,
      scope: 'vulnerability_cut_sets',
      target: { advisoryId, findingIds: targetIds },
      findings: target.map(shortFinding),
      cutSets: resultSets,
      statement: CUT_SET_STATEMENT,
      attributionNote: cutAttributionNote(target),
      uncuttableChainEdges: uncuttable,
      note,
      evaluations,
    },
    inputError: null,
    limitError: false,
  };
}

/** Verify a proposed cut set by re-running the correlator (slice 3's `verify_cut_set`). */
export function verifyCutSet(
  graph: SecurityGraph,
  targetFindingIds: string[],
  edgeIds: string[],
): VerifyCutSetOutcome {
  const fail = (inputError: string): VerifyCutSetOutcome => ({ result: null, inputError });
  const targetIds = [...targetFindingIds];
  const cutIds = new Set(edgeIds);
  if (!targetIds.length) return fail('verify_cut_set needs at least one target finding id.');
  if (!cutIds.size) return fail('verify_cut_set needs at least one edge id.');
  const records = new Map<string, GraphEdge>();
  for (const e of asArray<GraphEdge>(graph.edges)) {
    if (e && typeof e.id === 'string' && !records.has(e.id)) records.set(e.id, e);
  }
  for (const edgeId of [...cutIds].sort()) {
    const record = records.get(edgeId);
    if (!record) return fail(`Edge '${edgeId}' is not a stored edge of this graph.`);
    if (record.status !== 'active') {
      return fail(`Edge '${edgeId}' is ${record.status}, not active; only active edges can be cut.`);
    }
  }
  const baseline = deriveExposureFindings(graph);
  if (baseline.inputError) return fail(baseline.inputError);
  if (baseline.limitError) return fail('Exposure correlation exceeded its bound.');
  const baselineIds = new Set(baseline.findings.map(f => f.id));
  const unknownIds = targetIds.filter(id => !baselineIds.has(id)).sort();
  if (unknownIds.length) return fail(`Unknown finding id(s): ${unknownIds.join(', ')}.`);

  let evaluations = 0;
  const rerunWithout = (ids: Set<string>): Set<string> => {
    evaluations += 1;
    const rerun = deriveExposureFindings(graphWithoutEdges(graph, ids));
    return new Set(rerun.findings.map(f => f.id));
  };
  const targetSet = new Set(targetIds);
  const rerun = rerunWithout(cutIds);
  const surviving = [...targetSet].filter(id => rerun.has(id)).sort();
  const eliminated = [...targetSet].filter(id => !rerun.has(id)).sort();
  const eliminates = surviving.length === 0;
  // Minimality, checked: every proper subset must fail to eliminate.
  const properSubsets: Set<string>[] = [];
  const sortedCut = [...cutIds].sort();
  for (let size = 0; size < sortedCut.length; size += 1) {
    for (const combo of combos(sortedCut, size)) properSubsets.push(new Set(combo));
  }
  let witness: string[] | null = null;
  for (const subset of properSubsets) {
    const ids = rerunWithout(subset);
    if ([...targetSet].every(id => !ids.has(id))) { witness = [...subset].sort(); break; }
  }
  return {
    result: {
      eliminates,
      minimal: eliminates && witness === null,
      eliminatedFindingIds: eliminated,
      survivingFindingIds: surviving,
      properSubsetsChecked: properSubsets.length,
      nonMinimalWitness: witness,
      evaluations,
    },
    inputError: null,
  };
}

/** Per-advisory cut-set rows for the Cut sets tab. */
export interface CutSetAdvisoryRow {
  /** Row key: the advisory id. */
  id: string;
  advisory: GraphNode;
  severity: string;
  fixedVersion: string | null;
  findingCount: number;
  setCount: number;
  evaluations: number;
  /** The advisory's per-advisory cut sets (or null when they could
   *  not be derived — the row still lists the advisory). */
  result: CutSetsResult | null;
}

export function cutSetAdvisoryRows(graph: SecurityGraph): CutSetAdvisoryRow[] {
  const nodes = asArray<GraphNode>(graph.nodes);
  const advisories = nodes.filter(n => n?.type === 'ADVISORY').sort((a, b) => a.id.localeCompare(b.id));
  return advisories.map(advisory => {
    const { result } = deriveCutSets(graph, { advisoryId: advisory.id });
    return {
      id: advisory.id,
      advisory,
      severity: severityOf(advisory),
      fixedVersion: typeof nodeAttr(advisory, 'fixed_version') === 'string' ? nodeAttr(advisory, 'fixed_version') as string : null,
      findingCount: result?.findings.length ?? 0,
      setCount: result?.cutSets.length ?? 0,
      evaluations: result?.evaluations ?? 0,
      result,
    };
  });
}

// --------------------- counterfactuals mirror (slice 5, counterfactuals.py)
//
// The Mac's LANDED version (Addendum 345), NOT the VM copy. The two
// differ (verified 2026-12-07 by diffing the Mac's
// backend/app/counterfactuals.py, 11,527 B, against the VM copy,
// 10,782 B): the landed version adds endpoint validation, an
// ALLOWED_TRIPLES check on hypothetical added edges, and a
// MAX_AFFECTED_ADVISORIES = 20 cap. Same envelope and caps
// otherwise. This mirror follows the landed version exactly —
// including its stricter validation order (the delta cap is enforced
// before the before-run) and its error messages — so the derivation
// harness compares against the Mac's module, not the VM copy.
//
// NOTE (D3(c)): v1 has no what-if view. The mirror is built and
// verified here because D2(a) is a mirror of all four P3 functions;
// the helpers are exported and verified field-by-field in the
// derivation harness, ready for the what-if increment. No UI in v1
// calls them, and no delta editor exists in v1.

/**
 * The allowed (source_type, rel_type, target_type) triples, copied
 * verbatim from the Mac's landed backend/app/relationships.py
 * (ALLOWED_TRIPLES, 22 triples). A hypothetical added edge whose
 * triple is not in this set is rejected, not assumed.
 */
export const ALLOWED_TRIPLES = new Set([
  'RESOURCE|CONTAINS|RESOURCE',
  'SBOM_SCAN|CONTAINS|COMPONENT',
  'RESOURCE|DEPENDS_ON|RESOURCE',
  'RESOURCE|ENCRYPTED_BY|RESOURCE',
  'RESOURCE|STORED_IN|RESOURCE',
  'RESOURCE|BACKS_UP|RESOURCE',
  'CONTRACT|PROTECTS|RESOURCE',
  'CONTRACT|RECOVERS_VIA|PRINCIPAL',
  'ANALYSIS|ASSESSES|CONTRACT',
  'INVENTORY|EVIDENCES|ANALYSIS',
  'INVENTORY|EVIDENCES|EVIDENCE_REVIEW',
  'ADVISORY|AFFECTS|COMPONENT',
  'RESOURCE|HAS_SCAN|SBOM_SCAN',
  'ANALYSIS|SUPERSEDES|ANALYSIS',
  'INVENTORY|SUPERSEDES|INVENTORY',
  'EVIDENCE_MONITOR|MONITORS|ANALYSIS',
  'EVIDENCE_MONITOR|MONITORS|DATA_SOURCE',
  'EVIDENCE_MONITOR|MONITORS|EVIDENCE_SOURCE',
  'RESOURCE|COLLECTED_FROM|DATA_SOURCE',
  'SERVICE_IDENTITY|COLLECTED_FROM|DATA_SOURCE',
  'COLLECTION_RUN|COLLECTED_FROM|DATA_SOURCE',
  'INVENTORY|DERIVED_FROM|COLLECTION_RUN',
]);

export const MAX_DELTA_EDGES = 500;
export const MAX_AFFECTED_ADVISORIES = 20;

const COUNTERFACTUAL_ASSUMPTION =
  'This result is a counterfactual: the delta was applied to an in-memory copy of the graph only. ' +
  'Nothing in the store changed, and this is not saved evidence.';

const ASSUMPTIONS_ENVELOPE = [
  'The component version recorded in the scan is the version present in the scanned resource (for a release-level finding, in the attributed release artifact).',
  'Exposure means presence in the scanned resource or the attributed release, not reachability or exploitability of the vulnerability in any running workload.',
  'No workload is named: no stored edge links a release to a workload.',
  'A finding is a detected exposure over stored evidence, not an observed compromise and not a verified modeled attack path.',
];

/** The plain (release-wording) modeled statement, as the counterfactual envelope carries it. */
export const COUNTERFACTUAL_STATEMENT =
  'Detected exposure over stored evidence — not an observed compromise and not a verified modeled attack path. ' +
  'The vulnerable component version is present in the scanned release artifact; this finding does not state that the vulnerability was reached, exploited, or that any workload is compromised.';

export interface HypotheticalEdge {
  id: string;
  type: string;
  source: { type: string; id: string };
  target: { type: string; id: string };
  status: string;
  freshness: string;
  provenance: { classification: string; producer: string; evidence_id: string };
}

export interface CounterfactualPayload {
  findings: (ExposureFinding & { counterfactual: true })[];
  cutSets: Record<string, CutSetsResult | null>;
  blastRadius: Record<string, BlastRadius | null>;
}

export interface Counterfactual {
  schemaVersion: number; scope: string; counterfactual: true;
  delta: { removeEdgeIds: string[]; addEdges: HypotheticalEdge[]; producers: string[] };
  before: CounterfactualPayload;
  after: CounterfactualPayload;
  changed: boolean;
  note: string | null;
  statement: string;
  assumptions: string[];
  coverage: { advisories: string[]; findingsBefore: number; findingsAfter: number };
}

export interface DeriveCounterfactualResult {
  result: Counterfactual | null;
  /** An invalid delta or graph (mirroring ExposureError) — never throws. */
  inputError: string | null;
  /** A cap was exceeded (mirroring CounterfactualLimitError); result is null, never partial. */
  limitError: boolean;
}

/** Python's repr for a value, as the P3 error messages use it
 *  ({value!r}): a string is single-quoted, None is the word None. */
function pyRepr(value: unknown): string {
  if (typeof value === 'string') return `'${value.replace(/'/g, "\\'")}'`;
  if (value === null || value === undefined) return 'None';
  return String(value);
}

/** Lexicographic comparison of two string lists, as Python's sorted()
 *  orders lists element-wise. */
function compareStringLists(a: string[], b: string[]): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i += 1) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return a.length - b.length;
}

function storedEdgeIds(graph: SecurityGraph): Set<string> {
  const ids = new Set<string>();
  for (const e of asArray<GraphEdge>(graph.edges)) {
    if (e && typeof e.id === 'string') ids.add(e.id);
  }
  return ids;
}

/**
 * Validate and normalize one hypothetical added edge, following the
 * Mac's landed `_normalize_added_edge` exactly: the edge must name
 * endpoints present in the graph, its triple must be allowed, it
 * must carry provenance `assumption` with a named producer, status
 * must be active, freshness fresh or stale. The normalized edge is
 * built from the validated fields only — extra input fields are
 * dropped, and evidence_id is always "hypothetical".
 */
function normalizeAddedEdge(
  edge: unknown,
  storedIds: Set<string>,
  nodes: Set<string>,
): { edge: HypotheticalEdge | null; error: string | null } {
  const fail = (error: string) => ({ edge: null as HypotheticalEdge | null, error });
  if (!edge || typeof edge !== 'object' || Array.isArray(edge)) return fail('An added edge must be an edge object.');
  const e = edge as Record<string, unknown>;
  const edgeId = e.id;
  if (typeof edgeId !== 'string' || !(edgeId.length >= 1 && edgeId.length <= 128)) {
    return fail('An added edge needs a non-empty string id.');
  }
  if (storedIds.has(edgeId)) {
    return fail(`Added edge '${edgeId}' is already stored; a hypothetical edge must not shadow a stored edge.`);
  }
  if (typeof e.type !== 'string' || !e.type) {
    return fail(`Added edge '${edgeId}' needs a relationship type.`);
  }
  const endpoints: Record<string, { type: string; id: string }> = {};
  for (const side of ['source', 'target'] as const) {
    const node = e[side];
    if (!node || typeof node !== 'object' || Array.isArray(node)) {
      return fail(`Added edge '${edgeId}' needs a ${side} with a type and an id.`);
    }
    const n = node as Record<string, unknown>;
    if (typeof n.type !== 'string' || typeof n.id !== 'string' || !n.id) {
      return fail(`Added edge '${edgeId}' needs a ${side} with a type and an id.`);
    }
    if (!nodes.has(nodeKey(n.type, n.id))) {
      return fail('A hypothetical edge endpoint is absent from the graph.');
    }
    endpoints[side] = { type: n.type, id: n.id };
  }
  const triple = `${endpoints.source.type}|${e.type}|${endpoints.target.type}`;
  if (!ALLOWED_TRIPLES.has(triple)) {
    return fail('The hypothetical relationship is unsupported.');
  }
  const provenance = e.provenance;
  if (!provenance || typeof provenance !== 'object' || Array.isArray(provenance)) {
    return fail(`Added edge '${edgeId}' carries no provenance; a hypothetical edge is rejected, not assumed.`);
  }
  const p = provenance as Record<string, unknown>;
  if (p.classification !== 'assumption') {
    return fail(`Added edge '${edgeId}' must carry provenance 'assumption', not ${pyRepr(p.classification)}.`);
  }
  const producer = p.producer;
  if (typeof producer !== 'string' || !(producer.length >= 1 && producer.length <= 128)) {
    return fail(`Added edge '${edgeId}' needs a named producer for the hypothetical.`);
  }
  const status = e.status === undefined ? 'active' : e.status;
  if (status !== 'active') {
    return fail(`Added edge '${edgeId}' must be active; a superseded hypothetical edge would be inert.`);
  }
  const freshness = e.freshness === undefined ? 'fresh' : e.freshness;
  if (freshness !== 'fresh' && freshness !== 'stale') {
    return fail(`Added edge '${edgeId}' has freshness ${pyRepr(freshness)}; expected 'fresh' or 'stale'.`);
  }
  return {
    edge: {
      id: edgeId, type: e.type as string,
      source: endpoints.source, target: endpoints.target,
      status: 'active', freshness: freshness as string,
      provenance: { classification: 'assumption', producer: producer as string, evidence_id: 'hypothetical' },
    },
    error: null,
  };
}

function stamped(findings: ExposureFinding[]): (ExposureFinding & { counterfactual: true })[] {
  return findings.map(f => ({ ...f, counterfactual: true as const }));
}

function exposureSignature(payload: CounterfactualPayload): {
  findings: string[]; cutSets: Record<string, string[][]>; blastRadius: Record<string, Record<string, string[]>>;
} {
  const cutSets: Record<string, string[][]> = {};
  for (const advisoryId of Object.keys(payload.cutSets).sort()) {
    const result = payload.cutSets[advisoryId];
    cutSets[advisoryId] = result
      ? [...result.cutSets.map(s => [...s.edges.map(e => e.edgeId)].sort())].sort(compareStringLists)
      : [];
  }
  const blastRadius: Record<string, Record<string, string[]>> = {};
  for (const advisoryId of Object.keys(payload.blastRadius).sort()) {
    const radius = payload.blastRadius[advisoryId];
    const buckets: Record<string, string[]> = {};
    if (radius) {
      for (const bucket of RADIUS_BUCKETS) {
        buckets[bucket] = [...radius.affected[bucket]].map(m => m.id);
      }
    }
    blastRadius[advisoryId] = buckets;
  }
  return {
    findings: payload.findings.map(f => f.id).sort(),
    cutSets,
    blastRadius,
  };
}

function signatureEqual(a: ReturnType<typeof exposureSignature>, b: ReturnType<typeof exposureSignature>): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

/**
 * The exposure before and after a hypothetical delta, following the
 * Mac's landed `counterfactual()` exactly: the delta applies to an
 * in-memory copy only (the input is never mutated), the before/after
 * payloads carry stamped findings plus per-advisory cut sets and
 * radii, and the 20-advisory cap fails closed. The validation order
 * is the landed module's: the delta cap first, then the before run,
 * then the stored-edge check, then the added-edge normalization.
 */
export function deriveCounterfactual(
  graph: SecurityGraph,
  removeEdgeIds: unknown,
  addEdges: unknown,
  maxDeltaEdges = MAX_DELTA_EDGES,
): DeriveCounterfactualResult {
  const fail = (inputError: string | null, limitError = false): DeriveCounterfactualResult => ({ result: null, inputError, limitError });
  if (maxDeltaEdges < 1) return fail('max_delta_edges must be at least 1.');
  if (typeof removeEdgeIds === 'string' || !(removeEdgeIds as unknown[] | null)?.[Symbol.iterator]) {
    return fail('remove_edge_ids must be a list of stored edge ids.');
  }
  if (typeof addEdges === 'string' || !(addEdges as unknown[] | null)?.[Symbol.iterator]) {
    return fail('add_edges must be a list of edge objects.');
  }
  const removeList = Array.isArray(removeEdgeIds) ? removeEdgeIds : [...(removeEdgeIds as Iterable<unknown>)];
  const addList = Array.isArray(addEdges) ? addEdges : [...(addEdges as Iterable<unknown>)];
  // The landed module caps via islice before any validation: the
  // first max_delta_edges + 1 removals, then the first
  // max_delta_edges + 1 - len(removals) additions.
  const removals = removeList.slice(0, maxDeltaEdges + 1);
  const additions = addList.slice(0, Math.max(0, maxDeltaEdges + 1 - removals.length));
  if (removals.length + additions.length > maxDeltaEdges) {
    return fail(null, true);
  }
  if (removals.some(id => typeof id !== 'string' || !id)) {
    return fail('remove_edge_ids must be non-empty strings.');
  }

  const before = deriveExposureFindings(graph);
  if (before.inputError) return fail(before.inputError);
  if (before.limitError) return fail(null, true);
  const storedIds = storedEdgeIds(graph);
  const removalSet = new Set(removals as string[]);
  const removeIds = [...removalSet].sort();
  if ([...removalSet].some(id => !storedIds.has(id))) {
    return fail('A removed edge is not stored in this graph.');
  }
  const nodes = new Set<string>();
  for (const n of asArray<GraphNode>(graph.nodes)) {
    if (n && typeof n.type === 'string' && typeof n.id === 'string') nodes.add(nodeKey(n.type, n.id));
  }
  const normalizedAdd: HypotheticalEdge[] = [];
  for (const edge of additions) {
    const { edge: normalized, error } = normalizeAddedEdge(edge, storedIds, nodes);
    if (error) return fail(error);
    normalizedAdd.push(normalized!);
  }
  const addedIds = normalizedAdd.map(e => e.id);
  if (new Set(addedIds).size !== addedIds.length) return fail('add_edges repeats an edge id.');
  if (addedIds.some(id => removalSet.has(id))) return fail('The delta both removes and adds the same edge id.');
  normalizedAdd.sort((a, b) => a.id.localeCompare(b.id));
  const producers = [...new Set(normalizedAdd.map(e => e.provenance.producer))].sort();

  // The delta applies to an in-memory copy only; the input is never
  // mutated and nothing is written to the store.
  const modified: SecurityGraph = {
    ...graph,
    edges: [
      ...asArray<GraphEdge>(graph.edges).filter(e => !(e && typeof e.id === 'string' && removalSet.has(e.id))),
      ...normalizedAdd.map(e => ({
        id: e.id, type: e.type, source: e.source, target: e.target,
        status: e.status, freshness: e.freshness, provenance: e.provenance,
      })),
    ],
  };
  const after = deriveExposureFindings(modified);
  if (after.inputError) return fail(after.inputError);
  if (after.limitError) return fail(null, true);

  const advisories = [...new Set([
    ...before.findings.map(f => f.advisory?.id ?? ''),
    ...after.findings.map(f => f.advisory?.id ?? ''),
  ])].filter(Boolean).sort();
  if (advisories.length > MAX_AFFECTED_ADVISORIES) {
    return fail(null, true);
  }
  const beforeCutSets: Record<string, CutSetsResult | null> = {};
  const afterCutSets: Record<string, CutSetsResult | null> = {};
  const beforeRadius: Record<string, BlastRadius | null> = {};
  const afterRadius: Record<string, BlastRadius | null> = {};
  for (const advisoryId of advisories) {
    const bc = deriveCutSets(graph, { advisoryId });
    if (bc.inputError) return fail(bc.inputError);
    if (bc.limitError) return fail(null, true);
    beforeCutSets[advisoryId] = bc.result;
    const ac = deriveCutSets(modified, { advisoryId });
    if (ac.inputError) return fail(ac.inputError);
    if (ac.limitError) return fail(null, true);
    afterCutSets[advisoryId] = ac.result;
    const br = deriveBlastRadius(graph, advisoryId);
    if (br.inputError) return fail(br.inputError);
    if (br.limitError) return fail(null, true);
    beforeRadius[advisoryId] = br.radius;
    const ar = deriveBlastRadius(modified, advisoryId);
    if (ar.inputError) return fail(ar.inputError);
    if (ar.limitError) return fail(null, true);
    afterRadius[advisoryId] = ar.radius;
  }

  const beforePayload: CounterfactualPayload = {
    findings: stamped(before.findings),
    cutSets: beforeCutSets,
    blastRadius: beforeRadius,
  };
  const afterPayload: CounterfactualPayload = {
    findings: stamped(after.findings),
    cutSets: afterCutSets,
    blastRadius: afterRadius,
  };
  const changed = !signatureEqual(exposureSignature(beforePayload), exposureSignature(afterPayload));
  const note = changed ? null : 'The delta changes nothing: the before and after exposure are identical.';

  return {
    result: {
      schemaVersion: SUPPORTED_SCHEMA_VERSION,
      scope: 'vulnerability_counterfactual',
      counterfactual: true,
      delta: { removeEdgeIds: removeIds, addEdges: normalizedAdd, producers },
      before: beforePayload,
      after: afterPayload,
      changed,
      note,
      statement: COUNTERFACTUAL_STATEMENT,
      assumptions: [...ASSUMPTIONS_ENVELOPE, COUNTERFACTUAL_ASSUMPTION],
      coverage: {
        advisories,
        findingsBefore: beforePayload.findings.length,
        findingsAfter: afterPayload.findings.length,
      },
    },
    inputError: null,
    limitError: false,
  };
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

/** The chain subgraph for DependencyGraph: the selected finding's
 *  chain nodes and stored edges only — advisory, component, scan,
 *  scanned resource, affected release (plus the followed hop's
 *  intermediate resource) and the protecting contract where the
 *  Exposure page shows it. It draws no edge the finding does not
 *  cite, and it draws no edge between two findings' chains. It is a
 *  picture of one finding's evidence, not a map of paths. Node tone:
 *  advisory by severity, release warn when no contract protects it
 *  in this radius and good when one does, scanned resource warn
 *  (exposed), contract good. */
export function chainSubgraph(graph: SecurityGraph, finding: ExposureFinding | null): { nodes: DsGraphNode[]; edges: DsGraphEdge[] } {
  const nodes = asArray<GraphNode>(graph.nodes);
  const edges = asArray<GraphEdge>(graph.edges);
  const byKey = new Map<string, GraphNode>();
  for (const n of nodes) {
    if (typeof n?.type === 'string' && typeof n?.id === 'string') byKey.set(nodeKey(n.type, n.id), n);
  }
  if (!finding) return { nodes: [], edges: [] };
  const keepNodes = new Set<string>();
  if (finding.advisory) keepNodes.add(nodeKey('ADVISORY', finding.advisory.id));
  if (finding.component) keepNodes.add(nodeKey('COMPONENT', finding.component.id));
  if (finding.scan) keepNodes.add(nodeKey('SBOM_SCAN', finding.scan.id));
  if (finding.scannedResource) keepNodes.add(nodeKey('RESOURCE', finding.scannedResource.id));
  if (finding.affected) keepNodes.add(nodeKey('RESOURCE', finding.affected.id));
  if (finding.followedHop?.intermediate) keepNodes.add(nodeKey('RESOURCE', finding.followedHop.intermediate.id));
  for (const contract of finding.protectingContracts) keepNodes.add(nodeKey('CONTRACT', contract.id));
  const keepEdges = new Set<string>();
  for (const edgeId of finding.chainEdgeIds) {
    if (edgeId) keepEdges.add(edgeId);
  }
  // The protecting contract's PROTECTS edge to the scanned resource
  // is shown where the Exposure page shows it — it is deployment
  // context, not a chain edge, and it is labelled as such.
  const byId = new Map<string, GraphEdge>();
  for (const e of edges) {
    if (e && typeof e.id === 'string' && !byId.has(e.id)) byId.set(e.id, e);
  }
  for (const contract of finding.protectingContracts) {
    for (const e of edges) {
      if (e && e.type === 'PROTECTS' && e.source?.type === 'CONTRACT' && e.source.id === contract.id
          && e.target?.type === 'RESOURCE' && finding.scannedResource && e.target.id === finding.scannedResource.id
          && e.status === 'active') {
        keepEdges.add(e.id);
      }
    }
  }
  const protectedReleases = new Set<string>();
  for (const contract of finding.protectingContracts) {
    if (finding.affected) {
      for (const e of edges) {
        if (e && e.type === 'PROTECTS' && e.source?.type === 'CONTRACT' && e.source.id === contract.id
            && e.target?.type === 'RESOURCE' && e.target.id === finding.affected.id && e.status === 'active') {
          protectedReleases.add(nodeKey('RESOURCE', finding.affected.id));
        }
      }
    }
  }
  const dsNodes: DsGraphNode[] = [...keepNodes]
    .map(k => byKey.get(k))
    .filter((n): n is GraphNode => n !== undefined)
    .map(n => {
      const k = nodeKey(n.type, n.id);
      let tone: DsGraphNode['tone'] = 'neutral';
      if (n.type === 'ADVISORY') {
        const sev = severityOf(n);
        tone = sev === 'critical' || sev === 'high' ? 'bad' : sev === 'medium' ? 'warn' : 'neutral';
      } else if (n.type === 'RESOURCE') {
        tone = protectedReleases.has(k) ? 'good' : 'warn';
      } else if (n.type === 'CONTRACT') {
        tone = 'good';
      }
      return {
        id: n.id, label: safeText(n.label, n.id), kind: safeLabel(n.kind ?? n.type),
        tone, detail: n.type === 'ADVISORY'
          ? `Severity ${severityOf(n)}${nodeAttr(n, 'fixed_version') ? ` · fixed in ${nodeAttr(n, 'fixed_version')}` : ''}`
          : n.type === 'RESOURCE' && n.kind === 'release_artifact'
          ? protectedReleases.has(k) ? 'Protected by a contract in this radius' : 'No protecting contract in this radius'
          : n.type === 'RESOURCE'
          ? 'Scanned resource — the scan ran here'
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
const LEVEL_OPTIONS = ['release', 'instance'];
const RADIUS_BUCKET_LABELS: { key: RadiusBucket; label: string }[] = [
  { key: 'components', label: 'Components' },
  { key: 'scans', label: 'SBOM scans' },
  { key: 'releases', label: 'Releases' },
  { key: 'workloads', label: 'Workloads' },
  { key: 'contracts', label: 'Contracts' },
  { key: 'analyses', label: 'Assessments' },
];

/** Cut sets that eliminate one finding — the per-finding filter over
 *  the advisory's per-advisory enumeration (D4(a) primary grouping;
 *  the inspector may offer per-finding as a filter). */
export function cutSetsForFinding(result: CutSetsResult | null, findingId: string): CutSet[] {
  if (!result) return [];
  return result.cutSets.filter(s => s.findingIds.includes(findingId));
}

export default function ExposureChains({ id, notify }: {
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
  const [levelFilter, setLevelFilter] = useState('');
  const [selectedFindingId, setSelectedFindingId] = useState('');
  const [selectedCutAdvisoryId, setSelectedCutAdvisoryId] = useState('');
  const [selectedRadiusAdvisoryId, setSelectedRadiusAdvisoryId] = useState('');
  const [selectedGraphNodeId, setSelectedGraphNodeId] = useState<string | null>(null);
  // Cut sets and radii are computed LAZILY, one advisory at a time, on
  // selection — never eagerly for every advisory on graph load. The
  // D2 measurement (derivation harness, 2,000-node / 4,000-edge
  // synthetic graph) is why: one advisory's enumeration is ~3.2 s
  // (under the 5 s gate), but enumerating all 100 advisories eagerly
  // took 369 s and froze the page. The correlator runs once per load;
  // the expensive per-advisory work runs only when the user asks for
  // that advisory, with a loading state while it runs. The caches
  // reset when the graph changes.
  const [cutCache, setCutCache] = useState<Record<string, DeriveCutSetsResult>>({});
  const [cutComputing, setCutComputing] = useState<string | null>(null);
  const [radiusCache, setRadiusCache] = useState<Record<string, BlastRadiusResult>>({});
  const [radiusComputing, setRadiusComputing] = useState<string | null>(null);
  // In-flight advisories, in refs — not state. The effects below must
  // not depend on the computing state: setting it re-runs the effect,
  // and a cleanup that cleared the pending timer on re-run cancelled
  // the computation before it fired (the inspector then stayed on its
  // loading state forever). The ref is the guard against
  // double-scheduling; the graph-identity check drops stale results.
  const cutInFlight = useRef(new Set<string>());
  const radiusInFlight = useRef(new Set<string>());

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
  // Silent 5 s visible-tab refresh, the same interval App.tsx uses for
  // the overview — the graph is a live projection, so a stale view is a
  // wrong view. A silent refetch never unmounts the table or the
  // inspector; on failure the last good graph stays on screen.
  useEffect(() => {
    const refresh = () => { if (document.visibilityState === 'visible' && selectedId) void loadGraph(selectedId); };
    const timer = window.setInterval(refresh, 5000);
    window.addEventListener('focus', refresh);
    return () => { window.clearInterval(timer); window.removeEventListener('focus', refresh); };
  }, [selectedId, loadGraph]);

  // The caches belong to one graph. A new graph (or a refresh) drops
  // them, and any in-flight computation for the old graph is abandoned
  // by the effect below (it checks the graph is still current).
  useEffect(() => {
    setCutCache({});
    setRadiusCache({});
    setCutComputing(null);
    setRadiusComputing(null);
  }, [graph]);
  const correlation = useMemo<ExposureCorrelation | null>(() => graph ? deriveExposureFindings(graph) : null, [graph]);
  const findings = useMemo<ExposureFinding[]>(() => correlation?.findings ?? [], [correlation]);
  // Advisory summaries are cheap: they come from the one correlator
  // run and the graph's advisory nodes. No enumeration happens here.
  const advisorySummaries = useMemo(() => {
    if (!graph) return [] as { advisory: GraphNode; severity: string; fixedVersion: string | null; findingCount: number }[];
    const counts = new Map<string, number>();
    for (const f of findings) {
      const id = f.advisory?.id ?? '';
      if (id) counts.set(id, (counts.get(id) ?? 0) + 1);
    }
    return asArray<GraphNode>(graph.nodes)
      .filter(n => n?.type === 'ADVISORY')
      .sort((a, b) => a.id.localeCompare(b.id))
      .map(advisory => ({
        advisory,
        severity: severityOf(advisory),
        fixedVersion: typeof nodeAttr(advisory, 'fixed_version') === 'string' ? nodeAttr(advisory, 'fixed_version') as string : null,
        findingCount: counts.get(advisory.id) ?? 0,
      }));
  }, [graph, findings]);
  // Rows are built from the summaries plus whatever has been computed
  // so far. An uncomputed advisory has result/radius null and its
  // counts at 0 — the table renders those as "not yet computed", never
  // as a zero. The eager functions cutSetAdvisoryRows /
  // radiusAdvisoryRows are still exported and derivation-verified;
  // the page no longer calls them on load.
  const cutRows = useMemo<CutSetAdvisoryRow[]>(() => advisorySummaries.map(su => {
    const cached = cutCache[su.advisory.id];
    return {
      id: su.advisory.id,
      advisory: su.advisory,
      severity: su.severity,
      fixedVersion: su.fixedVersion,
      findingCount: su.findingCount,
      setCount: cached?.result?.cutSets.length ?? 0,
      evaluations: cached?.result?.evaluations ?? 0,
      result: cached?.result ?? null,
    };
  }), [advisorySummaries, cutCache]);
  const radiusRows = useMemo<RadiusAdvisoryRow[]>(() => advisorySummaries.map(su => {
    const cached = radiusCache[su.advisory.id];
    const counts = cached?.radius?.coverage.members ?? { components: 0, scans: 0, releases: 0, workloads: 0, contracts: 0, analyses: 0 };
    return {
      id: su.advisory.id,
      advisory: su.advisory,
      severity: su.severity,
      fixedVersion: su.fixedVersion,
      releaseCount: counts.releases,
      workloadCount: counts.workloads,
      contractCount: counts.contracts,
      analysisCount: counts.analyses,
      memberCount: cached?.radius ? RADIUS_BUCKETS.reduce((n, b) => n + counts[b], 0) : 0,
      freshness: cached?.radius?.advisoryFreshness ?? 'unknown',
      unknownCount: cached?.radius?.unknown.length ?? 0,
      radius: cached?.radius ?? null,
    };
  }), [advisorySummaries, radiusCache]);
  const staleCount = useMemo(() => graph ? staleEdgeCount(graph) : 0, [graph]);
  const releaseCount = correlation?.coverage.releaseFindings ?? 0;
  const instanceCount = correlation?.coverage.instanceFindings ?? 0;
  // Totals cover only the advisories computed so far — the labels say
  // so. A total over uncomputed advisories would be a guess.
  const computedCutAdvisories = Object.keys(cutCache).length;
  const computedRadiusAdvisories = Object.keys(radiusCache).length;
  const totalCutSets = cutRows.reduce((sum, r) => sum + r.setCount, 0);
  const totalRadiusMembers = radiusRows.reduce((sum, r) => sum + r.memberCount, 0);
  const totalEvaluations = cutRows.reduce((sum, r) => sum + r.evaluations, 0);

  const filteredFindings = useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings.filter(f => {
      if (severityFilter && f.severity !== severityFilter) return false;
      if (freshnessFilter && f.freshness !== freshnessFilter) return false;
      if (levelFilter && f.level !== levelFilter) return false;
      if (q) {
        const hay = [f.advisory?.id ?? '', f.component?.id ?? '', f.affected?.id ?? '', f.scannedResource?.id ?? ''].filter(Boolean).join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, search, severityFilter, freshnessFilter, levelFilter]);

  const selectedFinding = useMemo(
    () => filteredFindings.find(f => f.id === selectedFindingId) ?? findings.find(f => f.id === selectedFindingId) ?? null,
    [filteredFindings, findings, selectedFindingId],
  );
  const selectedCutRow = useMemo(
    () => cutRows.find(r => r.advisory.id === selectedCutAdvisoryId) ?? null,
    [cutRows, selectedCutAdvisoryId],
  );
  const selectedRadiusRow = useMemo(
    () => radiusRows.find(r => r.advisory.id === selectedRadiusAdvisoryId) ?? null,
    [radiusRows, selectedRadiusAdvisoryId],
  );
  const chainGraph = useMemo(
    () => graph ? chainSubgraph(graph, selectedFinding) : { nodes: [] as DsGraphNode[], edges: [] as DsGraphEdge[] },
    [graph, selectedFinding],
  );
  // The finding inspector's cut sets come from its own advisory's
  // per-advisory enumeration, even when the Cut sets tab has no
  // selection yet.
  const findingAdvisoryCutRow = useMemo(
    () => selectedFinding ? cutRows.find(r => r.advisory.id === (selectedFinding.advisory?.id ?? '')) ?? null : null,
    [selectedFinding, cutRows],
  );
  const findingCutSetsAll = useMemo(
    () => selectedFinding && findingAdvisoryCutRow?.result ? cutSetsForFinding(findingAdvisoryCutRow.result, selectedFinding.id) : [],
    [selectedFinding, findingAdvisoryCutRow],
  );
  // On-demand enumeration. The advisories that need computing are
  // the selected cut-set advisory, the selected radius advisory, and
  // the selected finding's advisory (the finding inspector shows that
  // finding's cut sets). Each runs once per graph, then sits in the
  // cache. The setTimeout lets the loading state paint before the
  // synchronous enumeration blocks the thread; the graph-identity
  // check drops a result that arrives after a refresh. The effects
  // deliberately do NOT depend on the computing state and return no
  // cleanup that clears timers: setting the computing state re-runs
  // the effect, and a cleanup would cancel the pending timer before
  // it fired.
  useEffect(() => {
    if (!graph) return;
    const wanted = new Set<string>();
    if (selectedCutAdvisoryId) wanted.add(selectedCutAdvisoryId);
    if (selectedRadiusAdvisoryId) wanted.add(selectedRadiusAdvisoryId);
    if (selectedFinding?.advisory?.id) wanted.add(selectedFinding.advisory.id);
    const current = graph;
    for (const advisoryId of wanted) {
      if (cutCache[advisoryId] || cutInFlight.current.has(advisoryId)) continue;
      cutInFlight.current.add(advisoryId);
      setCutComputing(advisoryId);
      window.setTimeout(() => {
        cutInFlight.current.delete(advisoryId);
        if (graph !== current) return;
        const outcome = deriveCutSets(current, { advisoryId });
        setCutCache(prev => ({ ...prev, [advisoryId]: outcome }));
        setCutComputing(prev => (prev === advisoryId ? null : prev));
      }, 50);
    }
    return undefined;
  }, [graph, selectedCutAdvisoryId, selectedRadiusAdvisoryId, selectedFinding, cutCache]);
  useEffect(() => {
    if (!graph) return;
    const wanted = new Set<string>();
    if (selectedCutAdvisoryId) wanted.add(selectedCutAdvisoryId);
    if (selectedRadiusAdvisoryId) wanted.add(selectedRadiusAdvisoryId);
    if (selectedFinding?.advisory?.id) wanted.add(selectedFinding.advisory.id);
    const current = graph;
    for (const advisoryId of wanted) {
      if (radiusCache[advisoryId] || radiusInFlight.current.has(advisoryId)) continue;
      radiusInFlight.current.add(advisoryId);
      setRadiusComputing(advisoryId);
      window.setTimeout(() => {
        radiusInFlight.current.delete(advisoryId);
        if (graph !== current) return;
        const outcome = deriveBlastRadius(current, advisoryId);
        setRadiusCache(prev => ({ ...prev, [advisoryId]: outcome }));
        setRadiusComputing(prev => (prev === advisoryId ? null : prev));
      }, 50);
    }
    return undefined;
  }, [graph, selectedCutAdvisoryId, selectedRadiusAdvisoryId, selectedFinding, radiusCache]);
  function selectFinding(f: ExposureFinding | null) {
    setSelectedFindingId(f?.id ?? '');
    setSelectedGraphNodeId(f?.advisory?.id ?? null);
    if (f?.advisory?.id) {
      setSelectedCutAdvisoryId(f.advisory.id);
      setSelectedRadiusAdvisoryId(f.advisory.id);
    }
  }
  function selectCutRow(row: CutSetAdvisoryRow | null) {
    setSelectedCutAdvisoryId(row?.advisory.id ?? '');
    if (row?.advisory.id) setSelectedRadiusAdvisoryId(row.advisory.id);
  }
  function selectRadiusRow(row: RadiusAdvisoryRow | null) {
    setSelectedRadiusAdvisoryId(row?.advisory.id ?? '');
    if (row?.advisory.id) setSelectedCutAdvisoryId(row.advisory.id);
  }
  function selectGraphNode(node: DsGraphNode) {
    setSelectedGraphNodeId(node.id);
    const owner = findings.find(f =>
      f.advisory?.id === node.id
      || f.component?.id === node.id
      || f.scan?.id === node.id
      || f.scannedResource?.id === node.id
      || f.affected?.id === node.id
      || f.protectingContracts.some(c => c.id === node.id));
    if (owner) selectFinding(owner);
  }
  function clearFilters() {
    setSearch(''); setSeverityFilter(''); setFreshnessFilter(''); setLevelFilter('');
  }
  const selectedInventory = inventories.find(s => s.id === selectedId);
  const hasFilters = Boolean(search || severityFilter || freshnessFilter || levelFilter);

  if (invLoading) return <div className="page-loading"><Spinner text="Loading inventories" /></div>;
  if (invError && !inventories.length) return <><PageHeading title="Exposure Chains" /><ErrorState message={invError} onRetry={() => void loadInventories()} /></>;
  if (!inventories.length) return <><PageHeading title="Exposure Chains" description="For each vulnerability actually exposed here, what stored evidence the exposure rests on, what stored edge would break it, and what is in its blast radius." /><EmptyState title="No inventory to assess" description="Import or collect an inventory first; exposure chains are derived from a saved inventory's security graph." icon={<ShieldAlert size={26} />} /></>;

  return <>
    <PageHeading
      title="Exposure Chains"
      description="Detected exposure over stored evidence — not an observed compromise and not a verified modeled attack path. For each vulnerability actually exposed in this inventory, the stored chain it rests on, the stored edges whose removal would break it, and its blast radius. Nothing here states that a vulnerability was reached, exploited, or that any workload is compromised."
      action={<>
        <select aria-label="Inventory snapshot" value={selectedId} onChange={e => { setSelectedId(e.target.value); setSelectedFindingId(''); setSelectedCutAdvisoryId(''); setSelectedRadiusAdvisoryId(''); setSelectedGraphNodeId(null); }} style={{ width: 'auto', minWidth: 240 }}>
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
      <ErrorBanner message={`Exposure correlation exceeded the ${MAX_FINDINGS}-finding bound; nothing is shown rather than a partial result. Narrow the inventory or contact the P3 owner.`} />
    )}
    {graphLoading && !graph ? <div className="page-loading"><Spinner text="Loading security graph" /></div> : !graph ? <EmptyState title="No security graph for this inventory" description="The graph could not be loaded. Try another inventory, or refresh." icon={<ShieldAlert size={26} />} action={<button className="button" onClick={() => setGraphVersion(v => v + 1)}>Refresh graph</button>} /> : <>
      <div className="metrics compact-metrics">
        <button className="metric" onClick={() => setTab('findings')} title="Show findings"><span>Findings</span><strong>{findings.length.toLocaleString()}</strong><p>{releaseCount.toLocaleString()} release · {instanceCount.toLocaleString()} instance</p></button>
        <button className="metric" onClick={() => setTab('cut-sets')} title="Show cut sets"><span>Cut sets</span><strong>{totalCutSets.toLocaleString()}</strong><p>computed for {computedCutAdvisories} of {advisorySummaries.length} advisories · {totalEvaluations.toLocaleString()} correlator re-runs</p></button>
        <button className="metric" onClick={() => setTab('radii')} title="Show blast radii"><span>Radius members</span><strong>{totalRadiusMembers.toLocaleString()}</strong><p>computed for {computedRadiusAdvisories} of {advisorySummaries.length} advisories — select an advisory to compute its radius</p></button>
        <button className="metric" onClick={() => { setFreshnessFilter('stale'); setTab('findings'); }} title="Show findings whose evidence includes a stale edge"><span>Stale edges</span><strong>{staleCount.toLocaleString()}</strong><p>{staleCount === 1 ? 'edge is stale — not clean' : 'edges are stale — not clean'}</p></button>
      </div>
      <p className="muted small">
        Inventory {safeText(selectedInventory?.name, selectedId)} · origin {safeLabel(graph.inventory.origin)} · collected {graph.inventory.collected_at ? date(graph.inventory.collected_at) : '—'} · graph as of {date(graph.as_of)} · projection {safeShort(graph.attribution.projection_sha256, 18)}
        {graph.coverage.unpromoted_relationships > 0 && <> · {formatCount(graph.coverage.unpromoted_relationships)} declared relationship{graph.coverage.unpromoted_relationships === 1 ? '' : 's'} never stored</>}
      </p>
      <Panel>
        <Tabs tabs={[
          { key: 'findings', name: 'Findings', count: filteredFindings.length },
          { key: 'cut-sets', name: 'Cut sets', count: totalCutSets },
          { key: 'radii', name: 'Blast radii', count: radiusRows.length },
          { key: 'graph', name: 'Chain graph', count: chainGraph.nodes.length },
          { key: 'coverage', name: 'Coverage & assumptions' },
        ]} active={tab} onChange={setTab} />
        {tab === 'findings' && <>
          <Panel title="Exposure findings" subtitle={`${filteredFindings.length} of ${findings.length} findings${hasFilters ? ' — filters active' : ''}`}>
            <div className="panel-padding"><Toolbar
              search={{ value: search, onChange: setSearch, placeholder: 'Search advisory, component, resource' }}
              filters={<>
                <SelectFilter label="Severity" value={severityFilter} onChange={setSeverityFilter} options={[{ value: '', label: 'All severities' }, ...SEVERITY_OPTIONS.map(v => ({ value: v, label: label(v) }))]} />
                <SelectFilter label="Level" value={levelFilter} onChange={setLevelFilter} options={[{ value: '', label: 'All levels' }, ...LEVEL_OPTIONS.map(v => ({ value: v, label: label(v) }))]} />
                <SelectFilter label="Freshness" value={freshnessFilter} onChange={setFreshnessFilter} options={[{ value: '', label: 'Any freshness' }, ...FRESHNESS_OPTIONS.map(v => ({ value: v, label: label(v) }))]} />
              </>}
              resultCount={`${filteredFindings.length} shown`}
              actions={hasFilters ? <button className="button small-button" onClick={clearFilters}>Clear filters</button> : undefined}
            /></div>
            {graphLoading ? <div className="panel-padding"><Spinner text="Refreshing graph" /></div> : <DataTable<ExposureFinding> columns={[
              { key: 'advisory', header: 'Advisory', render: f => <><strong>{safeText(f.advisory?.id)}</strong>{f.advisory?.label && f.advisory.label !== f.advisory.id && <small>{safeText(f.advisory.label)}</small>}</>, sortValue: f => f.advisory?.id ?? '' },
              { key: 'level', header: 'Level', render: f => <StatusBadge value={f.level} />, sortValue: f => f.level },
              { key: 'severity', header: 'Severity', render: f => <StatusBadge value={f.severity} />, sortValue: f => severityRank(f.severity) },
              { key: 'affected', header: 'Affected', render: f => <><strong>{safeShort(f.affected?.id ?? '', 36)}</strong><small>{f.level === 'release' ? 'attributed release' : 'scanned resource — release not established'}</small></>, sortValue: f => f.affected?.id ?? '' },
              { key: 'chain', header: 'Chain', render: f => <span className="mono">{f.chainEdgeIds.join(', ') || '—'}</span>, sortValue: f => f.chainEdgeIds.join(',') },
              { key: 'freshness', header: 'Freshness', render: f => <><StatusBadge value={f.freshness} /><small>{f.followedHop ? `via hop ${f.followedHop.edgeId}` : 'direct scan'}</small></>, sortValue: f => freshnessRank(f.freshness) },
              { key: 'provenance', header: 'Provenance', render: f => <small>{f.provenanceClasses.join(', ') || 'unknown'}</small>, sortValue: f => f.provenanceClasses.join(',') },
            ]} rows={filteredFindings} onRowClick={selectFinding} emptyTitle="No findings" emptyDescription={findings.length ? 'No findings match the current filters. Clear them to see all findings for this inventory.' : 'This graph has no exposure finding — nothing is exposed here by stored evidence. That is a statement about this graph, not a clean bill of health.'} />}
          </Panel>
          <FindingInspector finding={selectedFinding} cutSets={findingCutSetsAll} cutSetsComputing={!!selectedFinding?.advisory?.id && cutComputing === selectedFinding.advisory.id && !cutCache[selectedFinding.advisory.id]} onClose={() => selectFinding(null)} onOpenCutSets={() => setTab('cut-sets')} onOpenRadii={() => setTab('radii')} onOpenGraph={() => setTab('graph')} />
        </>}
        {tab === 'cut-sets' && <>
          <Panel title="Cut sets" subtitle={`${totalCutSets} minimal cut sets computed across ${computedCutAdvisories} of ${cutRows.length} advisories — each verified by re-running the correlator, smallest first. A cut set is a statement about stored evidence, not a recommendation. Select an advisory to compute its cut sets; they are never enumerated for every advisory on load.`}>
            <div className="panel-padding">
              <p className="muted small">{CUT_SET_STATEMENT}</p>
              <p className="muted small">Cut sets are grouped per advisory (D4(a)): the usual question is &ldquo;what breaks the GHSA exposure?&rdquo;. Selecting a finding in the Findings tab shows the sets that eliminate that finding alone. No set is ever presented as an action to take — there is no button, no workflow, and the page performs no removal.</p>
            </div>
            {graphLoading ? <div className="panel-padding"><Spinner text="Refreshing graph" /></div> : <DataTable<CutSetAdvisoryRow> columns={[
              { key: 'advisory', header: 'Advisory', render: r => <><strong>{safeText(r.advisory.id)}</strong>{r.advisory.label && r.advisory.label !== r.advisory.id && <small>{safeText(r.advisory.label)}</small>}</>, sortValue: r => r.advisory.id },
              { key: 'severity', header: 'Severity', render: r => <StatusBadge value={r.severity} />, sortValue: r => severityRank(r.severity) },
              { key: 'findings', header: 'Findings', render: r => <>{formatCount(r.findingCount)}<small>{r.findingCount === 1 ? 'finding for this advisory' : 'findings for this advisory'}</small></>, sortValue: r => r.findingCount },
              { key: 'sets', header: 'Cut sets', render: r => r.result ? <>{formatCount(r.setCount)}<small>{r.setCount ? 'minimal sets, verified by re-run' : 'no cut set of size ≤ 3 eliminates these findings'}</small></> : <>{cutComputing === r.advisory.id ? <Spinner text="Computing" /> : '—'}<small>{cutComputing === r.advisory.id ? 'enumerating cut sets for this advisory' : 'select this advisory to compute its cut sets'}</small></>, sortValue: r => r.setCount },
              { key: 'evaluations', header: 'Correlator re-runs', render: r => r.result ? <>{formatCount(r.evaluations)}<small>to enumerate and verify</small></> : <>—<small>not yet computed</small></>, sortValue: r => r.evaluations },
            ]} rows={cutRows} onRowClick={selectCutRow} emptyTitle="No advisories" emptyDescription="This graph has no advisory node — nothing to cut. That is a statement about this graph, not a clean bill of health." />}
          </Panel>
          <CutSetInspector row={selectedCutRow} computing={!!selectedCutAdvisoryId && cutComputing === selectedCutAdvisoryId} outcome={selectedCutAdvisoryId ? cutCache[selectedCutAdvisoryId] ?? null : null} onClose={() => selectCutRow(null)} />
        </>}
        {tab === 'radii' && <>
          <Panel title="Blast radii" subtitle={`${radiusRows.length} advisories — one radius per advisory, each member citing the stored edge it stands on. A radius is a set with evidence, not a score. Radii are computed on selection, never for every advisory on load.`}>
            <div className="panel-padding">
              <p className="muted small">A radius starts from an advisory&rsquo;s release-level findings and follows stored edges to contracts (PROTECTS) and analyses (ASSESSES), one hop at a time. Instance findings contribute component and scan only. Workloads appear only where a stored CONTAINS / DEPENDS_ON edge links them to an affected release; anything the evidence cannot establish is shown as unknown, never as clean.</p>
            </div>
            {graphLoading ? <div className="panel-padding"><Spinner text="Refreshing graph" /></div> : <DataTable<RadiusAdvisoryRow> columns={[
              { key: 'advisory', header: 'Advisory', render: r => <><strong>{safeText(r.advisory.id)}</strong>{r.advisory.label && r.advisory.label !== r.advisory.id && <small>{safeText(r.advisory.label)}</small>}</>, sortValue: r => r.advisory.id },
              { key: 'severity', header: 'Severity', render: r => <StatusBadge value={r.severity} />, sortValue: r => severityRank(r.severity) },
              { key: 'fixed', header: 'Fixed version', render: r => r.fixedVersion ? <span className="mono">{r.fixedVersion}</span> : 'No fixed version recorded', sortValue: r => r.fixedVersion ?? '' },
              { key: 'releases', header: 'Releases', render: r => r.radius ? <>{formatCount(r.releaseCount)}<small>{r.releaseCount === 1 ? 'affected release' : 'affected releases'}</small></> : <>—<small>{radiusComputing === r.advisory.id ? 'computing radius' : 'select to compute'}</small></>, sortValue: r => r.releaseCount },
              { key: 'workloads', header: 'Workloads', render: r => r.radius ? <>{formatCount(r.workloadCount)}<small>{r.workloadCount ? 'reached by a stored edge' : 'no workload edge — unknown, not clean'}</small></> : <>—<small>not yet computed</small></>, sortValue: r => r.workloadCount },
              { key: 'contracts', header: 'Contracts', render: r => r.radius ? <>{formatCount(r.contractCount)}<small>{r.contractCount ? 'protecting a release in the radius' : 'no contract protects a release here'}</small></> : <>—<small>not yet computed</small></>, sortValue: r => r.contractCount },
              { key: 'analyses', header: 'Analyses', render: r => r.radius ? <>{formatCount(r.analysisCount)}<small>{r.analysisCount ? 'assessing a radius contract' : 'no assessment in the radius'}</small></> : <>—<small>not yet computed</small></>, sortValue: r => r.analysisCount },
              { key: 'members', header: 'Members', render: r => r.radius ? <>{formatCount(r.memberCount)}<small>across all buckets</small></> : <>{radiusComputing === r.advisory.id ? <Spinner text="Computing" /> : '—'}<small>{radiusComputing === r.advisory.id ? 'computing radius' : 'select to compute'}</small></>, sortValue: r => r.memberCount },
              { key: 'freshness', header: 'Advisory freshness', render: r => r.radius ? <><StatusBadge value={r.freshness} /><small>{r.unknownCount} unknown leg{r.unknownCount === 1 ? '' : 's'}</small></> : <>—<small>not yet computed</small></>, sortValue: r => freshnessRank(r.freshness) },
            ]} rows={radiusRows} onRowClick={selectRadiusRow} emptyTitle="No advisories" emptyDescription={radiusRows.length ? 'No advisories match the current filters.' : 'This graph has no advisory node — nothing to put in a radius. That is a statement about this graph, not a clean bill of health.'} />}
          </Panel>
          <RadiusInspector row={selectedRadiusRow} computing={!!selectedRadiusAdvisoryId && radiusComputing === selectedRadiusAdvisoryId} outcome={selectedRadiusAdvisoryId ? radiusCache[selectedRadiusAdvisoryId] ?? null : null} inventoryId={selectedId} onClose={() => selectRadiusRow(null)} />
        </>}
        {tab === 'graph' && <Panel title="Chain graph" subtitle="The selected finding's chain — advisory, component, scan, scanned resource, affected release, and the protecting contract where the Exposure page shows it. Stored edges only, and no edge the finding does not cite.">
          <div className="panel-padding">
            {!selectedFinding ? <EmptyState title="No finding selected" description="Select a finding in the Findings tab to draw its chain graph." icon={<ShieldAlert size={26} />} />
            : !chainGraph.nodes.length
            ? <EmptyState title="Empty chain" description="This finding has no chain nodes to draw. Switch to Coverage & assumptions to see what the graph does contain." icon={<ShieldAlert size={26} />} />
            : <DependencyGraph nodes={chainGraph.nodes} edges={chainGraph.edges} selectedId={selectedGraphNodeId} onSelect={selectGraphNode} title={`${chainGraph.nodes.length} nodes · ${chainGraph.edges.length} relationships`} />}
            <p className="muted small">Node colours: advisory by severity; release green when a contract protects it in this radius, amber when none does; scanned resource amber (exposed); contract green. The graph shows one finding&rsquo;s chain only — it never joins two findings&rsquo; chains, and it draws no path beyond the chain. A contract that protects the scanned instance but not the release is shown as deployment context, not as a chain edge.</p>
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
              <div><dt>Cut sets</dt><dd>{formatCount(totalCutSets)} — minimal sets computed for {computedCutAdvisories} of {advisorySummaries.length} advisories, each verified by re-running the correlator; {formatCount(totalEvaluations)} re-runs in total. Uncomputed advisories are not counted.</dd></div>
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
            <p className="muted small">The &ldquo;assumption&rdquo; provenance class is unpopulated — no edge in the store carries it, and it is never backfilled by guessing. A radius is a set with evidence, not a score: no impact score, no likelihood, no ranking. Multi-hop attack paths do not exist (P3): the page shows one finding&rsquo;s chain, its cut sets, and its radius — never a path beyond the chain, never an entry point, never a COMPROMISED edge. A cut set is a statement about stored evidence, not an action to take. There is no what-if view in this version (D3(c)): the counterfactual mirror is built and verified, and a what-if view follows as its own increment.</p>
            <h3 className="section-title">Service identities are out of the correlator&rsquo;s reach</h3>
            <p className="muted small">The correlator keys HAS_SCAN edges on a RESOURCE source, so a HAS_SCAN or CONTAINS edge from a SERVICE_IDENTITY node would be ignored — no finding, no chain, no cut set, no radius. No collector writes such an edge today (SBOM scans run on instances and releases, not on launchd services), so this is a latent boundary, not a live gap. If a future collector ever scans a service identity, P3 must be extended first.</p>
          </div>
        </Panel>}
      </Panel>
    </>}
  </>;
}

// ----------------------------------------------------- evidence inspectors

function FindingInspector({ finding, cutSets, cutSetsComputing, onClose, onOpenCutSets, onOpenRadii, onOpenGraph }: {
  finding: ExposureFinding | null; cutSets: CutSet[]; cutSetsComputing: boolean;
  onClose: () => void; onOpenCutSets: () => void; onOpenRadii: () => void; onOpenGraph: () => void;
}) {
  if (!finding) return <Panel title="Finding inspector" subtitle="Select a finding to inspect its chain, its cut sets, and its radius.">
    <EmptyState title="No finding selected" description="Select a row in the findings table, or a node in the chain graph, to inspect the stored chain the exposure rests on — edge by edge, with the followed hop, the release attribution, and the cut sets that would break it." icon={<ShieldAlert size={26} />} />
  </Panel>;
  const chainRows = finding.chainEdgeIds.map((edgeId, i) => {
    const role = CHAIN_ROLES[i] ?? 'affects';
    return {
      id: `${role}|${edgeId || 'no-id'}`,
      role,
      edgeId: edgeId || '—',
      freshness: finding.edgeFreshness[role] ?? 'unknown',
      provenance: finding.provenance[role] ?? 'unknown',
    };
  });
  return <Panel title="Finding inspector" subtitle={`${safeText(finding.advisory?.id)} · ${finding.level} · ${finding.freshness}`} action={<button className="button small-button" onClick={onClose}>Clear selection</button>}>
    <div className="panel-padding">
      <div className="finding-heading">
        <h3>{safeText(finding.advisory?.id)}</h3>
        <StatusBadge value={finding.severity} />
        <StatusBadge value={finding.level} />
      </div>
      <p className="muted small">{finding.statement}</p>
      <dl className="definition-list">
        <div><dt>Affected</dt><dd><strong>{safeShort(finding.affected?.id ?? '', 44)}</strong><small>{finding.level === 'release' ? 'attributed release artifact' : 'scanned resource — release attribution not established'}</small></dd></div>
        <div><dt>Component</dt><dd>{finding.component ? `${safeText(finding.component.id)}${nodeAttr(finding.component, 'version') ? ` · ${nodeAttr(finding.component, 'version')}` : ''}` : '—'}</dd></div>
        <div><dt>Scan</dt><dd>{finding.scan ? safeShort(finding.scan.id, 44) : '—'}</dd></div>
        <div><dt>Scanned resource</dt><dd>{finding.scannedResource ? safeShort(finding.scannedResource.id, 44) : '—'}</dd></div>
        <div><dt>Fixed version</dt><dd>{finding.fixedVersion ? <span className="mono">{finding.fixedVersion}</span> : 'No fixed version recorded'}</dd></div>
        <div><dt>Freshness</dt><dd><StatusBadge value={finding.freshness} /> {finding.freshness === 'stale' ? 'At least one chain edge is stale — the finding is not clean.' : 'Every chain edge is fresh.'}</dd></div>
        {finding.followedHop && <div><dt>Followed hop</dt><dd>The scan ran against {finding.followedHop.intermediate ? safeShort(finding.followedHop.intermediate.id, 36) : 'unknown'}, which CONTAINS {safeShort(finding.affected?.id ?? '', 36)} (edge {finding.followedHop.edgeId}). The finding is formed on the release through this one stored hop, not as a direct scan of the release.</dd></div>}
        {finding.protectingContracts.length > 0 && <div><dt>Protecting contracts</dt><dd>{finding.protectingContracts.map(c => safeShort(c.id, 36)).join(', ')} — these protect the scanned resource, not the release. They are deployment context, not chain edges.</dd></div>}
      </dl>
      <h3 className="section-title">Chain — the stored edges this finding rests on</h3>
      <DataTable<{ id: string; role: string; edgeId: string; freshness: string; provenance: string }> columns={[
        { key: 'role', header: 'Role', render: r => <StatusBadge value={r.role} />, sortValue: r => r.role },
        { key: 'edge', header: 'Edge', render: r => <span className="mono">{r.edgeId}</span>, sortValue: r => r.edgeId },
        { key: 'freshness', header: 'Freshness', render: r => <StatusBadge value={r.freshness} />, sortValue: r => freshnessRank(r.freshness) },
        { key: 'provenance', header: 'Provenance', render: r => <small>{r.provenance}</small>, sortValue: r => r.provenance },
      ]} rows={chainRows} emptyTitle="No chain edges" emptyDescription="This finding names no chain edges." />
      <p className="muted small">The chain is exactly the finding&rsquo;s evidence edge ids, in chain order, with the roles affects / contains / has_scan / followed_contains. The page never adds an edge to a chain, never drops one, and never joins two findings&rsquo; chains. A finding with a followed hop is shown with the hop labelled, never as a direct scan of the release.</p>
      <h3 className="section-title">Release attribution</h3>
      <dl className="definition-list">
        <div><dt>Status</dt><dd><StatusBadge value={finding.releaseAttribution.status} /></dd></div>
        {finding.releaseAttribution.releases.length > 0 && <div><dt>Releases</dt><dd>{finding.releaseAttribution.releases.map(r => safeShort(r, 40)).join(', ')}</dd></div>}
        {finding.releaseAttribution.candidates.length > 0 && <div><dt>Candidates</dt><dd>{finding.releaseAttribution.candidates.map(r => safeShort(r, 40)).join(', ')} — the deployment evidence disagrees; no release is guessed.</dd></div>}
        {finding.releaseAttribution.reason && <div><dt>Reason</dt><dd>{finding.releaseAttribution.reason}</dd></div>}
        {finding.releaseAttribution.wouldNeed && <div><dt>Would need</dt><dd>{finding.releaseAttribution.wouldNeed}</dd></div>}
      </dl>
      {finding.alternatePaths.length > 0 && <>
        <h3 className="section-title">Alternate paths — merged under this finding</h3>
        <ul>
          {finding.alternatePaths.map((p, i) => <li key={i}>Edges {p.edgeIds.join(', ') || '—'}{p.followedHop ? ` via hop ${p.followedHop.edgeId} from ${p.followedHop.intermediate?.id ?? 'unknown'}` : ''}</li>)}
        </ul>
        {finding.alternatePathsTruncated && <p className="muted small">Alternate paths are capped at 10; further paths exist and are not shown.</p>}
      </>}
      <h3 className="section-title">Unknown legs</h3>
      {finding.unknownLegs.map((u, i) => <div className="gap-card" key={i}><AlertTriangle size={16} /><div><strong>{safeText(u.missing_link)}</strong><p>{safeText(u.reason)}</p><small>Would need: {safeText(u.would_need)}</small></div></div>)}
      <p className="muted small">Unknown legs are reported, not hidden: a missing hop means the exposure cannot be determined from stored evidence.</p>
      <h3 className="section-title">Cut sets that eliminate this finding</h3>
      {cutSetsComputing ? <p className="muted small"><Spinner text={`Computing cut sets for ${safeText(finding.advisory?.id)}`} /></p>
      : cutSets.length ? <>
        <ul>
          {cutSets.map((s, i) => <li key={i}>{s.edges.map(e => e.edgeId).join(' + ')} — {s.findingIds.length > 1 ? `also eliminates ${s.findingIds.length - 1} other finding${s.findingIds.length - 1 === 1 ? '' : 's'} (collateral, stated)` : 'eliminates this finding only'}</li>)}
        </ul>
        <p className="muted small"><button className="button small-button" onClick={onOpenCutSets}>See all cut sets for {safeText(finding.advisory?.id)}</button></p>
      </> : <p className="muted small">No cut set of size ≤ 3 eliminates this finding; a larger set may be needed. <button className="button small-button" onClick={onOpenCutSets}>See the Cut sets tab</button></p>}
      <p className="muted small">{CUT_SET_STATEMENT}</p>
      <h3 className="section-title">Assumptions</h3>
      <ul>
        {finding.assumptions.map((a, i) => <li key={i}>{a}</li>)}
      </ul>
      <p className="muted small">
        <button className="button small-button" onClick={onOpenRadii}>See the blast radius for {safeText(finding.advisory?.id)}</button>{' '}
        <button className="button small-button" onClick={onOpenGraph}>Draw this chain</button>
      </p>
      <h3 className="section-title">Raw evidence</h3>
      <JsonView value={{
        id: finding.id,
        level: finding.level,
        affected_resource: finding.affected,
        vulnerability: {
          advisory_id: finding.advisory?.id,
          severity: finding.severity,
          fixed_version: finding.fixedVersion,
          component: finding.component,
        },
        evidence_edge_ids: finding.chainEdgeIds,
        freshness: finding.freshness,
        edge_freshness: finding.edgeFreshness,
        provenance: finding.provenance,
        followed_hop: finding.followedHop ? {
          intermediate_resource: finding.followedHop.intermediate,
          edge_id: finding.followedHop.edgeId,
        } : null,
        release_attribution: finding.releaseAttribution,
        unknown: finding.unknownLegs,
        assumptions: finding.assumptions,
        statement: finding.statement,
        alternate_paths: finding.alternatePaths,
      }} title="View finding (JSON)" />
    </div>
  </Panel>;
}

function CutSetInspector({ row, computing, outcome, onClose }: {
  row: CutSetAdvisoryRow | null; computing: boolean; outcome: DeriveCutSetsResult | null; onClose: () => void;
}) {
  if (!row) return <Panel title="Cut-set inspector" subtitle="Select an advisory to inspect its cut sets.">
    <EmptyState title="No advisory selected" description="Select a row in the cut-sets table to inspect the minimal stored-edge sets whose removal would break this advisory's exposure — each verified by re-running the correlator." icon={<ShieldAlert size={26} />} />
  </Panel>;
  if (computing) return <Panel title="Cut-set inspector" subtitle={`${safeText(row.advisory.id)} · computing cut sets`}>
    <div className="panel-padding"><Spinner text={`Enumerating cut sets for ${safeText(row.advisory.id)} — this re-runs the correlator, and can take seconds on a large graph`} /></div>
  </Panel>;
  const result = row.result;
  if (!result) return <Panel title="Cut-set inspector" subtitle={`${safeText(row.advisory.id)} · cut sets could not be derived`}>
    <EmptyState title="Cut sets could not be derived" description={outcome?.limitError ? 'Cut-set enumeration exceeded its bound (3 / 500 / 10,000) for this advisory; nothing partial is returned. Narrow the inventory, or contact the P3 owner.' : outcome?.inputError ?? 'The graph response could not be correlated for this advisory. Refresh the graph, or check the correlation error above.'} icon={<ShieldAlert size={26} />} />
  </Panel>;
  return <Panel title="Cut-set inspector" subtitle={`${safeText(row.advisory.id)} · ${result.cutSets.length} minimal cut set${result.cutSets.length === 1 ? '' : 's'} · ${result.evaluations} correlator re-runs`} action={<button className="button small-button" onClick={onClose}>Clear selection</button>}>
    <div className="panel-padding">
      <div className="finding-heading">
        <h3>{safeText(row.advisory.id)}</h3>
        <StatusBadge value={row.severity} />
      </div>
      <p className="muted small">{result.statement}</p>
      {result.note && <p className="muted small">{result.note}</p>}
      {result.attributionNote && <div className="error-banner" role="alert">{result.attributionNote}</div>}
      <dl className="definition-list">
        <div><dt>Target findings</dt><dd>{formatCount(result.findings.length)} — {result.findings.map(f => `${f.advisoryId} on ${safeShort(f.affectedResource?.id ?? '', 28)} (${f.level})`).join('; ') || 'none'}</dd></div>
        <div><dt>Evaluations</dt><dd>{formatCount(result.evaluations)} correlator re-runs to enumerate and verify these sets</dd></div>
      </dl>
      <h3 className="section-title">Cut sets — smallest first</h3>
      {result.cutSets.length ? result.cutSets.map((s, i) => <div className="gap-card" key={i}><ShieldAlert size={16} /><div>
        <strong>{s.edges.map(e => e.edgeId).join(' + ')}</strong>
        <p>{s.meaning}</p>
        <small>Edges: {s.edges.map(e => `${e.edgeId} (${e.role}${e.relType ? `, ${e.relType}` : ''}${e.evidenceId ? `, evidence ${e.evidenceId}` : ''})`).join('; ')}</small>
        <small>Eliminates {s.findingIds.length} finding{s.findingIds.length === 1 ? '' : 's'}: {s.findings.map(f => `${f.advisoryId} on ${safeShort(f.affectedResource?.id ?? '', 24)} (${f.level})`).join('; ')}{s.findingIds.length > s.targetFindingIds.length ? ' — the extra findings are collateral, stated not hidden' : ''}</small>
        <small>Verified: eliminates {String(s.verified.eliminates)} · minimal {String(s.verified.minimal)} · by re-run {String(s.verified.byRerun)}</small>
        {s.attributionNote && <small>{s.attributionNote}</small>}
      </div></div>) : <p className="muted small">No cut set of size ≤ 3 eliminates these findings; a larger set may be needed.</p>}
      <p className="muted small">Cut sets are ordered smallest-first (size, then edge id — the module&rsquo;s deterministic order, not a ranking by cost or likelihood; no such model exists). A set is shown as verified only when all three checks hold: it eliminates the target, it is minimal, and both were checked by re-running the correlator. Minimality is judged on the target alone; collateral findings are stated, never hidden.</p>
      {result.uncuttableChainEdges.length > 0 && <>
        <h3 className="section-title">Uncuttable chain edges</h3>
        <ul>
          {result.uncuttableChainEdges.map((u, j) => <li key={j}>{u.role}: {u.reason}</li>)}
        </ul>
        <p className="muted small">These edges cannot be named in a cut set or removed by id. They are listed, never silently skipped.</p>
      </>}
      <h3 className="section-title">Raw evidence</h3>
      <JsonView value={result} title="View cut sets (JSON)" />
    </div>
  </Panel>;
}

function RadiusInspector({ row, computing, outcome, inventoryId, onClose }: {
  row: RadiusAdvisoryRow | null; computing: boolean; outcome: BlastRadiusResult | null; inventoryId: string; onClose: () => void;
}) {
  if (!row) return <Panel title="Radius inspector" subtitle="Select an advisory to inspect its blast radius.">
    <EmptyState title="No advisory selected" description="Select a row in the blast-radii table to inspect the affected releases, workloads, contracts and analyses — and the stored edges each member stands on." icon={<ShieldAlert size={26} />} />
  </Panel>;
  if (computing) return <Panel title="Radius inspector" subtitle={`${safeText(row.advisory.id)} · computing radius`}>
    <div className="panel-padding"><Spinner text={`Computing the blast radius for ${safeText(row.advisory.id)}`} /></div>
  </Panel>;
  const radius = row.radius;
  if (!radius) return <Panel title="Radius inspector" subtitle={`${safeText(row.advisory.id)} · radius could not be derived`}>
    <EmptyState title="Radius could not be derived" description={outcome?.limitError ? 'The radius exceeded the 500-member bound for this advisory; nothing partial is returned. Narrow the inventory, or contact the P3 owner.' : outcome?.inputError ?? 'The graph response could not be correlated for this advisory. Refresh the graph, or check the correlation error above.'} icon={<ShieldAlert size={26} />} />
  </Panel>;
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
      <p className="muted small">Unknown legs are reported, not hidden: a missing hop means the radius cannot be determined from stored evidence. In particular, a contract that protects the scanned instance but not the release is not a radius member — the radius names the release, and the instance&rsquo;s contract is not silently substituted.</p>
      <h3 className="section-title">Assumptions</h3>
      <ul>
        {radius.assumptions.map((a, i) => <li key={i}>{a}</li>)}
      </ul>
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
