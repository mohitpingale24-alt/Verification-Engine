import PolicyProposals from './PolicyProposals';
/**
 * Microsegmentation — zones, observed listeners, and draft rules over
 * observed zones, with every claim citing stored evidence.
 *
 * Design: P7 Microsegmentation design (Addendum 351 VERIFIED PASS),
 * decisions D1–D8 as decided by Mohit 2026-12-07:
 *  D1 overlap stays refused; D2 the operator declares loopback;
 *  D3 unknown stays unknown (absence of ALLOWS is never deny);
 *  D4 unobserved ports stay refused; D5 zones stay a zones block
 *    for v1 — no node type, no schema bump;
 *  D6 owner-only declarations; D7 client-side drafts (P5 v1 pattern);
 *  D8 the mac_listeners read mechanism stays a MacBook verification
 *    item before build — the page builds against the collector as it
 *    exists today: /usr/sbin/lsof -iTCP -sTCP:LISTEN, collection
 *    process only, binding vocabulary wildcard / loopback / specific.
 *
 * The page consumes the same schema-7 inventory security-graph
 * response as the Exposure page (findings, contracts, principals,
 * PROTECTS / RECOVERS_VIA legs) plus the inventory payload's stored
 * collector resources (network_interface + service rows with their
 * full properties). It derives LISTENS_ON client-side by
 * address-in-prefix match over those stored records — the backend
 * projection for it does not exist yet (design §7 gap 1) — and the
 * derivation is verified against an independent Python
 * implementation (ipaddress) over the real collector outputs
 * (verify/probe_microsegmentation.py).
 *
 * The honest limits, enforced here and asserted in the tests:
 * - Stored edges and stored records only. No inferred topology, no
 *   guessed reachability, no score, no traffic data — nothing
 *   observes traffic, so nothing about traffic is shown.
 * - A zone names only observed prefixes (D1/D4 fail closed with a
 *   reason, never stored, never shown as a zone).
 * - A listener whose address matches no observed prefix is unzoned
 *   with the reason, never assigned by guess. A wildcard bind
 *   matches every up interface and is labelled as such.
 * - Absence of an ALLOWS edge is unknown, never deny (D3).
 * - A rule is a P5 candidate control: a cut (edge_ids +
 *   findings_closed). A deny rule with no edge is refused as
 *   vacuous; a rule naming an unstored edge is refused as
 *   ungrounded. Findings closed are computed from the real P3
 *   finding chains — on the real graph no chain contains a network
 *   edge, so every rule closes nothing, and the page says so.
 * - Verdicts are three-valued. A grounded draft's recovery verdict
 *   is unknown (reason unmappable_effect): the atom mapping needs
 *   the engine's atom evaluation, which runs server-side in the P5
 *   propose path (design §7 gap 4). A draft is never shown as
 *   active, never as preserving recovery. A rule that breaks a
 *   recovery plan is a violation, not a policy — the page renders
 *   a breaks verdict as rejected, never as in force.
 * - Zones, ALLOWS declarations and rules are client-side drafts
 *   (D7). Nothing here applies a rule, touches a live system,
 *   writes a firewall rule, edits a contract, or reconfigures a
 *   network. Drafts are lost on reload until the server store
 *   lands.
 * - The page performs no mutation except nothing: every load is a
 *   GET (inventories, security graph, inventory snapshot, team
 *   access). Declarations are owner-only (D6) and client-side.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { api } from './api';
import {
  DataTable, date, DependencyGraph, EmptyState, ErrorBanner, ErrorState, JsonView, Panel,
  PageHeading, SelectFilter, Spinner, StatusBadge, Tabs, Toolbar, short,
} from './components';
import type { GraphNode as DsGraphNode, GraphEdge as DsGraphEdge } from './components';
import type { Resource, Snapshot } from './types';
import {
  deriveExposureFindings, SUPPORTED_SCHEMA_VERSION, SUPPORTED_SCOPE,
} from './BlastRadius';
import type { ExposureFinding, GraphEdge, GraphNode, SecurityGraph } from './BlastRadius';

// ------------------------------------------------------------------ types

export interface NetworkInterface {
  id: string;
  name: string;
  up: boolean;
  loopback: boolean;
  prefixes: string[];
  scope: string;
  evidenceSource: string;
}

export interface NetworkListener {
  id: string;
  address: string;
  port: number;
  binding: 'wildcard' | 'loopback' | 'specific';
  scope: string;
  evidenceSource: string;
}

export interface ListensOnEdge {
  id: string;
  listenerId: string;
  interfaceId: string;
  listenerLabel: string;
  interfaceName: string;
  wildcard: boolean;
}

export interface UnzonedListener {
  listenerId: string;
  listenerLabel: string;
  reason: 'no_matching_interface';
}

export interface NetworkEvidence {
  interfaces: NetworkInterface[];
  listeners: NetworkListener[];
  observedPrefixes: string[];
  observedPorts: number[];
  /** Records that claim to be network evidence but cannot be read. */
  issues: { id: string; reason: string }[];
  /** network_interface / service nodes present in the graph response. */
  graphNodes: { interfaces: number; listeners: number };
}

export interface ZoneDraft {
  id: string;
  name: string;
  prefixes: string[];
  reason: string;
  createdBy: string;
  createdAt: string;
}

export interface AllowsDraft {
  id: string;
  sourceZoneId: string;
  destZoneId: string;
  port: number;
  reason: string;
  createdBy: string;
  createdAt: string;
}

export type RuleAction = 'allow' | 'deny';
export type RuleVerdict = 'preserves' | 'breaks' | 'unknown';

export interface MicroRule {
  id: string;
  sourceZoneId: string;
  destZoneId: string;
  port: number;
  action: RuleAction;
  reason: string;
  createdBy: string;
  createdAt: string;
  edgeIds: string[];
  findingsClosed: string[];
  verdict: RuleVerdict;
  verdictReason: string;
  status: 'draft' | 'refused';
  refuseReason?: string;
}

export type RefusalReason =
  | 'empty_prefixes' | 'unobserved_prefix' | 'overlapping_prefix'
  | 'unobserved_port' | 'unknown_zone' | 'ungrounded_edge' | 'vacuous';

export const MODELED_STATEMENT =
  'A correlation over stored evidence states presence over stored edges, never that an attack happened, a vulnerability was exploited, or a workload is compromised.';

// ------------------------------------------------------------------ IP math
//
// Address-in-prefix, strict=False semantics (a prefix such as
// 127.0.0.1/8 carries host bits; the network is the address masked
// down). IPv4 in a 32-bit number, IPv6 in a 128-bit bigint. The
// Python oracle (ipaddress, strict=False) is the independent check.

export interface ParsedCidr {
  version: 4 | 6;
  network: bigint;
  prefixLen: number;
}

export function parseCidr(prefix: string): ParsedCidr | null {
  const slash = prefix.indexOf('/');
  if (slash < 0) return null;
  const addr = prefix.slice(0, slash).replace(/%.*$/, '');
  const len = Number(prefix.slice(slash + 1));
  if (!Number.isInteger(len) || len < 0) return null;
  if (addr.includes(':')) {
    if (len > 128) return null;
    const value = parseIpv6(addr);
    if (value === null) return null;
    const mask = len === 0 ? 0n : ((1n << BigInt(len)) - 1n) << BigInt(128 - len);
    return { version: 6, network: value & mask, prefixLen: len };
  }
  if (len > 32) return null;
  const value = parseIpv4(addr);
  if (value === null) return null;
  const mask = len === 0 ? 0 : ((0xffffffff << (32 - len)) >>> 0);
  // >>> 0: keep the masked address unsigned. A signed 32-bit
  // intermediate would go negative for 128.0.0.0/1 and above and
  // never equal the unsigned ip.value in ipContains.
  return { version: 4, network: BigInt((value & mask) >>> 0), prefixLen: len };
}

export function parseIpv4(address: string): number | null {
  const parts = address.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    // Leading zeroes are rejected: 010 is not an octet here.
    if (!/^(0|[1-9]\d*)$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    value = value * 256 + n;
  }
  return value >>> 0;
}

export function parseIpv6(address: string): bigint | null {
  const clean = address.replace(/%.*$/, '');
  if (clean.includes('::')) {
    const [head, tail] = clean.split('::');
    if (tail === undefined || clean.split('::').length !== 2) return null;
    const headParts = head === '' ? [] : head.split(':');
    const tailParts = tail === '' ? [] : tail.split(':');
    const missing = 8 - headParts.length - tailParts.length;
    if (missing < 0) return null;
    const parts = [...headParts, ...Array<string>(missing).fill('0'), ...tailParts];
    return parseIpv6Parts(parts);
  }
  const parts = clean.split(':');
  if (parts.length !== 8) return null;
  return parseIpv6Parts(parts);
}

function parseIpv6Parts(parts: string[]): bigint | null {
  if (parts.length !== 8) return null;
  let value = 0n;
  for (const part of parts) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null;
    value = (value << 16n) | BigInt(parseInt(part, 16));
  }
  return value;
}

export function parseIpAddress(address: string): { version: 4 | 6; value: bigint } | null {
  const clean = address.replace(/%.*$/, '');
  if (clean.includes(':')) {
    const value = parseIpv6(clean);
    return value === null ? null : { version: 6, value };
  }
  const value = parseIpv4(clean);
  return value === null ? null : { version: 4, value: BigInt(value) };
}

/** True when address lies in prefix. '*' never matches here — the
 *  wildcard bind is a separate path in deriveListensOn. */
export function ipContains(prefix: string, address: string): boolean {
  if (address === '*') return false;
  const cidr = parseCidr(prefix);
  const ip = parseIpAddress(address);
  if (!cidr || !ip || cidr.version !== ip.version) return false;
  if (cidr.version === 4) {
    const mask = cidr.prefixLen === 0 ? 0n : ((0xffffffffn << BigInt(32 - cidr.prefixLen)) & 0xffffffffn);
    return (ip.value & mask) === cidr.network;
  }
  const mask = cidr.prefixLen === 0 ? 0n : ((1n << BigInt(cidr.prefixLen)) - 1n) << BigInt(128 - cidr.prefixLen);
  return (ip.value & mask) === cidr.network;
}

/** True when two prefixes share any address (either contains the
 *  other's network address, or the networks are equal). */
export function prefixesOverlap(a: string, b: string): boolean {
  const ca = parseCidr(a);
  const cb = parseCidr(b);
  if (!ca || !cb || ca.version !== cb.version) return false;
  if (ca.network === cb.network) return true;
  const minLen = Math.min(ca.prefixLen, cb.prefixLen);
  const mask = ca.version === 4
    ? (minLen === 0 ? 0n : ((0xffffffffn << BigInt(32 - minLen)) & 0xffffffffn))
    : (minLen === 0 ? 0n : ((1n << BigInt(minLen)) - 1n) << BigInt(128 - minLen));
  return (ca.network & mask) === (cb.network & mask);
}

function asArray<T>(value: unknown): T[] {
  return Array.isArray(value) ? value as T[] : [];
}

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown> : {};
}

function propString(props: Record<string, unknown>, key: string): string | null {
  const value = props[key];
  return typeof value === 'string' ? value : null;
}

function propStringArray(props: Record<string, unknown>, key: string): string[] | null {
  const value = props[key];
  if (!Array.isArray(value)) return null;
  if (!value.every(v => typeof v === 'string')) return null;
  return [...(value as string[])].sort();
}

// ------------------------------------------------------- network evidence

/** Read the stored collector records out of an inventory payload.
 *  A record that is missing the fields the collector guarantees is
 *  reported in `issues` and never used. Graph nodes of kind
 *  network_interface / service are counted for coverage only — the
 *  payload properties are authoritative for prefixes and endpoints. */
export function deriveNetworkEvidence(resources: Resource[], graph: SecurityGraph | null): NetworkEvidence {
  const interfaces: NetworkInterface[] = [];
  const listeners: NetworkListener[] = [];
  const issues: { id: string; reason: string }[] = [];
  for (const resource of asArray<Resource>(resources)) {
    if (!resource || typeof resource.id !== 'string' || typeof resource.type !== 'string') continue;
    const props = asRecord(resource.properties);
    if (resource.type === 'network_interface') {
      const name = propString(props, 'name') ?? resource.name ?? null;
      const prefixes = propStringArray(props, 'prefixes');
      const up = props['up'];
      const loopback = props['loopback'];
      if (!name || prefixes === null || prefixes.length === 0 || typeof up !== 'boolean' || typeof loopback !== 'boolean') {
        issues.push({ id: resource.id, reason: 'network_interface record is missing name, prefixes, or flags' });
        continue;
      }
      interfaces.push({
        id: resource.id, name, up, loopback, prefixes,
        scope: propString(props, 'scope') ?? 'unknown',
        evidenceSource: propString(props, 'evidence_source') ?? 'unknown',
      });
    } else if (resource.type === 'service') {
      const address = propString(props, 'address');
      const port = props['port'];
      const binding = propString(props, 'binding');
      if (!address || typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65535
        || (binding !== 'wildcard' && binding !== 'loopback' && binding !== 'specific')) {
        issues.push({ id: resource.id, reason: 'service record is missing a valid address, port, or binding' });
        continue;
      }
      listeners.push({
        id: resource.id, address, port, binding,
        scope: propString(props, 'scope') ?? 'unknown',
        evidenceSource: propString(props, 'evidence_source') ?? 'unknown',
      });
    }
  }
  interfaces.sort((a, b) => a.name.localeCompare(b.name));
  listeners.sort((a, b) => a.id.localeCompare(b.id));
  const observedPrefixes = [...new Set(interfaces.flatMap(i => i.prefixes))].sort();
  const observedPorts = [...new Set(listeners.map(l => l.port))].sort((a, b) => a - b);
  let graphInterfaces = 0;
  let graphListeners = 0;
  for (const node of asArray<GraphNode>(graph?.nodes)) {
    if (node?.kind === 'network_interface') graphInterfaces += 1;
    if (node?.kind === 'service') graphListeners += 1;
  }
  return {
    interfaces, listeners, observedPrefixes, observedPorts, issues,
    graphNodes: { interfaces: graphInterfaces, listeners: graphListeners },
  };
}

/** LISTENS_ON, design §3.1: the edge exists exactly when the
 *  listener's address belongs to one of the interface's observed
 *  prefixes. A wildcard bind matches every up interface and is
 *  labelled as such. A listener matching nothing is unzoned with
 *  the reason — never assigned by guess. */
export function deriveListensOn(evidence: NetworkEvidence): { edges: ListensOnEdge[]; unzoned: UnzonedListener[] } {
  const edges: ListensOnEdge[] = [];
  const unzoned: UnzonedListener[] = [];
  for (const listener of evidence.listeners) {
    const matched: NetworkInterface[] = [];
    if (listener.binding === 'wildcard' || listener.address === '*') {
      matched.push(...evidence.interfaces.filter(i => i.up));
    } else {
      for (const iface of evidence.interfaces) {
        if (iface.prefixes.some(p => ipContains(p, listener.address))) matched.push(iface);
      }
    }
    if (matched.length === 0) {
      unzoned.push({
        listenerId: listener.id,
        listenerLabel: `${listener.address}:${listener.port}`,
        reason: 'no_matching_interface',
      });
      continue;
    }
    for (const iface of matched) {
      edges.push({
        id: `listens-on:${listener.address}:${listener.port}:${iface.name}`,
        listenerId: listener.id,
        interfaceId: iface.id,
        listenerLabel: `${listener.address}:${listener.port}`,
        interfaceName: iface.name,
        wildcard: listener.binding === 'wildcard' || listener.address === '*',
      });
    }
  }
  edges.sort((a, b) => a.id.localeCompare(b.id));
  unzoned.sort((a, b) => a.listenerLabel.localeCompare(b.listenerLabel));
  return { edges, unzoned };
}

// ------------------------------------------------------------- validation

export interface ZoneCheck {
  ok: boolean;
  reason: RefusalReason | null;
  prefix?: string;
  conflictsWith?: string;
}

/** Zone validation, design §2 + D1 + D2: only observed prefixes,
 *  no overlaps, no empty zone. Loopback gets no default — the
 *  operator declares it like any other zone (D2). */
export function validateZone(
  prefixes: string[],
  evidence: NetworkEvidence,
  zones: ZoneDraft[],
): ZoneCheck {
  if (prefixes.length === 0) return { ok: false, reason: 'empty_prefixes' };
  for (const prefix of prefixes) {
    if (!evidence.observedPrefixes.includes(prefix)) {
      return { ok: false, reason: 'unobserved_prefix', prefix };
    }
  }
  for (const prefix of prefixes) {
    for (const zone of zones) {
      for (const other of zone.prefixes) {
        if (prefixesOverlap(prefix, other)) {
          return { ok: false, reason: 'overlapping_prefix', prefix, conflictsWith: zone.id };
        }
      }
    }
  }
  return { ok: true, reason: null };
}

export function allowsEdgeId(allows: { sourceZoneId: string; destZoneId: string; port: number }): string {
  return `allows:${allows.sourceZoneId}:${allows.destZoneId}:${allows.port}`;
}

export interface AllowsCheck {
  ok: boolean;
  reason: RefusalReason | null;
}

/** ALLOWS validation, design §3.2 + D3 + D4: both zones must exist
 *  (a declaration naming a zone that is not declared is unknown,
 *  not an edge), and the port must be an observed listener port.
 *  Absence of an ALLOWS edge is unknown, never deny — this function
 *  validates declarations only; it never invents a deny. */
export function validateAllows(
  sourceZoneId: string,
  destZoneId: string,
  port: number,
  evidence: NetworkEvidence,
  zones: ZoneDraft[],
): AllowsCheck {
  const ids = new Set(zones.map(z => z.id));
  if (!ids.has(sourceZoneId) || !ids.has(destZoneId)) {
    return { ok: false, reason: 'unknown_zone' };
  }
  if (!evidence.observedPorts.includes(port)) {
    return { ok: false, reason: 'unobserved_port' };
  }
  return { ok: true, reason: null };
}

// ------------------------------------------------------------------ rules

export interface RuleCheckInput {
  action: RuleAction;
  /** The stored edges the rule would remove or invalidate, as named
   *  by the operator. The page builds this list: a deny names the
   *  ALLOWS edge for its zones + port plus any LISTENS_ON edges it
   *  would isolate; an allow names none (it permits, it does not
   *  cut). */
  edgeIds: string[];
}

export interface RuleCheck {
  status: 'draft' | 'refused';
  refuseReason: RefusalReason | null;
  edgeIds: string[];
  findingsClosed: string[];
  verdict: RuleVerdict;
  verdictReason: string;
}

/** A microsegmentation rule as a P5 candidate control, design §4.
 *  Findings closed are the P3 findings whose chains contain one of
 *  the edge_ids, computed from the real finding chains. A deny with
 *  no edge is refused as vacuous; a rule naming an edge no stored
 *  record grounds is refused as ungrounded. A grounded draft's
 *  recovery verdict is unknown (unmappable_effect): the atom
 *  mapping needs the engine's atom evaluation, which runs
 *  server-side in the P5 propose path. The page never assigns
 *  preserves or breaks itself. */
export function deriveRuleCheck(
  input: RuleCheckInput,
  storedEdgeIds: Set<string>,
  findings: ExposureFinding[],
): RuleCheck {
  const edgeIds = [...input.edgeIds];
  if (input.action === 'deny' && edgeIds.length === 0) {
    return {
      status: 'refused', refuseReason: 'vacuous', edgeIds: [],
      findingsClosed: [], verdict: 'unknown',
      verdictReason: 'a deny rule with no edge closes nothing',
    };
  }
  const ungrounded = edgeIds.filter(id => !storedEdgeIds.has(id));
  if (ungrounded.length > 0) {
    return {
      status: 'refused', refuseReason: 'ungrounded_edge', edgeIds: [],
      findingsClosed: [], verdict: 'unknown',
      verdictReason: `no stored edge grounds ${ungrounded[0]}`,
    };
  }
  const findingsClosed: string[] = [];
  for (const finding of findings) {
    const chain = finding.chainEdgeIds ?? [];
    if (edgeIds.some(id => chain.includes(id))) findingsClosed.push(finding.id);
  }
  findingsClosed.sort();
  return {
    status: 'draft', refuseReason: null, edgeIds,
    findingsClosed, verdict: 'unknown',
    verdictReason: 'unmappable_effect: the recovery check runs server-side in the P5 propose path; this draft is not active',
  };
}

/** The stored edge ids a rule may cite: derived LISTENS_ON edges
 *  plus declared ALLOWS edges. */
export function storedEdgeIdsFor(
  listensOn: ListensOnEdge[],
  allows: AllowsDraft[],
): Set<string> {
  const ids = new Set<string>();
  for (const edge of listensOn) ids.add(edge.id);
  for (const draft of allows) ids.add(allowsEdgeId(draft));
  return ids;
}

// ---------------------------------------------------------------- coverage

export interface MicroCoverage {
  interfaces: number;
  listeners: number;
  listensOnEdges: number;
  unzonedListeners: number;
  zones: number;
  allowsEdges: number;
  rules: number;
  rulesRefused: number;
  findings: number;
  findingsClosed: number;
  observed: number;
  declared: number;
  inferred: number;
  unknown: number;
  staleEdges: number;
  resourceIssues: number;
  graphNodes: { interfaces: number; listeners: number };
}

export function deriveCoverage(
  evidence: NetworkEvidence,
  listensOn: { edges: ListensOnEdge[]; unzoned: UnzonedListener[] },
  zones: ZoneDraft[],
  allows: AllowsDraft[],
  rules: MicroRule[],
  findings: ExposureFinding[],
  graph: SecurityGraph | null,
): MicroCoverage {
  let staleEdges = 0;
  for (const edge of asArray<GraphEdge>(graph?.edges)) {
    if (edge?.freshness === 'stale') staleEdges += 1;
  }
  const findingsClosed = new Set(rules.flatMap(r => r.findingsClosed)).size;
  return {
    interfaces: evidence.interfaces.length,
    listeners: evidence.listeners.length,
    listensOnEdges: listensOn.edges.length,
    unzonedListeners: listensOn.unzoned.length,
    zones: zones.length,
    allowsEdges: allows.length,
    rules: rules.filter(r => r.status === 'draft').length,
    rulesRefused: rules.filter(r => r.status === 'refused').length,
    findings: findings.length,
    findingsClosed,
    observed: evidence.interfaces.length + evidence.listeners.length + listensOn.edges.length,
    declared: zones.length + allows.length + rules.filter(r => r.status === 'draft').length,
    inferred: 0,
    unknown: listensOn.unzoned.length + rules.filter(r => r.status === 'draft' && r.verdict === 'unknown').length,
    staleEdges,
    resourceIssues: evidence.issues.length,
    graphNodes: evidence.graphNodes,
  };
}

/** The zone subgraph for DependencyGraph: LISTENER and
 *  NETWORK_INTERFACE nodes with the derived LISTENS_ON edges.
 *  Zones are NOT nodes (D5) — they are groupings, shown in the
 *  zones table and as the edge labels' zone assignment. ALLOWS
 *  edges are declared connectivity between zones, not graph edges,
 *  and are shown in their own table, never drawn as edges between
 *  nodes that do not exist. */
export function zoneSubgraph(
  evidence: NetworkEvidence,
  listensOn: { edges: ListensOnEdge[]; unzoned: UnzonedListener[] },
  zones: ZoneDraft[],
): { nodes: DsGraphNode[]; edges: DsGraphEdge[] } {
  const nodes: DsGraphNode[] = [];
  const edges: DsGraphEdge[] = [];
  const zoneOfInterface = new Map<string, string>();
  for (const zone of zones) {
    for (const prefix of zone.prefixes) {
      for (const iface of evidence.interfaces) {
        if (iface.prefixes.includes(prefix)) zoneOfInterface.set(iface.id, zone.name);
      }
    }
  }
  for (const iface of evidence.interfaces) {
    const zone = zoneOfInterface.get(iface.id);
    nodes.push({
      id: iface.id,
      label: zone ? `${iface.name} · ${zone}` : iface.name,
      kind: iface.loopback ? 'Loopback interface' : 'Interface',
      tone: iface.up ? 'good' : 'warn',
      detail: iface.prefixes.join(', '),
    });
  }
  const zonedListeners = new Set(listensOn.edges.map(e => e.listenerId));
  for (const listener of evidence.listeners) {
    const zoned = zonedListeners.has(listener.id);
    nodes.push({
      id: listener.id,
      label: `${listener.address}:${listener.port}`,
      kind: listener.binding === 'wildcard' ? 'Wildcard listener' : 'Listener',
      tone: zoned ? 'good' : 'warn',
      detail: `${listener.binding} · ${listener.scope}`,
    });
  }
  for (const edge of listensOn.edges) {
    edges.push({
      source: edge.listenerId, target: edge.interfaceId,
      kind: edge.wildcard ? 'LISTENS_ON · wildcard' : 'LISTENS_ON',
    });
  }
  return { nodes, edges };
}

export function zoneName(zones: ZoneDraft[], id: string): string {
  return zones.find(z => z.id === id)?.name ?? id;
}

export function verdictLabel(rule: MicroRule): string {
  if (rule.status === 'refused') return `Refused — ${rule.refuseReason ?? 'refused'}`;
  if (rule.verdict === 'unknown') return 'Unknown — pending P5 check';
  if (rule.verdict === 'breaks') return 'Breaks recovery — violation, not a policy';
  return 'Preserves recovery';
}

// ------------------------------------------------------------------ page

type TabKey = 'zones' | 'listeners' | 'rules' | 'graph' | 'coverage';

interface SelectedRef {
  kind: 'zone' | 'listener' | 'allows' | 'rule';
  id: string;
}

export default function Microsegmentation({ id, notify, readOnly = false }: {
  id?: string; notify: (message: string) => void; readOnly?: boolean;
}) {
  const [inventories, setInventories] = useState<Snapshot[]>([]);
  const [selectedId, setSelectedId] = useState<string | undefined>(id);
  const [graph, setGraph] = useState<SecurityGraph | null>(null);
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [isOwner, setIsOwner] = useState(false);
  const [loading, setLoading] = useState(true);
  const [graphLoading, setGraphLoading] = useState(false);
  const [error, setError] = useState('');
  const [tab, setTab] = useState<TabKey>('zones');
  const [zones, setZones] = useState<ZoneDraft[]>([]);
  const [allows, setAllows] = useState<AllowsDraft[]>([]);
  const [rules, setRules] = useState<MicroRule[]>([]);
  const [selected, setSelected] = useState<SelectedRef | null>(null);
  const [zoneSearch, setZoneSearch] = useState('');
  const [listenerSearch, setListenerSearch] = useState('');
  const [listenerBinding, setListenerBinding] = useState('all');
  const [ruleSearch, setRuleSearch] = useState('');
  const [ruleVerdict, setRuleVerdict] = useState('all');
  const [zoneNameInput, setZoneNameInput] = useState('');
  const [zonePrefixesInput, setZonePrefixesInput] = useState('');
  const [zoneReasonInput, setZoneReasonInput] = useState('');
  const [zoneFormError, setZoneFormError] = useState('');
  const [allowsSource, setAllowsSource] = useState('');
  const [allowsDest, setAllowsDest] = useState('');
  const [allowsPort, setAllowsPort] = useState('');
  const [allowsReason, setAllowsReason] = useState('');
  const [allowsFormError, setAllowsFormError] = useState('');
  const [ruleSource, setRuleSource] = useState('');
  const [ruleDest, setRuleDest] = useState('');
  const [rulePort, setRulePort] = useState('');
  const [ruleAction, setRuleAction] = useState<RuleAction>('deny');
  const [ruleEdgesInput, setRuleEdgesInput] = useState('');
  const [ruleReason, setRuleReason] = useState('');
  const [ruleFormError, setRuleFormError] = useState('');
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  useEffect(() => { setSelectedId(id); }, [id]);

  const loadGraph = useCallback(async (inventoryId: string, signal?: AbortSignal) => {
    setGraphLoading(true);
    try {
      const [g, s] = await Promise.all([
        api<SecurityGraph>(`/v4/inventories/${encodeURIComponent(inventoryId)}/security-graph`, { signal }),
        api<Snapshot>(`/inventories/${encodeURIComponent(inventoryId)}?summary=true`, { signal }),
      ]);
      if (!mounted.current) return;
      setGraph(g);
      setSnapshot(s);
      setError('');
    } catch (e) {
      if ((e as Error).name !== 'AbortError' && mounted.current) {
        setError((e as Error).message);
      }
    } finally {
      if (mounted.current) setGraphLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void api<{ can_manage_team: boolean }>('/team/access', { signal: controller.signal })
      .then(a => { if (mounted.current) setIsOwner(a.can_manage_team); })
      .catch(() => undefined);
    void api<{ items: Snapshot[] }>('/inventories?limit=50', { signal: controller.signal })
      .then(result => {
        if (!mounted.current) return;
        setInventories(result.items ?? []);
        const first = result.items?.[0]?.id;
        const target = selectedId ?? first;
        if (target) {
          setSelectedId(target);
          void loadGraph(target, controller.signal);
        }
        setLoading(false);
      })
      .catch(e => {
        if ((e as Error).name !== 'AbortError' && mounted.current) {
          setError((e as Error).message);
          setLoading(false);
        }
      });
    return () => controller.abort();
    // Load once on mount; the inventory selector below reloads the graph.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Silent refresh every 5 s while the tab is visible (the Exposure
  // page's rule); on failure the last good graph stays on screen.
  useEffect(() => {
    const refresh = () => {
      if (document.visibilityState === 'visible' && selectedId) void loadGraph(selectedId);
    };
    const timer = window.setInterval(refresh, 5000);
    window.addEventListener('focus', refresh);
    return () => { window.clearInterval(timer); window.removeEventListener('focus', refresh); };
  }, [selectedId, loadGraph]);

  const evidence = useMemo(
    () => deriveNetworkEvidence(snapshot?.payload?.resources ?? [], graph),
    [snapshot, graph],
  );
  const listensOn = useMemo(() => deriveListensOn(evidence), [evidence]);
  const correlation = useMemo(() => graph ? deriveExposureFindings(graph) : null, [graph]);
  const findings: ExposureFinding[] = correlation?.findings ?? [];
  const coverage = useMemo(
    () => deriveCoverage(evidence, listensOn, zones, allows, rules, findings, graph),
    [evidence, listensOn, zones, allows, rules, findings, graph],
  );
  const subgraph = useMemo(() => zoneSubgraph(evidence, listensOn, zones), [evidence, listensOn, zones]);
  const storedEdgeIds = useMemo(
    () => storedEdgeIdsFor(listensOn.edges, allows),
    [listensOn, allows],
  );

  const ownerOnly = readOnly || !isOwner;
  const inventoryName = inventories.find(i => i.id === selectedId)?.name ?? selectedId ?? '—';

  const declareZone = () => {
    const name = zoneNameInput.trim();
    const prefixes = zonePrefixesInput.split(',').map(p => p.trim()).filter(p => p.length > 0);
    const check = validateZone(prefixes, evidence, zones);
    if (!name) { setZoneFormError('A zone needs a name.'); return; }
    if (!check.ok) {
      setZoneFormError(check.reason === 'empty_prefixes'
        ? 'A zone needs at least one observed prefix.'
        : check.reason === 'unobserved_prefix'
          ? `Prefix ${check.prefix} was never observed by a collector, so it cannot be zoned. Refused: unobserved_prefix.`
          : check.reason === 'overlapping_prefix'
            ? `Prefix ${check.prefix} already belongs to zone ${zoneName(zones, check.conflictsWith ?? '')}. Overlap stays refused.`
            : 'This zone was refused.');
      return;
    }
    const draft: ZoneDraft = {
      id: `zone-${zones.length + 1}`, name, prefixes,
      reason: zoneReasonInput.trim() || 'No reason given',
      createdBy: isOwner ? 'owner' : 'operator', createdAt: new Date().toISOString(),
    };
    setZones([...zones, draft]);
    setZoneNameInput(''); setZonePrefixesInput(''); setZoneReasonInput(''); setZoneFormError('');
    notify(`Zone draft "${name}" declared (client-side draft — not stored).`);
  };

  const declareAllows = () => {
    const port = Number(allowsPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      setAllowsFormError('Port must be a number from 1 to 65535.');
      return;
    }
    const check = validateAllows(allowsSource, allowsDest, port, evidence, zones);
    if (!check.ok) {
      setAllowsFormError(check.reason === 'unknown_zone'
        ? 'Both zones must be declared zones first.'
        : `Port ${port} has no observed listener, so no ALLOWS rule may name it. Refused: unobserved_port.`);
      return;
    }
    const draft: AllowsDraft = {
      id: allowsEdgeId({ sourceZoneId: allowsSource, destZoneId: allowsDest, port }),
      sourceZoneId: allowsSource, destZoneId: allowsDest, port,
      reason: allowsReason.trim() || 'No reason given',
      createdBy: isOwner ? 'owner' : 'operator', createdAt: new Date().toISOString(),
    };
    setAllows([...allows, draft]);
    setAllowsSource(''); setAllowsDest(''); setAllowsPort(''); setAllowsReason(''); setAllowsFormError('');
    notify(`ALLOWS draft declared: ${zoneName(zones, allowsSource)} → ${zoneName(zones, allowsDest)} on ${port} (client-side draft — not stored).`);
  };

  const draftRule = () => {
    const port = Number(rulePort);
    if (!ruleSource || !ruleDest) {
      setRuleFormError('Select both zones first.');
      return;
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      setRuleFormError('Port must be a number from 1 to 65535.');
      return;
    }
    const extra = ruleEdgesInput.split(',').map(e => e.trim()).filter(e => e.length > 0);
    const allowsId = allowsEdgeId({ sourceZoneId: ruleSource, destZoneId: ruleDest, port });
    // A deny names the ALLOWS edge it revokes plus any LISTENS_ON
    // edges it would isolate; an allow names no edge (it permits).
    const edgeIds = ruleAction === 'deny' ? [allowsId, ...extra] : [];
    const check = deriveRuleCheck({ action: ruleAction, edgeIds }, storedEdgeIds, findings);
    const base: Omit<MicroRule, 'edgeIds' | 'findingsClosed' | 'verdict' | 'verdictReason' | 'status' | 'refuseReason'> = {
      id: `rule-${rules.length + 1}`, sourceZoneId: ruleSource, destZoneId: ruleDest, port,
      action: ruleAction, reason: ruleReason.trim() || 'No reason given',
      createdBy: isOwner ? 'owner' : 'operator', createdAt: new Date().toISOString(),
    };
    if (check.status === 'refused') {
      const refused: MicroRule = {
        ...base, edgeIds: [], findingsClosed: [], verdict: 'unknown',
        verdictReason: check.verdictReason, status: 'refused',
        refuseReason: check.refuseReason ?? 'vacuous',
      };
      setRules([...rules, refused]);
      setRuleFormError(check.refuseReason === 'vacuous'
        ? 'A deny rule with no edge closes nothing. Refused: vacuous.'
        : `${check.verdictReason}. Refused: ungrounded_edge.`);
      return;
    }
    const draft: MicroRule = {
      ...base, edgeIds: check.edgeIds, findingsClosed: check.findingsClosed,
      verdict: check.verdict, verdictReason: check.verdictReason, status: 'draft',
    };
    setRules([...rules, draft]);
    setRuleSource(''); setRuleDest(''); setRulePort(''); setRuleEdgesInput(''); setRuleReason(''); setRuleFormError('');
    notify(`Rule draft recorded: ${ruleAction} ${zoneName(zones, ruleSource)} → ${zoneName(zones, ruleDest)} on ${port} (verdict unknown — pending the P5 check; not active).`);
  };

  const filteredZones = zones.filter(z =>
    !zoneSearch || `${z.name} ${z.prefixes.join(' ')} ${z.reason}`.toLowerCase().includes(zoneSearch.toLowerCase()));
  const filteredListeners = evidence.listeners.filter(l =>
    (listenerBinding === 'all' || l.binding === listenerBinding)
    && (!listenerSearch || `${l.address}:${l.port} ${l.binding} ${l.scope}`.toLowerCase().includes(listenerSearch.toLowerCase())));
  const filteredRules = rules.filter(r =>
    (ruleVerdict === 'all'
      || (ruleVerdict === 'refused' && r.status === 'refused')
      || (ruleVerdict === 'unknown' && r.status === 'draft' && r.verdict === 'unknown')
      || (ruleVerdict === 'breaks' && r.verdict === 'breaks'))
    && (!ruleSearch || `${zoneName(zones, r.sourceZoneId)} ${zoneName(zones, r.destZoneId)} ${r.port} ${r.action} ${r.reason}`.toLowerCase().includes(ruleSearch.toLowerCase())));

  const selectedZone = selected?.kind === 'zone' ? zones.find(z => z.id === selected.id) ?? null : null;
  const selectedListener = selected?.kind === 'listener' ? evidence.listeners.find(l => l.id === selected.id) ?? null : null;
  const selectedAllows = selected?.kind === 'allows' ? allows.find(a => a.id === selected.id) ?? null : null;
  const selectedRule = selected?.kind === 'rule' ? rules.find(r => r.id === selected.id) ?? null : null;

  if (loading) return <div className="page-loading"><Spinner text="Opening microsegmentation" /></div>;
  if (error && !graph) return <>
    <PageHeading title="Microsegmentation" />
    <ErrorState message={error} onRetry={() => selectedId && void loadGraph(selectedId)} />
  </>;
  if (!inventories.length) {
    return <>
      <PageHeading title="Microsegmentation" />
      <EmptyState title="No inventory" description="Collect or import network evidence." />
    </>;
  }

  const graphError = graph && (graph.schema_version !== SUPPORTED_SCHEMA_VERSION || graph.scope !== SUPPORTED_SCOPE)
    ? `Unsupported graph response (schema ${String(graph.schema_version)}, scope ${String(graph.scope)}). This page reads schema ${SUPPORTED_SCHEMA_VERSION} scope ${SUPPORTED_SCOPE}.`
    : null;

  return <>
    <PageHeading
      title="Microsegmentation"
      action={<button className="button" type="button" onClick={() => selectedId && void loadGraph(selectedId)} disabled={graphLoading}>
        <RefreshCw size={15} className={graphLoading ? 'spin' : ''} /> Refresh graph
      </button>}
    />
    <ErrorBanner message={error || graphError || ''} onRetry={selectedId ? () => void loadGraph(selectedId) : undefined} />
    <div className="toolbar">
      <label className="inline-select">Inventory
        <select aria-label="Inventory" value={selectedId ?? ''} onChange={e => {
          setSelectedId(e.target.value);
          setSelected(null);
          void loadGraph(e.target.value);
        }}>
          {inventories.map(i => <option key={i.id} value={i.id}>{i.name}</option>)}
        </select>
      </label>
      <span className="muted small">Inventory: {inventoryName}{snapshot?.payload?.collected_at ? ` · collected ${date(snapshot.payload.collected_at)}` : ''}</span>
    </div>
    {selectedId && <PolicyProposals key={selectedId} inventoryId={selectedId} readOnly={readOnly} />}
    <div className="metrics compact-metrics">
      <div className="metric"><span>Zones (drafts)</span><strong>{coverage.zones}</strong></div>
      <div className="metric"><span>Listeners observed</span><strong>{coverage.listeners}</strong></div>
      <div className="metric"><span>LISTENS_ON edges</span><strong>{coverage.listensOnEdges}</strong></div>
      <div className={`metric ${coverage.unzonedListeners ? 'metric-warn' : ''}`}><span>Unzoned listeners</span><strong>{coverage.unzonedListeners}</strong></div>
      <div className="metric"><span>Rules (drafts)</span><strong>{coverage.rules}</strong></div>
      <div className="metric"><span>Findings closed</span><strong>{coverage.findingsClosed}</strong></div>
    </div>

    <Panel>
      <Tabs tabs={[
        { key: 'zones', name: 'Zones', count: filteredZones.length },
        { key: 'listeners', name: 'Listeners', count: filteredListeners.length },
        { key: 'rules', name: 'Rules', count: filteredRules.length },
        { key: 'graph', name: 'Zone graph', count: subgraph.nodes.length },
        { key: 'coverage', name: 'Coverage & assumptions' },
      ]} active={tab} onChange={key => setTab(key as TabKey)} />

      {tab === 'zones' && <>
        <Panel title="Zones" subtitle={`${filteredZones.length} of ${zones.length} declared zones — each a grouping of observed prefixes only (D1, D2).`}>
          <Toolbar
            search={{ value: zoneSearch, onChange: setZoneSearch, placeholder: 'Search zones' }}
            resultCount={`${filteredZones.length} of ${zones.length}`}
          />
          {graphLoading ? <div className="panel-padding"><Spinner text="Refreshing graph" /></div> : <DataTable<ZoneDraft> columns={[
            { key: 'name', header: 'Zone', render: z => <><strong>{z.name}</strong><small>draft · by {z.createdBy}</small></>, sortValue: z => z.name },
            { key: 'prefixes', header: 'Observed prefixes', render: z => <small>{z.prefixes.join(', ')}</small> },
            { key: 'interfaces', header: 'Interfaces', render: z => <small>{evidence.interfaces.filter(i => i.prefixes.some(p => z.prefixes.includes(p))).map(i => i.name).join(', ') || '—'}</small> },
            { key: 'reason', header: 'Reason', render: z => <small>{short(z.reason, 60)}</small> },
            { key: 'open', header: '', render: z => <button className="text-button" type="button" onClick={() => setSelected({ kind: 'zone', id: z.id })}>Inspect</button> },
          ]} rows={filteredZones}
            emptyTitle={zones.length ? 'No matching zones' : 'No zones declared'}
            emptyDescription={zones.length ? 'Try a different search.' : 'Declare a zone below. Loopback gets no default zone — the operator declares it (D2).'}
          />}
        </Panel>
        <Panel title="Declare a zone" subtitle="Owner-only (D6). A zone names only observed prefixes; overlap stays refused (D1).">
          {ownerOnly
            ? <p className="muted small" role="note">Only the workspace owner can declare zones. Collaborators can inspect the evidence.</p>
            : <>
              <div className="form-grid">
                <label className="field"><span>Zone name</span><input value={zoneNameInput} onChange={e => setZoneNameInput(e.target.value)} placeholder="e.g. loopback-zone" /></label>
                <label className="field"><span>Observed prefixes (comma-separated)</span><input value={zonePrefixesInput} onChange={e => setZonePrefixesInput(e.target.value)} placeholder="e.g. 127.0.0.1/8" /></label>
                <label className="field"><span>Reason</span><input value={zoneReasonInput} onChange={e => setZoneReasonInput(e.target.value)} placeholder="Why this grouping exists" /></label>
              </div>
              <p className="muted small">Observed prefixes in this inventory: {evidence.observedPrefixes.join(', ') || 'none recorded'}.</p>
              {zoneFormError && <p className="error-text" role="alert">{zoneFormError}</p>}
              <button className="button primary" type="button" onClick={declareZone}>Declare zone</button>
            </>}
        </Panel>
        <Panel title="Unzoned listeners" subtitle="Listeners whose address matches no observed prefix. Reported, never assigned by guess.">
          {listensOn.unzoned.length ? <DataTable<{ id: string; listenerId: string; listenerLabel: string; reason: 'no_matching_interface' }> columns={[
            { key: 'listener', header: 'Listener', render: u => <strong>{u.listenerLabel}</strong> },
            { key: 'reason', header: 'Reason', render: u => <StatusBadge value={u.reason} label={u.reason} /> },
          ]} rows={listensOn.unzoned.map(u => ({ ...u, id: u.listenerId }))}
            emptyTitle="No unzoned listeners" emptyDescription="Every observed listener matches an observed prefix."
          /> : <p className="muted small">No unzoned listeners — every observed listener matches an observed prefix.</p>}
        </Panel>
      </>}

      {tab === 'listeners' && <>
        <Panel title="Listeners" subtitle={`${filteredListeners.length} of ${evidence.listeners.length} observed listeners — the collection process only (lsof, system_lsof). The list is not a complete inventory of listening services.`}>
          <Toolbar
            search={{ value: listenerSearch, onChange: setListenerSearch, placeholder: 'Search listeners' }}
            filters={<SelectFilter label="Binding" value={listenerBinding} onChange={setListenerBinding} options={[
              { value: 'all', label: 'All bindings' },
              { value: 'wildcard', label: 'Wildcard' },
              { value: 'loopback', label: 'Loopback' },
              { value: 'specific', label: 'Specific' },
            ]} />}
            resultCount={`${filteredListeners.length} of ${evidence.listeners.length}`}
          />
          {graphLoading ? <div className="panel-padding"><Spinner text="Refreshing graph" /></div> : <DataTable<NetworkListener> columns={[
            { key: 'endpoint', header: 'Endpoint', render: l => <><strong>{l.address}:{l.port}</strong><small>{l.id}</small></>, sortValue: l => `${l.address}:${l.port}` },
            { key: 'binding', header: 'Binding', render: l => <StatusBadge value={l.binding} /> },
            { key: 'zone', header: 'Zone', render: l => {
              const edges = listensOn.edges.filter(e => e.listenerId === l.id);
              if (!edges.length) return <small>Unzoned — no_matching_interface</small>;
              return <small>{edges.map(e => `${e.interfaceName}${e.wildcard ? ' (wildcard)' : ''}`).join(', ')}</small>;
            } },
            { key: 'scope', header: 'Scope', render: l => <small>{l.scope} · {l.evidenceSource}</small> },
            { key: 'open', header: '', render: l => <button className="text-button" type="button" onClick={() => setSelected({ kind: 'listener', id: l.id })}>Inspect</button> },
          ]} rows={filteredListeners}
            emptyTitle={evidence.listeners.length ? 'No matching listeners' : 'No listeners observed'}
            emptyDescription={evidence.listeners.length ? 'Try a different search or binding.' : 'The collector observed no TCP listeners for the collection process in this inventory.'}
          />}
        </Panel>
        {evidence.issues.length > 0 && <Panel title="Unreadable network records" subtitle="Records that claim to be network evidence but cannot be read. Counted, never silently used.">
          <DataTable<{ id: string; reason: string }> columns={[
            { key: 'id', header: 'Record', render: r => <small>{short(r.id)}</small> },
            { key: 'reason', header: 'Reason', render: r => <small>{r.reason}</small> },
          ]} rows={evidence.issues}
            emptyTitle="No unreadable records" emptyDescription="Every network record parsed."
          />
        </Panel>}
      </>}

      {tab === 'rules' && <>
        <Panel title="Declared connectivity (ALLOWS)" subtitle={`${allows.length} declared zone-to-zone allowances. Absence of an ALLOWS edge is unknown, never deny (D3).`}>
          {allows.length ? <DataTable<AllowsDraft> columns={[
            { key: 'from', header: 'From zone', render: a => <strong>{zoneName(zones, a.sourceZoneId)}</strong> },
            { key: 'to', header: 'To zone', render: a => <strong>{zoneName(zones, a.destZoneId)}</strong> },
            { key: 'port', header: 'Port', render: a => <span className="mono">{a.port}</span> },
            { key: 'reason', header: 'Reason', render: a => <small>{short(a.reason, 60)}</small> },
            { key: 'open', header: '', render: a => <button className="text-button" type="button" onClick={() => setSelected({ kind: 'allows', id: a.id })}>Inspect</button> },
          ]} rows={allows}
            emptyTitle="No declared connectivity" emptyDescription="Declare an ALLOWS edge below. Pairs with no declaration are unknown — not blocked, not allowed."
          /> : <p className="muted small">No declared connectivity. Pairs with no declaration are unknown — not blocked, not allowed.</p>}
        </Panel>
        <Panel title="Declare connectivity (ALLOWS)" subtitle="Owner-only (D6). The port must be an observed listener port (D4).">
          {ownerOnly
            ? <p className="muted small" role="note">Only the workspace owner can declare connectivity. Collaborators can inspect the evidence.</p>
            : <>
              <div className="form-grid">
                <label className="field"><span>From zone</span><select value={allowsSource} onChange={e => setAllowsSource(e.target.value)}>
                  <option value="">Select a zone</option>
                  {zones.map(z => <option key={z.id} value={z.id}>{z.name}</option>)}
                </select></label>
                <label className="field"><span>To zone</span><select value={allowsDest} onChange={e => setAllowsDest(e.target.value)}>
                  <option value="">Select a zone</option>
                  {zones.map(z => <option key={z.id} value={z.id}>{z.name}</option>)}
                </select></label>
                <label className="field"><span>Port</span><input value={allowsPort} onChange={e => setAllowsPort(e.target.value)} inputMode="numeric" placeholder="e.g. 8021" /></label>
                <label className="field"><span>Reason</span><input value={allowsReason} onChange={e => setAllowsReason(e.target.value)} placeholder="Why this allowance exists" /></label>
              </div>
              <p className="muted small">Observed listener ports in this inventory: {evidence.observedPorts.join(', ') || 'none recorded'}.</p>
              {allowsFormError && <p className="error-text" role="alert">{allowsFormError}</p>}
              <button className="button primary" type="button" onClick={declareAllows} disabled={!zones.length}>Declare ALLOWS</button>
            </>}
        </Panel>
        <Panel title="Rules" subtitle={`${filteredRules.length} of ${rules.length} rules — drafts (D7). A rule is a P5 candidate control: a cut naming its edges and the findings it closes. A rule that breaks a recovery plan is a violation, not a policy.`}>
          <Toolbar
            search={{ value: ruleSearch, onChange: setRuleSearch, placeholder: 'Search rules' }}
            filters={<SelectFilter label="Verdict" value={ruleVerdict} onChange={setRuleVerdict} options={[
              { value: 'all', label: 'All verdicts' },
              { value: 'unknown', label: 'Unknown' },
              { value: 'breaks', label: 'Breaks recovery' },
              { value: 'refused', label: 'Refused' },
            ]} />}
            resultCount={`${filteredRules.length} of ${rules.length}`}
          />
          {rules.length ? <DataTable<MicroRule> columns={[
            { key: 'rule', header: 'Rule', render: r => <><strong>{r.action} {zoneName(zones, r.sourceZoneId)} → {zoneName(zones, r.destZoneId)}:{r.port}</strong><small>{r.id} · by {r.createdBy}</small></>, sortValue: r => r.id },
            { key: 'verdict', header: 'Verdict', render: r => <StatusBadge value={verdictLabel(r)} label={verdictLabel(r)} /> },
            { key: 'closed', header: 'Findings closed', render: r => <>{r.findingsClosed.length}<small>{r.findingsClosed.length ? r.findingsClosed.join(', ') : 'no finding chain contains these edges'}</small></> },
            { key: 'edges', header: 'Edges', render: r => <small>{r.edgeIds.join(', ') || '—'}</small> },
            { key: 'open', header: '', render: r => <button className="text-button" type="button" onClick={() => setSelected({ kind: 'rule', id: r.id })}>Inspect</button> },
          ]} rows={filteredRules}
            emptyTitle="No matching rules" emptyDescription="Try a different search or verdict."
          /> : <p className="muted small">No rules drafted. Draft a rule below — it stays a client-side draft until the P5 check runs server-side.</p>}
        </Panel>
        <Panel title="Draft a rule" subtitle="Owner-only (D6). A deny revokes the ALLOWS edge for the chosen zones and port; an allow permits and cuts nothing.">
          {ownerOnly
            ? <p className="muted small" role="note">Only the workspace owner can draft rules. Collaborators can inspect the evidence.</p>
            : <>
              <div className="form-grid">
                <label className="field"><span>From zone</span><select value={ruleSource} onChange={e => setRuleSource(e.target.value)}>
                  <option value="">Select a zone</option>
                  {zones.map(z => <option key={z.id} value={z.id}>{z.name}</option>)}
                </select></label>
                <label className="field"><span>To zone</span><select value={ruleDest} onChange={e => setRuleDest(e.target.value)}>
                  <option value="">Select a zone</option>
                  {zones.map(z => <option key={z.id} value={z.id}>{z.name}</option>)}
                </select></label>
                <label className="field"><span>Port</span><input value={rulePort} onChange={e => setRulePort(e.target.value)} inputMode="numeric" placeholder="e.g. 8021" /></label>
                <label className="field"><span>Action</span><select value={ruleAction} onChange={e => setRuleAction(e.target.value as RuleAction)}>
                  <option value="deny">Deny</option>
                  <option value="allow">Allow</option>
                </select></label>
                <label className="field"><span>Extra edge ids to cut (comma-separated, optional)</span><input value={ruleEdgesInput} onChange={e => setRuleEdgesInput(e.target.value)} disabled={ruleAction === 'allow'} placeholder="e.g. listens-on:127.0.0.1:8021:lo0" /></label>
                <label className="field"><span>Reason</span><input value={ruleReason} onChange={e => setRuleReason(e.target.value)} placeholder="Why this rule exists" /></label>
              </div>
              <p className="muted small">An allow permits — it cuts no edge, so the extra-edges field is disabled. A deny with no edge is refused as vacuous; a rule naming an unstored edge is refused as ungrounded. Grounded drafts stay verdict unknown until the P5 check runs server-side.</p>
              {ruleFormError && <p className="error-text" role="alert">{ruleFormError}</p>}
              <button className="button primary" type="button" onClick={draftRule} disabled={!zones.length}>Draft rule</button>
            </>}
        </Panel>
      </>}

      {tab === 'graph' && <>
        <Panel title="Zone graph" subtitle="The derived LISTENS_ON subgraph: listeners to the interfaces they bind, over observed prefixes. Zones are groupings, not nodes (D5) — the zone name rides on its interfaces. ALLOWS edges are declared connectivity between zones and are listed in the Rules tab, never drawn as edges between nodes that do not exist.">
          <DependencyGraph
            nodes={subgraph.nodes}
            edges={subgraph.edges}
            selectedId={selected?.kind === 'listener' || selected?.kind === 'zone' ? selected.id : undefined}
            onSelect={node => {
              if (evidence.listeners.some(l => l.id === node.id)) setSelected({ kind: 'listener', id: node.id });
              else if (evidence.interfaces.some(i => i.id === node.id)) setSelected(null);
            }}
            title="LISTENS_ON subgraph"
          />
          <p className="muted small">No traffic is drawn: nothing observes traffic. A listener with no edge is unzoned (see the Zones tab).</p>
        </Panel>
      </>}

      {tab === 'coverage' && <>
        <Panel title="Coverage & assumptions" subtitle="What this page knows, what it does not, and the labels on every number.">
          <div className="metrics compact-metrics">
            <div className="metric"><span>Observed</span><strong>{coverage.observed}</strong></div>
            <div className="metric"><span>Declared (drafts)</span><strong>{coverage.declared}</strong></div>
            <div className="metric"><span>Inferred</span><strong>{coverage.inferred}</strong></div>
            <div className="metric"><span>Unknown</span><strong>{coverage.unknown}</strong></div>
            <div className={`metric ${coverage.staleEdges ? 'metric-warn' : ''}`}><span>Stale graph edges</span><strong>{coverage.staleEdges}</strong></div>
            <div className={`metric ${coverage.resourceIssues ? 'metric-warn' : ''}`}><span>Unreadable records</span><strong>{coverage.resourceIssues}</strong></div>
          </div>
          <p><strong>Observed</strong> — collector records: {coverage.interfaces} interfaces, {coverage.listeners} listeners, {coverage.listensOnEdges} derived LISTENS_ON edges. <strong>Declared</strong> — operator drafts: {coverage.zones} zones, {coverage.allowsEdges} ALLOWS edges, {coverage.rules} draft rules. <strong>Inferred</strong> — none; this page infers nothing. <strong>Unknown</strong> — {coverage.unzonedListeners} unzoned listeners and {coverage.rules} draft rules whose recovery verdict is unknown.</p>
          <p><strong>Graph nodes.</strong> The security graph carries {coverage.graphNodes.interfaces} network_interface nodes and {coverage.graphNodes.listeners} service nodes for this inventory. The inventory payload is authoritative for prefixes and endpoints.</p>
          <p><strong>Modeled statement.</strong> {MODELED_STATEMENT}</p>
          <p><strong>What this page refuses.</strong> No inferred topology; no guessed reachability — a pair with no ALLOWS edge is unknown, never blocked; no score, no zone rating; no traffic data; no claim a workload is protected or exposed. A rule that breaks a recovery plan is a violation, not a policy, and is shown as rejected.</p>
          <p><strong>Scope.</strong> Listeners are observed for the collection process only (lsof, system_lsof, 5 s timeout, at most 16 PIDs and 256 sockets). The list is not a complete inventory of listening services. The listener read mechanism is a MacBook verification item before build (D8). Drafts are client-side only (D7) and are lost on reload until the server store lands.</p>
          <JsonView value={graph ? { schema_version: graph.schema_version, scope: graph.scope, as_of: graph.as_of, coverage: graph.coverage, attribution: graph.attribution } : null} title="Graph evidence" />
        </Panel>
      </>}
    </Panel>

    {(selectedZone || selectedListener || selectedAllows || selectedRule) && <Panel title="Inspector" action={<button className="text-button" type="button" onClick={() => setSelected(null)}>Clear selection</button>}>
      {selectedZone && <>
        <p><strong>Zone draft {selectedZone.name}</strong> — declared by {selectedZone.createdBy} at {date(selectedZone.createdAt)}.</p>
        <p>Prefixes: {selectedZone.prefixes.join(', ')}</p>
        <p>Interfaces: {evidence.interfaces.filter(i => i.prefixes.some(p => selectedZone.prefixes.includes(p))).map(i => i.name).join(', ') || 'none'}</p>
        <p>Reason: {selectedZone.reason}</p>
        <p className="muted small">Draft only (D7) — not stored, not in force.</p>
        <JsonView value={selectedZone} title="Zone draft" />
      </>}
      {selectedListener && <>
        <p><strong>Listener {selectedListener.address}:{selectedListener.port}</strong> — {selectedListener.binding} bind, {selectedListener.scope}, {selectedListener.evidenceSource}.</p>
        <p>LISTENS_ON: {listensOn.edges.filter(e => e.listenerId === selectedListener.id).map(e => `${e.interfaceName}${e.wildcard ? ' (wildcard)' : ''}`).join(', ') || 'unzoned — no_matching_interface'}</p>
        <JsonView value={selectedListener} title="Listener record" />
      </>}
      {selectedAllows && <>
        <p><strong>ALLOWS {zoneName(zones, selectedAllows.sourceZoneId)} → {zoneName(zones, selectedAllows.destZoneId)}:{selectedAllows.port}</strong> — declared by {selectedAllows.createdBy} at {date(selectedAllows.createdAt)}.</p>
        <p>Reason: {selectedAllows.reason}</p>
        <p className="muted small">A declaration about permission, not a statement that any connection happened. Draft only (D7).</p>
        <JsonView value={selectedAllows} title="ALLOWS draft" />
      </>}
      {selectedRule && <>
        <p><strong>Rule {selectedRule.action} {zoneName(zones, selectedRule.sourceZoneId)} → {zoneName(zones, selectedRule.destZoneId)}:{selectedRule.port}</strong> — {verdictLabel(selectedRule)}.</p>
        <p>Edges: {selectedRule.edgeIds.join(', ') || '—'}</p>
        <p>Findings closed: {selectedRule.findingsClosed.length ? selectedRule.findingsClosed.join(', ') : 'none — no finding chain contains these edges'}</p>
        <p>Verdict reason: {selectedRule.verdictReason}</p>
        <p>Reason: {selectedRule.reason}</p>
        <p className="muted small">{selectedRule.status === 'refused' ? 'Refused before ranking — not a policy.' : 'Draft only (D7) — not active, not in force.'}</p>
        <JsonView value={selectedRule} title="Rule draft" />
      </>}
    </Panel>}
  </>;
}
