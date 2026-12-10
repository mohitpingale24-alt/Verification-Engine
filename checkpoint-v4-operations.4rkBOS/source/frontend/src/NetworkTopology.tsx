import { useEffect, useState } from 'react';
import { api } from './api';
import {
  DataTable, date, DependencyGraph, ErrorBanner, PageHeading, Panel, Spinner, label,
  type GraphEdge, type GraphNode,
} from './components';
import { type SecurityGraph, type GraphNode as EvidenceNode } from './IdentitySecurity';
import type { Snapshot } from './types';

const networkKinds = new Set(['interface_configuration', 'tcp_listener', 'internal_docker_network', 'docker_attachment']);

export function networkEvidence(graph: SecurityGraph | null) {
  const resources = (graph?.nodes ?? []).filter(node => node?.type === 'RESOURCE'
    && networkKinds.has(String(node.attributes?.observation)));
  const observedKinds = new Map(resources.map(node => [node.id, node.attributes?.observation]));
  const evidence = (graph?.edges ?? []).filter(edge => edge?.type === 'CONTAINS'
    && edge.status === 'active' && edge.provenance?.classification === 'observed'
    && edge.source?.type === 'RESOURCE' && edge.target?.type === 'RESOURCE'
    && observedKinds.get(edge.source.id) === 'internal_docker_network'
    && observedKinds.get(edge.target.id) === 'docker_attachment');
  const sources = new Set((graph?.edges ?? []).filter(edge => edge?.type === 'COLLECTED_FROM'
    && edge.status === 'active' && edge.provenance?.evidence_kind === 'collection_run'
    && edge.source?.type === 'RESOURCE' && observedKinds.has(edge.source.id) && edge.target?.type === 'DATA_SOURCE')
    .map(edge => edge.target.id));
  return { resources, evidence, sources };
}

function endpoint(node: EvidenceNode) {
  const attributes = node.attributes;
  if (attributes?.observation === 'tcp_listener') {
    const address = String(attributes.address);
    return `${address.includes(':') ? `[${address}]` : address}:${attributes.port}`;
  }
  if (Array.isArray(attributes?.prefixes)) return attributes.prefixes.join(', ') || '—';
  return '—';
}

export default function NetworkTopology({ id }: { id?: string }) {
  const [inventories, setInventories] = useState<Snapshot[]>([]);
  const [inventory, setInventory] = useState(id ?? '');
  const [graph, setGraph] = useState<SecurityGraph | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    api<{ items: Snapshot[] }>('/inventories?limit=100', { signal: controller.signal })
      .then(result => setInventories(result.items))
      .catch(failure => { if (!controller.signal.aborted) setError(failure.message); });
    return () => controller.abort();
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    setGraph(null);
    setSelected(null);
    if (!inventory) return;
    setBusy(true);
    setError('');
    api<SecurityGraph>(`/v4/inventories/${encodeURIComponent(inventory)}/security-graph`, { signal: controller.signal })
      .then(setGraph)
      .catch(failure => { if (!controller.signal.aborted) setError(failure.message); })
      .finally(() => { if (!controller.signal.aborted) setBusy(false); });
    return () => controller.abort();
  }, [inventory]);
  const { resources, evidence, sources } = networkEvidence(graph);
  const query = search.trim().toLowerCase();
  const rows = resources.filter(node => (!filter || node.attributes?.observation === filter)
    && [node.id, node.label, endpoint(node)].some(value => value?.toLowerCase().includes(query)));
  const visible = new Set(rows.map(row => row.id));
  const nodes: GraphNode[] = rows.map(node => ({
    id: node.id, label: node.label ?? node.id, kind: label(String(node.attributes?.observation)), detail: endpoint(node),
  }));
  const edges: GraphEdge[] = evidence.filter(edge => visible.has(edge.source.id) && visible.has(edge.target.id))
    .map(edge => ({ source: edge.source.id, target: edge.target.id, kind: `Contains · ${label(edge.freshness)}` }));
  return <>
    <PageHeading title="Network Topology" />
    <ErrorBanner message={error} />
    <Panel title="Observed configuration">
      <div className="panel-padding form-grid">
        <label>Inventory
          <select value={inventory} onChange={event => { setInventory(event.target.value); setBusy(false); }}>
            <option value="">Choose an inventory</option>
            {inventories.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select>
        </label>
        <label>Observation
          <select value={filter} onChange={event => setFilter(event.target.value)}>
            <option value="">All observations</option>
            {[...networkKinds].map(kind => <option key={kind} value={kind}>{label(kind)}</option>)}
          </select>
        </label>
        <label>Search<input type="search" value={search} onChange={event => setSearch(event.target.value)} /></label>
      </div>
      {busy && <Spinner text="Loading saved topology" />}
      {graph && <>
        <p className="panel-padding">Inventory collected {graph.inventory.collected_at ? date(graph.inventory.collected_at) : 'at an unknown time'} · {sources.size} sources · Reachability unknown</p>
        <DataTable<EvidenceNode> rows={rows} columns={[
          { key: 'resource', header: 'Resource', render: row => row.label ?? row.id },
          { key: 'observation', header: 'Observation', render: row => label(String(row.attributes?.observation)) },
          { key: 'endpoint', header: 'Endpoint or prefix', render: endpoint },
          { key: 'state', header: 'Interface state', render: row => row.attributes?.up === true ? 'Up' : row.attributes?.up === false ? 'Down' : '—' },
        ]} onRowClick={row => setSelected(row.id)} emptyTitle="No matching network observations" />
        {nodes.length > 0 && <DependencyGraph nodes={nodes} edges={edges} selectedId={selected}
          onSelect={node => setSelected(node.id)} title="Saved network evidence" />}
      </>}
    </Panel>
  </>;
}
