import { useMemo, useState } from 'react';
import { ArrowLeft, ArrowRight, Search } from 'lucide-react';
import { Badge, ErrorBanner, Values, label, short } from './components';

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export interface PolicyObservation { observed_tick: number; fields: Record<string, Json[]> }
export interface PolicyBranch { observation: PolicyObservation; target: string }
export interface PolicyNode {
  id: string; phase: 'containment' | 'recovery'; elapsed_ticks: number;
  response_actions_remaining: number; observation: PolicyObservation;
  action: { action: string; actor?: string; resource_id?: string }; branches: PolicyBranch[];
}
export interface PolicyGraph {
  root: string; nodes: PolicyNode[]; byId: Map<string, PolicyNode>; edgeCount: number;
}
const PAGE_SIZE = 12;
const record = (value: unknown): value is Record<string, unknown> => !!value && typeof value === 'object' && !Array.isArray(value);
const integer = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;
const text = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
function requireShape(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}
function exactKeys(value: Record<string, unknown>, keys: string[]) {
  return Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}
function canonical(value: unknown, depth = 0): string {
  requireShape(depth <= 32, 'Recorded observation nesting is unsupported by this explorer.');
  if (value === null || typeof value === 'string' || typeof value === 'boolean' || (typeof value === 'number' && Number.isFinite(value))) return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(item => canonical(item, depth + 1)).join(',')}]`;
  requireShape(record(value), 'Observations must contain JSON values.');
  return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key], depth + 1)}`).join(',')}}`;
}
function observation(value: unknown): asserts value is PolicyObservation {
  requireShape(record(value) && exactKeys(value, ['observed_tick', 'fields']) && integer(value.observed_tick)
    && record(value.fields) && Object.values(value.fields).every(Array.isArray), 'A timestamped observation with array-valued fields is required.');
  canonical(value);
}

/** Shape and graph checks for safe browsing only. This does not replay or verify the policy. */
export function readPolicyGraph(value: unknown): PolicyGraph {
  requireShape(record(value) && value.schema_version === 1 && value.kind === 'cloudsentinel_joint_strategy', 'Unsupported certificate schema or kind. This explorer supports joint-strategy schema version 1.');
  requireShape(exactKeys(value, ['schema_version', 'kind', 'engine_version', 'inputs_sha256', 'root_node_id', 'nodes']) && text(value.engine_version)
    && record(value.inputs_sha256) && exactKeys(value.inputs_sha256, ['snapshot', 'contract', 'bounds'])
    && Object.values(value.inputs_sha256).every(hash => typeof hash === 'string' && /^[a-f0-9]{64}$/i.test(hash)), 'Certificate metadata is malformed.');
  requireShape(Array.isArray(value.nodes) && value.nodes.length > 0, 'The certificate has no selected-policy nodes.');
  requireShape(value.nodes.length <= 20000, 'This graph exceeds the explorer limit of 20,000 nodes. No partial graph is displayed; use the complete certificate download.');
  const byId = new Map<string, PolicyNode>();
  let edgeCount = 0;
  for (const entry of value.nodes) {
    requireShape(record(entry) && exactKeys(entry, ['id', 'phase', 'elapsed_ticks', 'response_actions_remaining', 'observation', 'action', 'branches']), 'A policy node has missing or unsupported fields.');
    requireShape(text(entry.id) && entry.id.length <= 512, 'Every node must have a nonempty identifier of at most 512 characters.');
    requireShape(!byId.has(entry.id), `Duplicate node identifier: ${entry.id}`);
    requireShape((entry.phase === 'containment' || entry.phase === 'recovery') && integer(entry.elapsed_ticks) && integer(entry.response_actions_remaining), `Node ${entry.id} has an invalid phase, tick, or action budget.`);
    observation(entry.observation);
    requireShape(record(entry.action) && text(entry.action.action), `Node ${entry.id} has no recorded selected action.`);
    const special = ['wait', 'enter_recovery', 'validated_terminal'].includes(entry.action.action);
    requireShape(special ? exactKeys(entry.action, ['action']) : exactKeys(entry.action, ['actor', 'action', 'resource_id']) && text(entry.action.actor) && text(entry.action.resource_id), `Node ${entry.id} has a malformed selected action.`);
    requireShape(Array.isArray(entry.branches), `Node ${entry.id} has no branch list.`);
    requireShape(entry.action.action === 'validated_terminal' ? entry.branches.length === 0 : entry.branches.length > 0, `Node ${entry.id} has branches inconsistent with its recorded terminal marker.`);
    const observed = new Set<string>();
    for (const branch of entry.branches) {
      requireShape(record(branch) && exactKeys(branch, ['observation', 'target']) && text(branch.target), `Node ${entry.id} has a malformed branch.`);
      observation(branch.observation);
      const key = canonical(branch.observation);
      requireShape(!observed.has(key), `Node ${entry.id} repeats an observation branch.`);
      observed.add(key);
    }
    edgeCount += entry.branches.length;
    requireShape(edgeCount <= 100000, 'This graph exceeds the explorer limit of 100,000 branches. No partial graph is displayed; use the complete certificate download.');
    byId.set(entry.id, entry as unknown as PolicyNode);
  }
  requireShape(text(value.root_node_id) && byId.has(value.root_node_id), 'The recorded root node is missing.');
  const indegree = new Map([...byId.keys()].map(id => [id, 0]));
  for (const node of byId.values()) for (const branch of node.branches) {
    const target = byId.get(branch.target);
    requireShape(target, `Branch from ${node.id} refers to missing node ${branch.target}.`);
    requireShape(canonical(branch.observation) === canonical(target.observation), `Branch from ${node.id} disagrees with its target's recorded observation.`);
    indegree.set(target.id, indegree.get(target.id)! + 1);
  }
  // Iterative traversal also supports large graphs without recursive stack growth.
  const queue = [...indegree].filter(([, degree]) => degree === 0).map(([id]) => id);
  for (let cursor = 0; cursor < queue.length; cursor++) for (const branch of byId.get(queue[cursor])!.branches) {
    const degree = indegree.get(branch.target)! - 1;
    indegree.set(branch.target, degree);
    if (degree === 0) queue.push(branch.target);
  }
  requireShape(queue.length === byId.size, 'The recorded graph contains a cycle. Navigation is unavailable.');
  const reached = new Set([value.root_node_id]), pending = [value.root_node_id];
  for (let cursor = 0; cursor < pending.length; cursor++) for (const branch of byId.get(pending[cursor])!.branches) {
    if (!reached.has(branch.target)) { reached.add(branch.target); pending.push(branch.target); }
  }
  requireShape(reached.size === byId.size, 'The certificate contains nodes unreachable from its recorded root. No partial graph is displayed.');
  return { root: value.root_node_id, nodes: [...byId.values()], byId, edgeCount };
}

export function followPolicyBranch(graph: PolicyGraph, path: string[], branchIndex: number): string[] {
  requireShape(path.length > 0 && path.every(id => graph.byId.has(id)), 'The current navigation path is unavailable. Return to the root.');
  const branch = graph.byId.get(path[path.length - 1])!.branches[branchIndex];
  requireShape(integer(branchIndex) && branch && graph.byId.has(branch.target), 'The selected observation branch is unavailable.');
  requireShape(!path.includes(branch.target), 'Navigation would repeat a node. Return to the root.');
  return [...path, branch.target];
}
export function policyPage<T>(items: T[], page: number) {
  const pages = Math.max(1, Math.ceil(items.length / PAGE_SIZE));
  const current = Math.min(Math.max(Number.isSafeInteger(page) ? page : 0, 0), pages - 1);
  return { items: items.slice(current * PAGE_SIZE, (current + 1) * PAGE_SIZE), page: current, pages,
    start: items.length ? current * PAGE_SIZE + 1 : 0, end: Math.min((current + 1) * PAGE_SIZE, items.length), total: items.length };
}
export function searchPolicyNodes(graph: PolicyGraph, query: string) {
  const needle = query.trim().toLowerCase();
  return graph.nodes.filter(node => [node.id, node.phase, String(node.elapsed_ticks), node.action.action, node.action.actor ?? '', node.action.resource_id ?? ''].some(value => value.toLowerCase().includes(needle)));
}

function Pager({ page, onChange, noun }: { page: ReturnType<typeof policyPage>; onChange: (page: number) => void; noun: string }) {
  return <div className="inventory-pagination"><p>{page.start}–{page.end} of {page.total} {noun}</p><div><button type="button" className="button small-button" disabled={page.page === 0} onClick={() => onChange(page.page - 1)} aria-label={`Previous ${noun}`}>Previous</button><span>Page {page.page + 1} of {page.pages}</span><button type="button" className="button small-button" disabled={page.page + 1 >= page.pages} onClick={() => onChange(page.page + 1)} aria-label={`Next ${noun}`}>Next</button></div></div>;
}
function ObservationField({ name, values }: { name: string; values: Json[] }) {
  const [open, setOpen] = useState(false), [index, setIndex] = useState(0);
  const page = policyPage(values, index);
  return <details className="json-view" onToggle={event => setOpen(event.currentTarget.open)}><summary>{label(name)} · {values.length} recorded {values.length === 1 ? 'entry' : 'entries'}</summary>{open && <><pre>{JSON.stringify(page.items, null, 2)}</pre>{page.pages > 1 && <Pager page={page} onChange={setIndex} noun={`${label(name)} entries`} />}</>}</details>;
}
function RecordedObservation({ value }: { value: PolicyObservation }) {
  return <div><p className="muted small">Observed tick {value.observed_tick}. Expand each field to inspect all recorded values.</p>{Object.keys(value.fields).length ? Object.entries(value.fields).map(([name, values]) => <ObservationField key={name} name={name} values={values} />) : <p className="muted small">No visible fields were recorded.</p>}</div>;
}

function GraphExplorer({ graph }: { graph: PolicyGraph }) {
  const [selection, setSelection] = useState<{ graph: PolicyGraph; path: string[] }>({ graph, path: [graph.root] });
  const path = selection.graph === graph ? selection.path : [graph.root];
  const node = graph.byId.get(path[path.length - 1])!;
  const [query, setQuery] = useState(''), [nodePage, setNodePage] = useState(0), [branchPage, setBranchPage] = useState(0), [error, setError] = useState('');
  const nodes = policyPage(searchPolicyNodes(graph, query), nodePage), branches = policyPage(node.branches, branchPage);
  function navigate(next: string[]) { setSelection({ graph, path: next }); setBranchPage(0); setError(''); }
  function follow(index: number) {
    try { navigate(followPolicyBranch(graph, path, index)); } catch (failure) { setError((failure as Error).message); }
  }
  return <>
    <p className="muted small">{graph.nodes.length} retained nodes and {graph.edgeCount} retained observation branches. Lists are paged; no nodes or branches are omitted.</p>
    <div className="table-toolbar"><button type="button" className="button small-button" disabled={path.length < 2} onClick={() => navigate(path.slice(0, -1))}><ArrowLeft size={14} />Back</button><button type="button" className="button small-button" disabled={path.length === 1 && node.id === graph.root} onClick={() => navigate([graph.root])}>Return to root</button><span className="muted small">{path.length - 1} branches followed since {path[0] === graph.root ? 'the root' : 'the selected node'}</span></div>
    <ErrorBanner message={error} />
    <section className="form-section" aria-live="polite" key={node.id}>
      <div className="evidence-heading"><h4>Selected policy node</h4><Badge value={node.phase} /></div>
      <Values value={{ node_id: node.id, elapsed_ticks: node.elapsed_ticks, selected_action: node.action.action }} />
      {node.action.action === 'validated_terminal' && <p className="muted small">Recorded terminal marker. The certificate has no outgoing branches here; this viewer does not establish recovery success.</p>}
      <details className="advanced"><summary>Recorded control-state details</summary><Values value={{ response_actions_remaining: node.response_actions_remaining, ...node.action }} /><p className="muted small">The certificate retains control choices and visible observations. Hidden possible worlds are not included in this certificate.</p></details>
      <h4>Visible observation</h4><RecordedObservation value={node.observation} />
      {node.branches.length > 0 && <><h4>Follow an observation branch</h4><p className="muted small">Choose a recorded possible observation to inspect its target. This does not predict which observation will occur.</p><div className="value-list">{branches.items.map((branch, index) => {
        const ordinal = branches.start + index;
        return <div className="value-item" key={ordinal}><div><button type="button" className="button small-button" onClick={() => follow(ordinal - 1)} aria-label={`Follow branch ${ordinal}, observation tick ${branch.observation.observed_tick}, to ${branch.target}`}>Branch {ordinal}: observed tick {branch.observation.observed_tick}<ArrowRight size={14} /></button><p className="mono small break-word">Target: {branch.target}</p><RecordedObservation value={branch.observation} /></div></div>;
      })}</div><Pager page={branches} onChange={setBranchPage} noun="observation branches" /></>}
    </section>
    <details className="advanced"><summary>Find any retained node</summary><div className="table-toolbar"><div className="search-field"><Search size={16} /><input aria-label="Search all policy nodes" value={query} onChange={event => { setQuery(event.target.value); setNodePage(0); }} placeholder="Node ID, phase, tick, action, actor, or resource" /></div></div><p className="muted small">Opening a search result starts a new browsing path at that node. Return to root to follow the policy from its beginning.</p><div className="table-scroll"><table><thead><tr><th>Node</th><th>Phase / tick</th><th>Recorded action</th></tr></thead><tbody>{nodes.items.map(item => <tr key={item.id}><td><button type="button" className="table-link mono" title={item.id} aria-label={`Open node ${item.id}`} onClick={() => navigate([item.id])}>{short(item.id, 48)}</button></td><td>{label(item.phase)} · {item.elapsed_ticks}</td><td>{item.action.action}</td></tr>)}</tbody></table></div>{!nodes.total && <p className="muted small">No retained nodes match this search.</p>}<Pager page={nodes} onChange={setNodePage} noun="matching nodes" /></details>
  </>;
}

export default function PolicyExplorer({ certificate, verification }: { certificate: unknown; verification?: unknown }) {
  const parsed = useMemo(() => {
    try { return { graph: readPolicyGraph(certificate), error: '' }; }
    catch (failure) { return { graph: undefined, error: (failure as Error).message }; }
  }, [certificate]);
  const status = record(verification) && typeof verification.status === 'string' && ['verified', 'invalid', 'unsupported', 'unknown'].includes(verification.status) ? verification.status : undefined;
  return <section className="form-section"><h3>Selected-policy explorer</h3><p className="muted small">Viewing only. This explorer follows the saved certificate; it does not run independent verification, execute actions, or verify AWS behavior or real recovery.</p>{status ? <p className="muted small">Recorded independent check: <Badge value={status} /></p> : <p className="muted small">No recognized independent verification status was supplied to this viewer.</p>}<ErrorBanner message={parsed.error} />{parsed.graph && <GraphExplorer graph={parsed.graph} />}</section>;
}
