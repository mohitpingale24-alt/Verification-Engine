import { useEffect, useState } from 'react';
import { api } from './api';
import { Badge, ErrorBanner, Field, JsonView, PageHeading, Panel, Spinner } from './components';
import type { Snapshot } from './types';

type Finding = {
  id: string;
  level: string;
  affected_resource: { id: string; label: string | null };
  vulnerability: {
    advisory_id: string;
    component: { id: string; name: string | null; version: string | null };
  };
  evidence: { edge_ids: Array<string | null>; evidence_ids: Array<string | null> };
  freshness: string;
  provenance: Record<string, string>;
  release_attribution: { status: string };
};

type Complete<T> = { status: 'complete' } & T;
type Unknown = { status: 'unknown'; reason: string };
type Findings = Complete<{ findings: Finding[]; coverage: unknown }> | Unknown;
type CutSets = Complete<{
  note: string | null;
  cut_sets: Array<{
    edges: Array<{ edge_id: string; rel_type: string; evidence_id: string | null }>;
    finding_ids: string[];
  }>;
}> | Unknown;

type Simulation = Complete<{
  coverage: { findings_before: number; findings_after: number };
  changed: boolean;
}> | Unknown;

function useExposureRequest<T>(path: string | null, body?: string, revision = 0) {
  const [result, setResult] = useState<{ key: string; value?: T; error?: string }>();
  const key = path === null ? null : JSON.stringify([path, body, revision]);

  useEffect(() => {
    if (path === null || key === null) return;
    const request = new AbortController();
    api<T>(path, { ...(body ? { method: 'POST', body } : {}), signal: request.signal })
      .then(value => { if (!request.signal.aborted) setResult({ key, value }); })
      .catch((error: Error) => {
        if (!request.signal.aborted) setResult({ key, error: error.message });
      });
    return () => request.abort();
  }, [path, body, key]);

  return key !== null && result?.key === key ? result : undefined;
}

export default function ExposureChains({ inventories, initialInventory, owner }: {
  inventories: Snapshot[]; initialInventory?: string; owner: boolean;
}) {
  const [selection, setSelection] = useState(initialInventory ?? '');
  const [filter, setFilter] = useState('');
  const [showFinding, setShowFinding] = useState('');
  const [analysisRequest, setAnalysisRequest] = useState<{
    endpoint: string; advisory: string; revision: number;
  } | null>(null);
  const [edgeId, setEdgeId] = useState('');
  const [simulation, setSimulation] = useState<{
    endpoint: string; advisory: string; edge: string; revision: number;
  } | null>(null);
  const inventoryId = selection || inventories[0]?.id;
  const endpoint = inventoryId ? `/v4/inventories/${encodeURIComponent(inventoryId)}` : null;
  const evidence = useExposureRequest<Findings>(endpoint ? `${endpoint}/exposure-chains` : null);
  const cut = useExposureRequest<CutSets>(
    owner && analysisRequest && analysisRequest.endpoint === endpoint ? `${endpoint}/cut-sets` : null,
    analysisRequest ? JSON.stringify({ advisory_id: analysisRequest.advisory }) : undefined,
    analysisRequest?.revision,
  );
  const whatIf = useExposureRequest<Simulation>(
    owner && simulation && simulation.endpoint === endpoint
      ? `${endpoint}/counterfactual?advisory_id=${encodeURIComponent(simulation.advisory)}` : null,
    simulation ? JSON.stringify({ remove_edge_ids: [simulation.edge] }) : undefined,
    simulation?.revision,
  );
  const findings = evidence?.value?.status === 'complete' ? evidence.value.findings : [];
  const term = filter.trim().toLowerCase();
  const visible = findings.filter(row => [
    row.vulnerability.advisory_id,
    row.affected_resource.label ?? row.affected_resource.id,
    row.vulnerability.component.name ?? row.vulnerability.component.id,
  ].some(value => value.toLowerCase().includes(term)));
  const selected = findings.find(row => row.id === showFinding);

  return <>
    <PageHeading title="Exposure Chains" />
    <Panel title="Finding relationships">
      <div className="panel-padding">
        <div className="heading-actions">
          <Field label="Inventory">
            <select value={inventoryId ?? ''} disabled={!inventories.length} onChange={event => {
              setSelection(event.target.value);
              setShowFinding('');
              setAnalysisRequest(null);
              setSimulation(null);
              setEdgeId('');
            }}>
              {!inventoryId && <option value="">No inventory</option>}
              {initialInventory && !inventories.some(row => row.id === initialInventory) &&
                <option value={initialInventory}>{initialInventory}</option>}
              {inventories.map(row => <option value={row.id} key={row.id}>{row.name}</option>)}
            </select>
          </Field>
          <Field label="Filter findings">
            <input type="search" value={filter} onChange={event => setFilter(event.target.value)} />
          </Field>
        </div>
        <p className="muted small">Exposure is derived from stored relationships. Compromise is unverified.</p>
        <ErrorBanner message={evidence?.error} />
        {endpoint && !evidence && <Spinner text="Reading exposure evidence" />}
        {evidence?.value?.status === 'unknown' && <p role="status">Unknown · {evidence.value.reason}</p>}
        {evidence?.value?.status === 'complete' && <>
          <JsonView value={evidence.value.coverage} title="Evidence coverage" />
          {visible.length === 0 ? <p role="status">{findings.length ? 'No matching findings' : 'No findings in this evidence'}</p>
            : <div className="table-wrap">
              <table className="data-table" aria-label="Exposure evidence">
                <thead><tr><th scope="col">Advisory</th><th scope="col">Component</th><th scope="col">Affected resource</th>
                  <th scope="col">Attribution</th><th scope="col">Freshness</th></tr></thead>
                <tbody>{visible.map(finding => <tr key={finding.id}>
                  <td><button type="button" className="text-button" onClick={() => {
                    setShowFinding(finding.id);
                    setAnalysisRequest(null);
              setSimulation(null);
              setEdgeId('');
                  }}>{finding.vulnerability.advisory_id}</button></td>
                  <td>{finding.vulnerability.component.name ?? finding.vulnerability.component.id}
                    {finding.vulnerability.component.version && ` ${finding.vulnerability.component.version}`}</td>
                  <td>{finding.affected_resource.label ?? finding.affected_resource.id}</td>
                  <td><Badge value={finding.release_attribution.status} /></td>
                  <td><Badge value={finding.freshness} /></td>
                </tr>)}</tbody>
              </table>
            </div>}
        </>}
      </div>
    </Panel>
    {selected && <Panel title={selected.vulnerability.advisory_id} action={owner && endpoint
      ? <button type="button" className="button" disabled={Boolean(analysisRequest && !cut)}
          onClick={() => setAnalysisRequest(previous => ({
            endpoint, advisory: selected.vulnerability.advisory_id,
            revision: (previous?.revision ?? 0) + 1,
          }))}>
          Compute evidence cut sets
        </button> : undefined}>
      <div className="panel-padding">
        <JsonView value={{ ...selected.evidence, provenance: selected.provenance }} title="Relationship evidence" />
        {owner && endpoint && selected.evidence.edge_ids.some(Boolean) && <div className="heading-actions">
          <Field label="Evidence edge to omit">
            <select value={edgeId} onChange={event => { setEdgeId(event.target.value); setSimulation(null); }}>
              <option value="">Select an edge</option>
              {selected.evidence.edge_ids.filter((id): id is string => Boolean(id))
                .map(id => <option key={id} value={id}>{id}</option>)}
            </select>
          </Field>
          <button type="button" className="button" disabled={!edgeId || Boolean(simulation && !whatIf)}
            onClick={() => setSimulation(previous => ({
              endpoint, advisory: selected.vulnerability.advisory_id, edge: edgeId,
              revision: (previous?.revision ?? 0) + 1,
            }))}>Simulate</button>
        </div>}
        {owner && simulation && !whatIf && <Spinner text="Comparing exposure evidence" />}
        <ErrorBanner message={whatIf?.error} />
        {whatIf?.value?.status === 'unknown' && <p role="status">Unknown · {whatIf.value.reason}</p>}
        {whatIf?.value?.status === 'complete' && <dl className="definition-list" aria-live="polite">
          <div><dt>Modeled findings before</dt><dd>{whatIf.value.coverage.findings_before}</dd></div>
          <div><dt>Modeled findings after</dt><dd>{whatIf.value.coverage.findings_after}</dd></div>
        </dl>}
        {owner && analysisRequest && !cut && <Spinner text="Checking evidence cut sets" />}
        <ErrorBanner message={cut?.error} />
        {cut?.value?.status === 'unknown' && <p role="status">Unknown · {cut.value.reason}</p>}
        {cut?.value?.status === 'complete' && <>
          <p className="muted small">Cut sets show which evidence supports a finding. They do not change the environment.</p>
          {cut.value.note && <p role="status">{cut.value.note}</p>}
          {cut.value.cut_sets.length > 0 && <ol>
            {cut.value.cut_sets.map(item => <li key={item.edges.map(edge => edge.edge_id).join(':')}>
              <ul>{item.edges.map(edge => <li key={edge.edge_id}>
                {edge.rel_type} · {edge.edge_id}{edge.evidence_id ? ` · Evidence ${edge.evidence_id}` : ''}
              </li>)}</ul>
            </li>)}
          </ol>}
        </>}
      </div>
    </Panel>}
  </>;
}
