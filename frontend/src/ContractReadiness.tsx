import { useState } from 'react';
import { Badge, Panel, Spinner, Values } from './components';
import type { Contract, InventoryPayload, Snapshot } from './types';

export interface ContractReadinessProps {
  contract: Contract;
  /** Full /inventories/{snapshot_id} detail, never an overview/list entry. */
  snapshot?: Snapshot | null;
  snapshotLoading?: boolean;
  snapshotError?: string;
}
export interface ReferenceCheck {
  label: string; id: string; status: 'present' | 'missing' | 'wrong_type' | 'not_selected'; detail: string;
}
export interface ContractReadinessResult {
  status: 'loading' | 'unavailable' | 'needs_attention' | 'ready';
  message: string; references: ReferenceCheck[]; issues: string[];
  gaps?: InventoryPayload['gaps'];
}
const nonempty = (value: unknown): value is string => typeof value === 'string' && value.trim().length > 0;
const validTimestamp = (value: unknown) => nonempty(value) && /(?:Z|[+-]\d{2}:\d{2})$/i.test(value) && Number.isFinite(Date.parse(value));

/** Input-reference presence only. Permission, recoverability and evidence truth are assessed elsewhere. */
export function getContractReadiness({ contract, snapshot, snapshotLoading = false, snapshotError = '' }: ContractReadinessProps): ContractReadinessResult {
  const unavailable = (message: string): ContractReadinessResult => ({ status: 'unavailable', message, references: [], issues: [] });
  if (snapshotLoading) return { status: 'loading', message: 'Loading the full inventory selected by this contract.', references: [], issues: [] };
  if (snapshotError) return unavailable(`The selected inventory could not be loaded: ${snapshotError}. Reopen the contract or inspect the inventory before checking its references.`);
  if (!snapshot || snapshot.id !== contract.snapshot_id) return unavailable('The full inventory selected by this contract is unavailable. Open the matching inventory or reload this contract to check its references.');
  const payload = snapshot.payload;
  if (!payload || !Array.isArray(payload.resources) || !Array.isArray(payload.principals) || !Array.isArray(payload.gaps)
    || payload.resources.some(item => !item || !nonempty(item.id) || !nonempty(item.type))
    || payload.principals.some(item => !item || !nonempty(item.arn))
    || payload.gaps.some(item => !item || typeof item.service !== 'string' || typeof item.operation !== 'string' || typeof item.message !== 'string')
    || snapshot.resource_count !== payload.resources.length || snapshot.gap_count !== payload.gaps.length
    || new Set(payload.resources.map(item => item.id)).size !== payload.resources.length
    || new Set(payload.principals.map(item => item.arn)).size !== payload.principals.length) {
    return unavailable('The inventory detail is missing, incomplete, or malformed. Reload the full saved inventory; a summary or partial list cannot establish reference readiness.');
  }
  const resources = new Map(payload.resources.map(item => [item.id, item]));
  const principals = new Set(payload.principals.map(item => item.arn));
  const references: ReferenceCheck[] = [];
  function resource(label: string, id: string, types: string[]) {
    const found = resources.get(id);
    references.push({ label, id, status: !found ? 'missing' : types.includes(found.type) ? 'present' : 'wrong_type',
      detail: !found ? 'Not found in this saved inventory. Check the selected identifier or import the missing resource evidence.'
        : types.includes(found.type) ? `Recorded as ${found.type}. Presence does not establish usability.`
          : `Recorded as ${found.type}; this selection expects ${types.join(' or ')}. Edit the contract or correct the inventory.` });
  }
  function principal(label: string, id: string | undefined, optional = false) {
    const selected = nonempty(id), found = selected && principals.has(id);
    references.push({ label, id: selected ? id : '', status: !selected && optional ? 'not_selected' : found ? 'present' : 'missing',
      detail: !selected && optional ? 'Optional role not selected; no independent authority is inferred.'
        : found ? 'Principal record is present. Permissions, trust and independence are not established by presence.'
          : 'No matching principal record. Select a recorded principal or import its policy and authority evidence.' });
  }
  const issues: string[] = [];
  resource('Workload', contract.workload_id, ['ec2_instance', 'ebs_volume']);
  if (!Array.isArray(contract.backup_ids) || !contract.backup_ids.length) issues.push('Select at least one candidate backup in the contract.');
  else contract.backup_ids.forEach((id, index) => resource(`Candidate backup ${index + 1}`, id, ['recovery_point']));
  if (!Array.isArray(contract.required_key_ids)) issues.push('The required-key declaration is unavailable. Reopen or correct the contract.');
  else contract.required_key_ids.forEach((id, index) => resource(`Required encryption key ${index + 1}`, id, ['kms_key']));
  principal('Compromised principal', contract.compromised_principal_arn);
  principal('Recovery principal', contract.recovery_principal_arn);
  principal('Independent recovery principal (optional)', contract.independent_recovery_principal_arn, true);
  principal('Restore role (optional)', contract.destination?.restore_role_arn, true);
  if (!validTimestamp(contract.incident_at)) issues.push('Record a valid incident timestamp with a timezone.');
  if (!validTimestamp(payload.collected_at)) issues.push('The inventory collection timestamp is missing or invalid; import evidence with its collection time.');
  const validation = contract.validation;
  for (const [label, operations] of [['Required operation', contract.required_operations], ['Validation action', validation?.required_actions]] as const) {
    if (operations === undefined) continue;
    if (!Array.isArray(operations)) { issues.push(`${label} declarations are malformed. Reopen or correct the contract.`); continue; }
    operations.forEach((operation, index) => {
      principal(`${label} ${index + 1} principal`, nonempty(operation?.principal_arn) ? operation.principal_arn : undefined);
      if (!nonempty(operation?.action) || !nonempty(operation?.resource_arn)) issues.push(`${label} ${index + 1} needs an action and target declaration.`);
    });
  }
  if (!validation || !nonempty(validation.description)) issues.push('Describe the application validation procedure in the contract.');
  if (!validation || !['declared', 'measured'].includes(validation.evidence_status)) issues.push('Record whether application validation is declared or measured.');
  if (validation?.evidence_status === 'measured' && (!Number.isFinite(validation.measured_restore_minutes) || (validation.measured_restore_minutes ?? 0) <= 0 || !nonempty(validation.artifact_reference))) issues.push('Measured validation needs a positive recorded duration and an artifact reference. Edit the contract to supply them or mark it declared.');
  const missing = references.filter(item => item.status === 'missing' || item.status === 'wrong_type');
  const ready = missing.length === 0 && issues.length === 0;
  return { status: ready ? 'ready' : 'needs_attention', message: ready
    ? 'Ready to assess: workload, backup, key and principal references and basic declarations are present in this saved input.'
    : [missing.length ? `${missing.length} selected ${missing.length === 1 ? 'reference needs' : 'references need'} attention` : '', issues.length ? `${issues.length} input ${issues.length === 1 ? 'declaration needs' : 'declarations need'} attention` : ''].filter(Boolean).join('; ') + '.', references, issues, gaps: payload.gaps };
}

function RecordedGaps({ gaps }: { gaps: InventoryPayload['gaps'] }) {
  const [page, setPage] = useState(0), pageSize = 10;
  const last = Math.max(0, Math.ceil(gaps.length / pageSize) - 1), current = Math.min(page, last);
  return <section className="form-section"><h3>Recorded evidence gaps</h3><p className="muted small">{gaps.length} recorded {gaps.length === 1 ? 'gap' : 'gaps'}. {gaps.length ? 'Reference readiness can coexist with missing evidence; assessment may return unknown diagnostics.' : 'No gaps are listed; this does not establish complete collection.'}</p>{gaps.length > 0 && <details className="advanced"><summary>Inspect all recorded gaps</summary><div className="table-scroll"><table><thead><tr><th>Service / operation</th><th>Recorded gap</th><th>Scope</th></tr></thead><tbody>{gaps.slice(current * pageSize, (current + 1) * pageSize).map((gap, index) => <tr key={current * pageSize + index}><td>{gap.service}<small>{gap.operation}</small></td><td>{gap.message}</td><td>{gap.region || 'No region specified'}<small className="mono break-word">{gap.resource_id || 'No resource specified'}</small></td></tr>)}</tbody></table></div><div className="inventory-pagination"><p>{current * pageSize + 1}–{Math.min((current + 1) * pageSize, gaps.length)} of {gaps.length} gaps</p><div><button type="button" className="button small-button" disabled={current === 0} onClick={() => setPage(current - 1)}>Previous gaps</button><button type="button" className="button small-button" disabled={current === last} onClick={() => setPage(current + 1)}>Next gaps</button></div></div></details>}</section>;
}

export default function ContractReadiness(props: ContractReadinessProps) {
  const result = getContractReadiness(props), { contract, snapshot } = props;
  return <Panel title="Assessment input readiness" subtitle="Reference presence in the selected saved inventory"><div className="panel-padding">
    {result.status === 'loading' ? <Spinner text={result.message} /> : <p role="status"><strong>{result.message}</strong></p>}
    <p className="muted small">This is an input check only. It does not establish safe containment, recoverability, effective permissions, AWS behavior, or factual evidence completeness. You can still assess partial evidence to obtain unknown diagnostics; this panel does not block assessment.</p>
    <p className="muted small">Additional operation and validation-action principals are checked for presence. Their target expressions, permissions and execution requirements are evaluated by the assessment engine.</p>
    {result.references.length > 0 && <><div className="table-scroll"><table><thead><tr><th>Selected reference</th><th>Recorded presence</th><th>Meaning / next action</th></tr></thead><tbody>{result.references.map((item, index) => <tr key={index}><td>{item.label}<small className="mono break-word">{item.id || 'Not selected'}</small></td><td>{item.status === 'present' ? 'Present' : item.status === 'not_selected' ? 'Optional · not selected' : item.status === 'wrong_type' ? 'Unexpected resource type' : 'Missing'}</td><td>{item.detail}</td></tr>)}</tbody></table></div>{contract.required_key_ids?.length === 0 && <p className="muted small">No required encryption keys were selected. This does not establish that the backups are unencrypted or that key dependencies are complete.</p>}</>}
    {result.issues.length > 0 && <div className="notice"><ul>{result.issues.map(issue => <li key={issue}>{issue}</li>)}</ul></div>}
    <section className="form-section"><h3>Recorded timing and validation</h3><Values value={{ incident_at: contract.incident_at || 'Not recorded', inventory_collected_at: result.gaps !== undefined ? snapshot?.payload?.collected_at || 'Not recorded' : 'Full selected inventory unavailable' }} /><p className="muted small">Timestamps are shown as recorded. No freshness threshold or equivalence to the cloud state at incident time is assumed.</p>{contract.validation && <><Badge value={contract.validation.evidence_status === 'measured' ? 'measured' : contract.validation.evidence_status === 'declared' ? 'declared' : 'unknown'} /><p className="muted small">{contract.validation.evidence_status === 'measured' ? 'The contract labels this validation evidence as measured. The duration and artifact reference are recorded declarations; this panel does not inspect the artifact or confirm a successful restore.' : contract.validation.evidence_status === 'declared' ? 'The contract contains a declared validation procedure. It is not measured restore evidence.' : 'The validation evidence status is unavailable or unrecognized.'}</p><Values value={{ measured_restore_minutes: contract.validation.measured_restore_minutes, artifact_reference: contract.validation.artifact_reference }} /></>}</section>
    {result.gaps !== undefined && <RecordedGaps key={snapshot?.id} gaps={result.gaps} />}
  </div></Panel>;
}
