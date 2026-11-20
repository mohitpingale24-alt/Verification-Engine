import { JsonView } from './components';
const record = (value: unknown): Record<string, unknown> => value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
export default function RecheckEvidence({ result }: { result: Record<string, unknown> }) {
  const verification = record(result.verification), reuse = record(result.reuse), baseline = record(result.baseline_verification);
  const number = (value: unknown) => typeof value === 'number' && Number.isFinite(value) && value >= 0 ? String(value) : 'Not reported';
  function exportCandidate(bundle = false) {
    const blob = new Blob([JSON.stringify(bundle ? result.verification_bundle : result.candidate_certificate, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob), link = document.createElement('a'); link.href = url; link.download = bundle ? 'rechecked-verification-bundle.json' : 'rechecked-strategy-certificate.json'; link.click(); URL.revokeObjectURL(url);
  }
  return <section className="form-section"><h4>What was checked</h4>
    <dl><dt>Original policy</dt><dd>{String(baseline.status ?? result.baseline_status ?? 'Not reported')}</dd>
    <dt>Policy nodes replayed</dt><dd>{number(verification.visited_nodes)}</dd>
    <dt>Observation branches checked</dt><dd>{number(verification.verified_edges)}</dd>
    <dt>Validated terminal states</dt><dd>{number(verification.validated_terminals)}</dd>
    <dt>Previously verified calculations reused</dt><dd>{number(reuse.hit_count)}</dd>
    <dt>New physical calculations</dt><dd>{number(reuse.computed_entries)}</dd></dl>
    <p>{typeof reuse.reason === 'string' ? reuse.reason : 'No reuse decision was reported.'}</p>
    <p>Reused calculations do not mean policy branches were skipped. A changed policy must still pass complete branch replay.</p>
    {result.status === 'verified' && result.model_policy_verified === true && Object.keys(record(result.candidate_certificate)).length > 0 && <><button type="button" className="button" onClick={() => exportCandidate()}>Download rechecked certificate</button>{Object.keys(record(result.verification_bundle)).length > 0 && <button type="button" className="button" onClick={() => exportCandidate(true)}>Download complete verification bundle</button>}<p>The complete bundle includes the exact checked inputs and can be replayed with the offline verifier.</p><p>Keep this certificate with the exact updated-input draft. Its input hashes refer to that draft, not the original assessment.</p></>}
    <JsonView title="Independent replay details" value={verification} />
  </section>;
}
