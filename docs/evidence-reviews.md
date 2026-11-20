# Evidence freshness and drift reviews

Implemented 17 October 2026; reviewer **1.0.0**, analysis engine **1.5.0**.
Saved assessments now support on-demand, persisted reviews against an explicitly
selected inventory and the contract body/version read for that review. Reviews
retain the original conclusion and never authorize cloud execution.

## What is checked

The user chooses a saved comparison inventory and declares a maximum collection
age in seconds. Both fields start blank. The API accepts an integer from 1 to
31,536,000; this is an admission limit, not a recommended freshness policy.
The server captures UTC once and freezes the compared facts before checking.
Clients cannot supply the review clock, contract facts or claimed result.

Every review independently replays the original certificate against its original
snapshot, frozen contract and bounds. It never trusts the previous saved
verification flag. Complete canonical hashes compare every inventory field,
including timestamps, metadata, coverage, gaps, policy layers, unknown fields
and list order. The current contract body and its version are both compared.
Even a timestamp-only change requires a new assessment: inventory collection
time determines model tick zero and can affect policy state evaluation.

Original and comparison ages are recorded separately. Negative ages are future
declarations and return unknown. Malformed or timezone-free times cannot match.
Age boundaries are inclusive. Older comparison evidence cannot establish a
match. A stale comparison, changed input, changed contract/version, invalid
certificate or elapsed original deadline/credential window requires reanalysis.
Malformed inputs or total review exhaustion return unknown. An unsupported or
unfinished independent replay cannot establish a match, although an already
established input change can still require reanalysis.

The original deadline and credential validity dates are calculated from the
**original** collection time and unchanged timing profile. A new collection or
review never resets them. Backup RPO remains anchored to the original contract's
incident time; collection age is a different check.

| Review result | Meaning |
| --- | --- |
| `evidence_matches` | Exact same evidence and contract version, acceptable ages, an unexpired original window and a successful independent replay. |
| `reanalysis_required` | An established change, stale evidence, elapsed window or invalid policy prevents relying on the old assessment. |
| `unknown` | Future/malformed declarations, unsupported evidence or exhausted resources prevent qualification. |

Matching evidence does not establish a valid execution schedule starting now.
Imported collection times and maximum age remain declarations. The result
authenticates neither the observer nor the certificate, does not establish the
current live cloud state, and never sets execution/provider verification true.
The independent verifier retains its [closed fragment](strategy-certificates.md).

## Drift evidence and persistence

Reports summarize added, removed and changed resource/principal IDs, relationship
and gap occurrences, inventory metadata and contract fields. Full hashes control
classification. Relationship/gap summaries use canonical record hashes and
preserve duplicates. Reordering is disclosed even when identifier counts match.
At most 100 change identifiers are displayed across categories; full counts and
truncation are explicit. A truncated summary cannot hide a full input mismatch.

Migration **0002** adds an `evidence_reviews` table. Each review freezes its
clock, supplied age policy, comparison inventory reference, contract body/version,
fingerprints, replay outcome, reasons and bounded drift report. Later contract
edits do not change earlier reviews. Comparison inventories remain immutable and
cannot be deleted while referenced. A contract edit during replay does not change
the already frozen review subject; the review is a record of those captured facts.
It is not a transactionally observed cloud snapshot. Optional
[scheduled local monitoring](evidence-monitoring.md) now creates the same
immutable reviews from explicitly submitted inventories; live cloud collection
and observation authenticity remain separate.

The dashboard offers review history, a summary download and a full export with
all expected inputs. Existing assessments and certificate conclusions are never
overwritten. No example inventory or findings are inserted into a normal workspace.

## API and reproduction

All routes require an authenticated session. POST additionally requires CSRF:

- `POST /api/analyses/{id}/evidence-reviews` accepts exactly
  `{comparison_snapshot_id,max_snapshot_age_seconds}` and returns the saved review.
- `GET /api/analyses/{id}/evidence-reviews` returns complete cursor-paginated
  history; cursors are scoped to that assessment, with page sizes 1–500.
- `GET /api/analyses/{id}/evidence-reviews/{review_id}/export` downloads the saved
  review, complete expected inputs and a `report_sha256` content hash.

Absent records return 404. Assessments without a complete certificate return 409
on POST. Additional input fields, omitted declarations and coerced ages return
422. Original certificate replay and total review work share a two-second budget
with 20,000 reference states. Summary and verifier graph limits remain explicit;
exhaustion cannot produce `evidence_matches`.

An export retains `checked_at` as an ISO timestamp. Local reproduction converts
that field to an aware `datetime`, then passes its `expected_inputs` mapping to
`backend.app.evidence_reviews.qualify_evidence`. Durations may differ; content
bindings, reasons and semantic results should agree for completed bounded work.
A SHA-256 is a content check, not an authenticity signature.

## Retained validation

The [48-case rules experiment](../artifacts/validation/evidence-reviews-20261017.json)
has 48 agreements with predeclared classifications across 13 families: four
matching cases, 35 reanalysis cases and nine unknowns. Independent replay results
are separately counted: 43 verified, one invalid, two unsupported and two
state-limited unknown. These validate the declared review rules; they are not
another independent transition oracle or real-world error rates. Full inputs,
rules, results and source hashes are retained. Regenerate with
`.venv/bin/python scripts/validate_evidence_reviews.py`.

The final suite passes 2,981 backend tests and 20 frontend checks; the production
build passes. The browser check submits changed policy/coverage with a fresh declared timestamp.
It observes `reanalysis_required` despite successful replay of the original
certificate, downloads the actual export, reproduces all non-duration fields,
and confirms immutable history after reload. See the
[browser record](../artifacts/validation/evidence-reviews-ui-20261017.json) and
[build/migration record](../artifacts/validation/evidence-reviews-build-20261017.json).
Generated inputs stay in isolated test storage; no cloud call or paid API is used.

The workflow remains **12/18 gates**. Continuous evidence acquisition, observation
authenticity, selective dependency-based reuse, broader authority semantics,
provider conformance, actual restores and production qualification remain open.


Certificate replay now uses verifier 1.1.0 with independently computed
completion-only validation observations. Nonzero validation delays can qualify
within that fragment; nonempty request contexts remain unsupported. The
[current 48-case report](../artifacts/validation/evidence-reviews-v1.1-20261017.json)
retains the same rule denominators with updated unsupported examples. Historical
reports and reviews keep their recorded versions. [Delayed-validation scope](delayed-validation.md).


Verifier 1.2.0 now replays shared-key policies under the same frozen evidence
rules. Shared physical keys are represented once, while changed mappings,
missing keys or new gaps cannot qualify an old assessment. The current
[48-case report](../artifacts/validation/evidence-reviews-v1.2-20261017.json)
retains all rule agreements. [Shared-key scope](shared-key-certificates.md).


Verifier 1.3.0 additionally checks bounded acquired-role policies while preserving
all held sessions and existing review rules. Changes to role/trust/session-policy
facts require reanalysis; original expired windows do not reset. The
[current 48-case report](../artifacts/validation/evidence-reviews-v1.3-20261017.json)
retains all rule agreements. [Authority limits](authority-certificates.md).


Verifier 1.4.0 checks shared physical-key and acquired-role policies together.
Reviews still compare complete raw inventories and contracts, retain the original
deadline and require reanalysis for any changed facts, including role trust,
backup deletion or encryption mapping. Separately supplied facts under which
a policy remains valid do not make an old assessment reusable. The
[current 48-case report](../artifacts/validation/evidence-reviews-v1.4-20261017.json)
retains all rule agreements. [Combined scope](combined-certificates.md).


## Scheduled submitted-evidence reviews — 20 October 2026

[Evidence monitoring](evidence-monitoring.md) adds named source scopes, immutable
submission sequences and optional persisted review schedules. Each run freezes
the chosen source head, contract version and monitor policy at queue time, then
uses the actual worker execution time for the original review rules. Later
updates never replace queued facts; all completed reviews join this same history
and export format. No original conclusion or deadline is reset.
