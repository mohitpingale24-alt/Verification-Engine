# D9 policy-pair comparison script — note

Written 2026-12-07 (Green Peas, VM only, no run, no Mac touch),
per the second-run plan's §4 spec
(`second-run-plan.md`). The plan said the script did not exist
yet and is written before the run — this is that write.

## The script

`harness/measure_d09_policy_pair.py` (9,623 B).

- **Usage (plan step 6):**
  `python3 harness/measure_d09_policy_pair.py . <run-id> runs/<run-id>/proposals.json`
- **Input:** the proposals JSON pulled from the Mac (plan step
  3.3): `{"lab_run_id", "source", "excessive": {row},
  "alternative": {row}}`. Each row carries the P5 design §2.2
  fields (id, job_id, graph_fingerprint, status, cut_ids,
  findings_closed, advisories_closed, cost_total,
  cost_is_lower_bound, verification, contract_ids, created_by,
  created_at). The roles are assigned at pull time by matching
  each row's job_id against the lab run's L5 / L7 synthesis
  jobs; the script checks the two job_ids are present and
  distinct (a same-row-twice mistake is caught here).
- **Output:** `runs/<run-id>/d09-policy-pair-comparison.json`
  (dimension 9, status measured, tree + machine + inputs +
  worker named per the §5.2 rule).
- **Cost rules (design §2.2 + plan §4):** cost_total NULL is
  "unknown", **never 0**. cost_is_lower_bound True means the
  number is a lower bound, not a total — a lower bound is never
  compared as a total. A numeric comparison ("alternative
  cheaper" / "excessive cheaper" / "equal", with the
  difference) is asserted **only** when both costs are numbers
  AND neither is a lower bound. Otherwise the outcome is "not
  comparable" with the reason named. The comparison is the
  pair, not a score.
- **Validations (fail loudly, write no record):** exactly the
  two roles; every required field present; the two
  graph_fingerprints equal (a mismatch invalidates the
  comparison — different chain / findings); cost_total a
  number or null; cost_is_lower_bound a bool.

## Companion change: `measure_d09.py` picks up the comparison

The plan's step 6 says to re-run `measure_d09.py` so the D9
record (`d09-remediation-cost.json`) carries the measured
policy-pair half instead of `awaiting`. As written,
`measure_d09.py` hardcoded the awaiting half — the re-run
would have silently produced an awaiting D9 record even after
the comparison was measured. Fixed (minimal, marked in the
file): before building the value, it checks for
`runs/<run-id>/d09-policy-pair-comparison.json`; if present,
the record is `partial: False`, `awaiting_parts: []`, and
`policy_pair_comparison` is `{"status": "measured",
"comparison_record": ..., "cost_comparison": ...,
"same_chain": ..., "graph_fingerprint": ...}`; if absent, the
awaiting half and `partial: True` stand as before.

## The test — `test_harness.py`, now 11 checks

- **Check 9 renamed and widened** (`d9-policy-pair-honestly-stated`):
  it now accepts both honest states — partial with the half
  awaiting (first run), or not partial with the half measured
  and the comparison record present (second run). As written
  it asserted awaiting only, so it would have failed the
  second run's records.
- **Check 11 added** (`d9-null-cost-never-zero`): two synthetic
  proposals, in memory, no files. The excessive side carries
  cost_total NULL + cost_is_lower_bound True; the alternative
  side carries cost 2.0. It asserts: the NULL side reads
  "unknown" (never 0); the known side reads 2.0; the outcome
  is "not comparable" with the reason naming NULL/unknown;
  the NULL side is never named cheaper; a fingerprint mismatch
  raises ValueError; and with both costs known (5.0 vs 2.0,
  neither a lower bound) the outcome is "alternative cheaper"
  with difference -3.0.
- **Count: 10/10 → 11/11.** The count changed because a check
  was added, not because a threshold moved.

## Verification (all on 2026-12-07, VM only)

1. `python3 harness/test_harness.py . run-20261207-vm1` →
   **11/11 harness checks passed**, exit 0. (Check 9 passes on
   the first-run records: partial + awaiting; check 11 is the
   unit test.)
2. CLI smoke test (synthetic proposals, scratch work dir under
   /tmp, exact plan command shape): record correct — NULL is
   "unknown", outcome "not comparable", no 0 anywhere in the
   costs. Scratch dir removed.
3. Pickup test (throwaway run id `d09-pickup-test`): the
   comparison script wrote the comparison record (alternative
   cheaper, difference -3.0); the `measure_d09.py` re-run
   picked it up — D9 record `partial: False`,
   `awaiting_parts: []`, policy-pair `measured` with the
   comparison outcome. The throwaway run dir was removed;
   `runs/` holds only the three real run dirs
   (`run-20261207-vm1`, `dry-run-20261207-vm1`,
   `d12-rerun-20261207`).

## Design basis + limits

- P5 action-space design §2.2, **verified PASS (Addendum 366,
  2026-12-07 ~19:22 IST)** — D1–D5 ruled, migration 0028
  (down_revision 0027). Implementation is queued for Beta
  (the design owner) after its reproducibility policy note
  closes; do not dispatch it elsewhere.
- The script compares rows pulled from the table; it does not
  pull them (pull step is plan step 3.3 — list endpoint
  preferred, read-only DB query as fallback). It has not run
  against real proposals: no proposals table exists yet.
- The script is written against the design, not against a
  live table. If Beta's implementation changes a field, the
  script's REQUIRED_FIELDS list is the place that changes —
  and the change must be recorded here, not silently absorbed.

## Files

- `harness/measure_d09_policy_pair.py` (new)
- `harness/measure_d09.py` (pickup change, marked in-file)
- `harness/test_harness.py` (check 9 widened, check 11 added; 11/11)
- This note: `d09-comparison-script-note.md`
