# Final Acceptance Closure — Item 10: Pair Execution Limitation

**Worker:** MUSE 1 (Sun Burn) · **Date:** 2026-12-05 · **Status: filed for verification**
**Report:** `dev/acceptance/task-final-pair-execution.md` (this file)
**Evidence:** `~/workspace/final-acceptance-work/pair-execution/`
**Verification tree:** isolated copy of `integrated/` (`work-copy/`, head 0022) — per GPT 2 Addendum 241
**Landing tree:** `dev/` (head 0018 → **0019**) — all corrections land in dev/ only
**Never touched:** `qual-final4/`, the Mac, the live app.

## 0. Summary

The brief's limitation is real and was reproduced live: on the qualified build, an
approved pair naming release 1.0 or 3.0 — or any pair without advisory coverage —
sailed through create (201), approve (200), evaluate (201, null prediction),
approve-execution (200), and was only refused at restore, **after** the lab bundle
had run (execution `blocked`, explicit error, audited — but not pre-execution).
There was no silent substitution anywhere (executed_pair stayed null,
fallback_used false on every blocked flow).

The resolution is the explicit pre-execution refusal, not coverage extension:
1.0 is rejected on schema/migration and 3.0 on artifact sha mismatch — advisory
coverage cannot fix either, so extending coverage is not a genuine option for
them. The fix refuses an ineligible pair at **evaluate** (409 + `recovery_execution.refused`
audit, no execution row created) and re-checks at **restore** (409 + audit, selection
flipped back to "selected", execution stays "approved", no lab work runs), closing
the evaluate→restore window. The eligible path is untouched: 2.0@backup executes
exactly as authorized (succeeded, 0 rows lost, executed_pair == required pair,
fallback_used false).

The fix is verified live on the isolated integrated/ copy (59/59 tests, real
8133 server over HTTP) and landed in dev/ (head 0019, autogenerate diff empty,
59/59 tests in dev/).

## 1. Investigation — what happens today

### 1.1 dev/ has no execution path at all (structural finding)

`find` for `gaps_recovery.py` in dev/ → nothing. No `RecoveryExecution`
anywhere in dev/. dev/database.py has `Job` and `RecoverySelection` only.
dev/main.py has only three selection routes (GET list, POST create, POST
approve). No evaluate/restore/executions routes, no gaps_recovery import,
dev/lab/workflow.py has no binding logic. dev/ migration head is **0018**; the
executions table was created by migration **0019** (present in mseries/ +
integrated/ only). The port (§4) is therefore the prerequisite for any fix
in dev/ — the I05 precedent (byte-identical port, not reimplementation).

dev/ is otherwise substantially merged: main.py (2,748 lines vs integrated
2,883) HAS containment-policies, jobs/harden, jobs/recoverability,
hardening-recommendations, lab/releases, sbom-scans, evidence-monitors,
impact routes; lab/software.py is identical to integrated/'s
(`assess_payments_backups`, `read_offline_advisory`); engine/release_selection.py
is identical (`evaluate_pairs`).

### 1.2 Qualified-build behaviour (code read, integrated/gaps_recovery.py + lab)

- Routes: GET executions list (:616), GET execution (:629), POST evaluate
  (:637), POST approve (:725), POST restore (:748), POST cancel (:923), POST
  validate (:1010), GET export (:1036).
- `evaluate_execution` (:639): calls `_resolve_binding` FIRST (409 if the pair
  is no longer a recorded pair in the source lab run / the analysis plan
  vanished — a genuine pre-execution refusal for *that* case), then CREATES
  the RecoveryExecution row (status "evaluating"), then for postgres checks
  `docker_available()` → finish "unsupported" (E09's execution 0f14aba8…
  status unsupported is the observable contract — preserved), then runs
  `_evaluate_only` and finishes "evaluated" + audit `recovery_execution.evaluated`.
  **It does NOT check the pair's eligibility decision.**
- `_evaluate_only` (:491): runs the lab probe and computes the live assessment;
  if required_pair is not None and the pair's row is missing or decision !=
  "eligible" → selected = {} and `binding_note = "approved alternative %s@%s
  is not eligible in the live assessment"`. **evaluate_execution DISCARDS the
  note** — it records predicted_rto_ms null + empty selected and finishes as
  "evaluated".
- `approve_execution` (:726): only checks status == "evaluating" → an
  ineligible pair's execution CAN be owner-approved.
- `restore_execution` (:749): 404 checks → status must be "approved" (409) →
  selection must be "approved" (409) → `_resolve_binding` again →
  `check_selection_stale` (R01: stale → flip selection to "selected", audit
  `recovery_selection.stale`, 409, execution stays "approved") → mark "running"
  → run_lab bundle. The bundle runs the BASELINE control first, then the
  protected run, whose `_decide_bound_point` (workflow.py:185) re-runs the live
  assessment and blocks: outcome "blocked", execution finished status
  "blocked", error `"blocked: %s" % blocked_reason`, audit
  `recovery_execution.restored` (outcome blocked). **So the refusal IS explicit
  and audited — but at RESTORE time, after an execution row existed, was
  approved, and lab work (baseline control + protected setup incl. incident
  injection) already ran.** E09's blocked execution measured 699 ms.
- `_decide_bound_point` (workflow.py:185-315): required pair eligible → execute
  it exactly (archive points additionally pass `_independent_archive_validation`);
  not eligible → fallback_reason "approved alternative %s is not eligible in the
  live assessment (decision: %s)" → falls through to archive-fallback attempt;
  fallback used ONLY if the fallback pair is itself eligible AND in
  `authorized_fallback_pairs`; else blocked_reason = fallback_reason + " no
  authorized fallback qualifies: …". **No silent substitution anywhere.**
- `_resolve_binding` (:387): lab selections — required_pair parsed from
  alternative_id, must still be a recorded pair in the source LabRun's
  result.report.runs[].software_selection.pairs (else 409); analysis selections
  — alternative must still be a feasible plan in the source analysis (else 409).
  Authorized fallbacks: (a) approve-time `approved_fallback_alternative_id` in
  selection.detail, (b) any OTHER approved lab selection naming that pair.
  required_pair is None for analysis selections.
- `evaluate_pairs` (engine/release_selection.py): per release×point checks —
  manifest_approval, artifact (observed sha == pin), schema, migration,
  backup_integrity, restore_authority, infrastructure, deadline_estimate,
  vulnerability_policy (needs advisory coverage: manifest + advisory
  source/version + collected_at within max_advisory_age=1 day + manifest
  components ⊆ advisory covered_components + blocking is False). Outcome: any
  "failed" → rejected; any "unknown" → inconclusive; else eligible. **1.0 is
  rejected on schema/migration (manifest properties); 3.0 is rejected on
  artifact sha mismatch (observed `8cbeb3c47503…` vs pin `5af9912c1c03…`) —
  advisory coverage CANNOT fix either; only 2.0's eligibility depends on
  coverage. Extending coverage is therefore NOT a genuine option for 1.0/3.0
  — the resolution must be the explicit pre-execution refusal.**
- **Staleness does NOT cover the evaluate→restore window:**
  `compute_approval_fingerprint` (:266) for lab selections records only the lab
  run's result digest + the approved manifest digest; `check_selection_stale`
  (:317) compares those. Pins/advisory-store changes between evaluate and
  restore do NOT flip staleness → the window is genuinely open.
- `assess_payments_backups` (software.py:94) needs a REAL adapter instance —
  there is no adapter-free eligibility check; the check requires the
  `_evaluate_only` probe. `_progress_writer` (:163) no-ops safely when the
  execution row doesn't exist, so a pre-row probe can use a no-op progress
  lambda.

### 1.3 Probe R — reference behaviour, integrated/ stage copy

Probe `pair-execution/probe_pair.py` (TestClient, advisory env from E09's
retained store, manifest approved first, lab job → LabRun
`377da0f8-0e1e-4f37-adfa-1d94f336afc5`). Results `pair_reference.json`. Lab
pairs: 1.0@archive rejected, 1.0@backup rejected, 2.0@archive inconclusive,
2.0@backup inconclusive, 3.0@archive rejected, 3.0@backup rejected; selected
null. **ALL THREE backup pairs (1.0, 2.0, 3.0) sailed through: create 201 →
approve 200 → evaluate 201 (execution "evaluating", predicted_rto_ms null,
selected null) → approve_execution 200 → restore 200 → execution "blocked".**
3.0: selection `7c947dfd-297a-4b4c-a011-d4f5137fe570`, execution
`ac975bd6-5342-4dbc-83ef-013549c68eee`, error "blocked: approved alternative
3.0@backup is not eligible in the live assessment (decision: rejected) no
authorized fallback qualifies: no eligible archive: every alternative pair was
rejected or inconclusive (3 evaluated)", measured_duration_ms 13 (protected
run only; E09's 699 ms included the baseline). Audit trail per pair: created →
approved → evaluated (predicted_rto_ms null) → approved → restored (outcome
blocked). NO refusal audit row before restore. Binding records: executed_pair
null, fallback_used false everywhere — **no substitution**; note the A2B (b)
accumulation: flow_2.0's binding listed authorized fallback 3.0@backup (via the
earlier approved 3.0 selection) and flow_1.0's listed 3.0 + 2.0 — authorization
≠ eligibility (the fallback attempt still requires the fallback to be eligible,
so all blocked).

### 1.4 Probe D — dev-copy behaviour before the fix

Same probe against the dev-copy; results `pair_dev_before.json`. Same lab pairs.
All three pairs: create 201 → approve 200 → **evaluate 405** (no route) →
executions list **404**. Audit shows ONLY `recovery_selection.created` +
`recovery_selection.approved`. **In dev/, an approved ineligible pair sits
approved forever: never executes, never refused, no error, no audit beyond the
approval.**

### 1.5 Observation: the retained E09 fixture has expired (honest expiry, not a defect)

`read_offline_advisory` (software.py:283): under the qualification-control path
(index.qualification_control is True AND env CSX_LAB_QUALIFICATION_CONTROLS ==
'1') it SKIPS its own runtime-version + db-age checks and returns the advisory
with collected_at = index['db_built_at']; BUT `evaluate_pairs`' coverage check
ALWAYS applies the 1-day max_advisory_age against collected_at. Consequence:
the retained E09 fixture (db_built_at 2026-12-03T11:43) is now ~2 days old →
**2.0 pairs are INCONCLUSIVE today, not eligible** (observed in Probe R).
For the fix verification, a FRESH store was built at
`pair-execution/advisories/` in the EXACT shape of
`test_gaps_recovery.py::_advisory_fixture` (blob `{"descriptor": {"name":
"grype"}, "matches": []}` saved as `<digest>.grype.json` with digest =
pins["2.0"]["sha256"] = `7dd527013d66124d16502ad5c3dec61e2d0c06481ac5390df11df5bea00e91a2`,
report_sha256 = sha256(blob) =
`c3610036ae87ce6aae342acc6807dde6d9d51360d27c7c27bacd55d7e099ba9a` — byte-identical
to E09's store, only db_built_at is current). E09's retained store at
`~/workspace/e09-work/advisories/` was NOT overwritten.

## 2. Method correction (GPT 2 Addendum 241)

The go-ahead's original method (verify on dev/) was corrected mid-task:
**RUN on integrated/, fixes land in dev/.** dev/ is at head 0018 and the gaps
modules are 0019–0022 in the merged tree — the limitation cannot be
investigated on dev/ at all. Verification therefore ran on an isolated copy of
integrated/ (`work-copy/`, diff-clean at creation); the fix was authored in the
dev-copy (the landing package) and copied into the isolated copy to verify (the
F1–F4 pattern). Everything else in the go-ahead stands (port 8133, this report,
file with GPT 2, completion to the main chat ending YAYAYAY).

## 3. The fix

All in `backend/app/gaps_recovery.py` only (no workflow.py changes, no schema
changes, no new routes). Three additions (diff vs the verified original
`d2e3bb6e…` is exactly these):

### 3.1 Helper — `_pair_ineligibility(result, required_pair)`

Returns the live assessment's verdict on the required pair as a refusal reason,
or None when the pair is eligible (or no pair is required). `_evaluate_only`
already computes this verdict as `binding.note`; the decision is appended from
the pair row when the live assessment still lists it, so the refusal names the
evidence: "approved alternative 3.0@backup is not eligible in the live
assessment (decision: rejected)".

### 3.2 Part 1 — evaluate-time refusal (`evaluate_execution`)

After `_resolve_binding` (which still 409s first when the pair is no longer
recorded) and before any execution row is created, for sqlite lab selections
with a required pair, run the `_evaluate_only` probe (no-op progress lambda —
no row exists yet to record progress in; the manifest token is set/reset around
the probe exactly as the main flow does). If the probe's note is present →
write audit row `recovery_execution.refused` (target = selection id, details
{adapter, required_pair, reason}) and raise **409** with
"<reason>; no execution was created". **No execution row is created**, nothing
is approvable, no restore can run. The selection stays "approved" — the
operator can re-evaluate after fixing the cause (e.g. refreshing the advisory
store) without re-approving.

Otherwise the row is created and the flow continues exactly as today, reusing
the pre-computed result instead of running the lab work a second time. A probe
*failure* is not a refusal: the exception is preserved and the existing
failed-execution path records it (same `_finish` call, same error text) — the
observable failure behaviour is unchanged.

### 3.3 Part 2 — restore-time re-check (`restore_execution`)

After the existing `_resolve_binding` + staleness checks and BEFORE marking the
execution "running" / before run_lab, re-run the `_evaluate_only` probe for
sqlite lab selections with a required pair. If the pair is no longer eligible
(binding.note present) → flip the selection back to "selected" (clear
approved_by/approved_at), write audit row `recovery_execution.refused` (target
= execution id, details {selection_id, adapter, required_pair, reason,
selection_flipped_to: "selected"}), raise **409** with "<reason>; fresh approval
is required". The execution stays "approved"; **no lab work runs**. A probe
failure is not a refusal: the restore proceeds and the failure surfaces through
the existing path. Reuses the SAME assessment as Part 1 (one function, one
verdict, two call sites).

### 3.4 Scoping limitation (recorded, not hidden)

The archive-validation failure path (pair eligible but the archive point fails
`_independent_archive_validation` at restore time) stays at the existing
restore-time gate — it is already explicit + audited + no substitution, and it
depends on the archive file's state at restore time (a legitimate restore-time
condition). The fix covers the DECISION (the cited 1.0/3.0/no-coverage
limitation). The Postgres path is unchanged: the docker check + "unsupported"
execution row behaviour is preserved (the row is the observable contract from
E09); the refusal applies only to sqlite lab pairs (required_pair is passed
only for sqlite). Analysis selections (required_pair None) are unaffected.

## 4. The port (prerequisite for any fix in dev/)

Ported into the dev-copy from mseries/ + integrated/, I05-style (byte-identical
where the source is the execution path; surgical only for main.py):

1. `backend/app/gaps_recovery.py` — NEW, whole copy from mseries/ (md5
   `d2e3bb6e55ed054933cc36d3f62f3242`, byte-identical to integrated/ + app-gaps/).
2. `backend/app/lab/workflow.py` — whole copy from integrated/ (md5
   `9bed33be…`); the entire dev-vs-integrated diff is 6 hunks, all A2B binding work.
3. `backend/app/schemas.py` — whole copy from integrated/ (md5 `0c829cb7…`); the
   only diff hunk is `RecoverySelectionApprove` (`fallback_alternative_id`).
4. `backend/migrations/versions/0019_gaps_recovery_executions.py` — NEW, whole
   copy from mseries/ (md5 `2e7c83d3…`); revision '0019', down_revision '0018';
   creates ONLY the `recovery_executions` table. Self-contained; dev/ head
   becomes 0019 (0020 notifications / 0021 job-retry / 0022 search-indexes are
   separate features, NOT ported).
5. `backend/app/main.py` — SURGICAL edits only: (a) `from . import gaps_recovery`
   after line 26; (b) `RecoverySelectionApprove` in the schemas import; (c)
   `gaps_recovery.reconcile_interrupted_executions(factory)` in the lifespan;
   (d) `app.include_router(gaps_recovery.router)`; (e) the approve route replaced
   whole with integrated/'s version (signature + A2B docstring + fallback
   validation + approval fingerprint + audit). After the port the remaining
   dev-vs-integrated main.py diff hunks are ONLY non-execution features
   (gaps_exports/notify/search, job-retry fields, import owner gate,
   destination denial, reserve_job_admission).
6. `backend/tests/test_gaps_recovery.py` — NEW, whole copy from integrated/ (54
   tests) with TWO dev/ adaptations (see §4.1).
7. `backend/app/lab/adapter.py` — whole copy from integrated/ (md5 `820a80d0…`,
   the I05-verified value). **Found by the failing suite, not the code read:**
   the first dev-copy run failed 15/56 (see §5.2); the cause was
   `AttributeError: 'SQLitePayments' object has no attribute 'restore_from_point'`
   — the gaps restore-point methods live here (abstract `restore_from_point`,
   `_restore_point = "backup"` default, concrete `restore_from_point`, and
   `restore()` drawing from the selected point).
8. `backend/app/lab/checker.py` — whole copy (md5 `63414af3…`): the
   archive-fallback expectation (backup_integrity_failure with an eligible
   archive that restored → 'recovered'/'recovery_failed').
9. `backend/app/lab/interface.py` — whole copy (md5 `b52de01b…`): the
   conditional-expectation comment.
10. `backend/app/lab/postgres_adapter.py` — whole copy (md5 `2469ba50…`):
    `restore_from_point` that always refuses (Postgres offers no named points).

`database.py` needs NO changes (its dev-vs-integrated diff is only index=True
additions + one docstring line = the 0022 search feature, out of scope).
`lab/validation.py`, `lab/rebuild.py`, `engine/local_recovery.py`,
`lab/software.py`, `engine/release_selection.py` are already identical.

### 4.1 Test-file adaptations for dev/ (honest, recorded)

The ported test file as written in integrated/ depends on two features dev/
does not have (0020 notifications, 0021 job retry): it imports `gaps_notify`
and `gaps_retry` at module level (only to register those models in
Base.metadata — no test uses them), and its migration test asserts head 0022.
Adapted minimally: the two imports became try/except (with a port-note comment),
and the migration test asserts head **0019** (upgrade 0019 → downgrade 0018 →
upgrade head == 0019, autogenerate diff empty). Nothing else in the file was
changed. The three new Item 10 tests (§5.1) were added to both copies.

### 4.2 Landing merge note (wave-1 concurrency)

Other wave-1 work landed in dev/ while this task ran (GPT 1 item 1: R4-L1
service.py fix + `test_r4_l1_shape_validation_deny_row.py` +
`test_i02_r3l1_destination_denial_audit.py` + `task-final-r4l1.md`; Green Peas
item 5: `task-final-browser-views.md` + Assessments.tsx/styles.css/dist).
One of those landings touched main.py: the R3-L1 destination-denial block
(lines 749–760 in dev/). The 9 whole-copy files were landed by copy (their
dev-vs-copy diffs showed ONLY my ported additions — no other chat touched
them), but **main.py was NOT copied wholesale** — the 5 surgical edits were
re-applied to the CURRENT dev/main.py, and the R3-L1 block is verified still
present (grep count 1). Post-landing full-tree diff dev/ vs dev-copy/ shows
ONLY the other chats' work + HANDOVER.md + the R3-L1 block — none of my landed
files differ.

## 5. Verification

### 5.1 Regression tests — 3 new Item 10 tests (in the ported file)

- `test_item10_rejected_pair_refused_at_evaluate`: 3.0@backup with fixture +
  manifest approved → evaluate **409** ("3.0@backup is not eligible in the live
  assessment", "(decision: rejected)", "no execution was created"); executions
  list empty; exactly one `recovery_execution.refused` audit (target = selection,
  required_pair == {release 3.0, point backup}); selection still "approved".
- `test_item10_inconclusive_pair_refused_at_evaluate`: 2.0@backup, manifest
  approved, NO fixture → evaluate **409** ("(decision: inconclusive)");
  executions list empty; exactly one refused audit.
- `test_item10_restore_refuses_when_pair_becomes_ineligible`: 2.0@backup with
  fixture → evaluate 201 → approve execution → the fixture blob is deleted
  (coverage lapses mid-flight) → restore **409** ("(decision: inconclusive)",
  "fresh approval is required"); selection flipped to "selected" (approved_by /
  approved_at None); execution stays "approved", no lab_report in its detail;
  exactly one refused audit (target = execution, selection_flipped_to ==
  "selected"); blob restored → re-approve selection 200 → restore the SAME
  execution → 200 **succeeded**.

### 5.2 Test suites — 59/59 passed in all three trees

- **work-copy (isolated integrated/ + fix): 59 passed** (56 existing + 3 new),
  117.74 s. The fix causes zero regressions in the ported suite.
- **dev-copy (port + fix): 59 passed**, 112.41 s. The FIRST dev-copy run was
  41 passed / 15 failed — all 15 were restore-success tests failing with
  `AttributeError: 'SQLitePayments' object has no attribute 'restore_from_point'`
  (the port gap in §4 items 7–10, found by the suite, not the code read).
  After porting the four files, 59/59.
- **dev/ after landing: 59 passed**, 97.83 s.
- Migration checks in dev-copy AND dev/: heads == **['0019']**, autogenerate
  diff **[] (empty)** with gaps_recovery imported (the diff is non-empty only
  when the model is unregistered — the same behaviour as mseries/, verified
  side by side).

### 5.3 Live probes — fix verified on the isolated integrated/ copy

Probe `pair-execution/probe_fix.py` (TestClient, fresh advisory fixture,
results `pair_fix.json`):

- Lab pairs with the fresh fixture: 1.0 rejected, **2.0 ELIGIBLE** (both points,
  all requirements verified), 3.0 rejected. Selected: 2.0@backup.
- **refuse_3.0:** evaluate **409** ("approved alternative 3.0@backup is not
  eligible in the live assessment (decision: rejected); no execution was
  created"), executions_count **0**, selection still approved.
- **refuse_1.0:** same for 1.0, count 0, selection still approved.
- **execute_2.0:** evaluate 201, predicted_rto_ms 0, selected_release 2.0,
  approve 200, restore 200 **succeeded**, 442 ms, **0 rows lost**, binding
  executed_pair 2.0@backup, fallback_used false. (The binding lists authorized
  fallbacks 3.0 + 1.0 from the earlier approved selections — authorization ≠
  eligibility; neither was used.)
- **window_refused:** evaluate 201 → advisory blob removed → restore **409**
  ("approved alternative 2.0@backup is not eligible in the live assessment
  (decision: inconclusive); fresh approval is required"), selection flipped to
  "selected", execution stays "approved", no lab report.
- **window_recovered:** blob restored → re-approve 200 → restore the SAME
  execution → 200 **succeeded**, 0 rows lost, executed 2.0@backup.
- Audit: `recovery_execution.refused` rows for all three refusals (3.0 + 1.0
  at evaluate targeting the selection; 2.0 at restore targeting the execution,
  with selection_flipped_to).

### 5.4 Real server on port 8133 (isolated integrated/ work-copy + fix)

`pair-execution/run_server.sh` (disposable runtime dir, fresh DB, fresh fixture
env, origins include 127.0.0.1:8133). `pair-execution/live_check_8133.py` over
real HTTP: setup 201, login 200, manifest approve 200, lab job succeeded,
lab pairs 2.0 eligible / 1.0 + 3.0 rejected; **3.0 evaluate 409** ("no execution
was created"), executions_count 0, refused audit row present; **2.0 evaluate
201, approve 200, restore 200 succeeded, 0 rows lost, executed_pair
2.0@backup, fallback_used false.** Server stopped cleanly afterwards (8133 free).

### 5.5 Postgres leg — not run live; covered by the suite

The fix's code paths are sqlite-only by construction (the pre-check requires
adapter == "sqlite"; the postgres docker check + "unsupported" execution row
run before any eligibility check, exactly as before). The suite's postgres
tests (`test_archive_fallback_postgres_has_no_archive_so_still_blocks`,
`test_postgres_restore_from_point_refused`) pass in all three trees, confirming
the postgres path is unchanged. No live PG cluster leg was run (the VM cluster
was not needed for this fix); PG auth was not exercised. Recorded as a
limitation, not a gap in the fix's coverage.

## 6. Files changed (dev/ landing)

| File | Change | Landed md5 |
|---|---|---|
| `backend/app/gaps_recovery.py` | NEW (port + Item 10 fix) | `455ff8eb…` |
| `backend/app/lab/workflow.py` | whole copy (A2B binding) | `9bed33be…` |
| `backend/app/schemas.py` | whole copy (`RecoverySelectionApprove`) | `0c829cb7…` |
| `backend/app/main.py` | 5 surgical edits (import, schema import, lifespan reconcile, router include, approve route) | — (R3-L1 block preserved) |
| `backend/migrations/versions/0019_gaps_recovery_executions.py` | NEW (creates `recovery_executions` only) | `2e7c83d3…` |
| `backend/tests/test_gaps_recovery.py` | NEW (ported + 2 dev/ adaptations + 3 Item 10 tests) | `dc9c752f…` |
| `backend/app/lab/adapter.py` | whole copy (`restore_from_point`) | `820a80d0…` |
| `backend/app/lab/checker.py` | whole copy (archive-fallback expectation) | `63414af3…` |
| `backend/app/lab/interface.py` | whole copy (comment) | `b52de01b…` |
| `backend/app/lab/postgres_adapter.py` | whole copy (`restore_from_point` refusal) | `2469ba50…` |

The five I05-verified md5s (workflow, adapter, checker, interface,
postgres_adapter) match the I05 byte-identical values exactly. The fix diff vs
the verified gaps_recovery.py original (`d2e3bb6e…`) is exactly the three
additions in §3 (helper + evaluate pre-check + restore re-check) — nothing else.

## 7. Limitations and non-goals

- Archive-validation failures at restore time stay at the existing gate (§3.4).
- Postgres live-cluster leg not run (§5.5); the postgres code path is unchanged
  by construction and covered by the suite's postgres tests.
- The retained E09 advisory store is expired (1-day window, §1.5); the fresh
  store built for this verification is in the evidence dir, not in the tree.
- No unrelated features ported: 0020 notifications, 0021 job retry, 0022
  search indexes, gaps_exports/notify/search, and the other main.py hunks were
  deliberately left out.

## 8. Evidence

- `~/workspace/final-acceptance-work/pair-execution/probe_pair.py`,
  `pair_reference.json` (before, integrated/), `pair_dev_before.json` (before, dev/)
- `~/workspace/final-acceptance-work/pair-execution/probe_fix.py`,
  `pair_fix.json` (after, work-copy)
- `~/workspace/final-acceptance-work/pair-execution/advisories/` (fresh fixture)
- `~/workspace/final-acceptance-work/pair-execution/live_check_8133.py`,
  `run_server.sh`, `server-8133.log`, `runtime-8133/`
- `~/workspace/final-acceptance-work/pair-execution/dev-copy/` (landing package),
  `~/workspace/final-acceptance-work/pair-execution/work-copy/` (verification
  tree, isolated integrated/ + fix), `~/workspace/final-acceptance-work/pair-execution/ref-copy/`
  (reference integrated/ copy, unmodified)

YAYAYAY
