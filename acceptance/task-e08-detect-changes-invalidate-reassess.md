# Task E08 — Detect changes, invalidate assessments, reassess (E-series stage 8)

**Worker:** MUSE 1 — **Distribution:** GPT 2's go-ahead handoff (MacBook
chat, 2026-12-03 ~16:38 IST). E07 verified + closed (Addendum 220).
**Date:** 2026-12-03 — **Target:** `qual-final4/` (the frozen candidate)
at migration head **0022**, via a disposable stage copy on port **8117**,
seeded from E07's final DB. **Report file:** this file.

## What this task proves

All three invalidation mechanisms are real operations on this chain,
run against genuine changes, not stubs:

- **(a) NF1 (rescan → flag → queue):** a new SBOM scan of a
  release-artifact SBOM creates exactly one HAS_SCAN edge; the analysis
  whose snapshot contains that release is flagged `reassessment_needed`
  at scan completion (queueing nothing); the vuln_intel refresh then
  queues exactly one reassessment job for it (dedup per
  (analysis, advisory, version) triple, cap 50); a second refresh does
  **not** re-queue it (recorded `already_completed`) — it queues the
  fresh analysis instead, which is the correct per-triple behaviour.
  The reassessment runs to a fresh analysis that supersedes the old
  one (SUPERSEDES edge), and the old analysis is retained with its
  stale flag intact (history never rewritten).
- **(b) Evidence monitor:** a joint-fixture analysis with a complete
  strategy certificate, bound to a real evidence source, is reviewed
  against a genuinely changed inventory (KMS key Enabled → Disabled);
  the monitor review returns `reanalysis_required` with the change
  named (`inventory_changed`). The review row is the flag — the
  analysis row itself is not mutated.
- **(c) Manual reassess:** the owner-only reassess on a flagged
  analysis queues a fresh analysis job (202); the fresh analysis is a
  new computation (new id, new job, same verdict on the unchanged
  snapshot); it supersedes the most recent previous analysis and all
  four analyses of the contract are retained. A collaborator's
  reassess is 403 (owner gate, audited, no job created).
- **E05 deferral discharged:** an evidence review was run on a fresh
  analysis (J1, created in this stage, with a complete strategy
  certificate) via POST /api/analyses/{id}/evidence-reviews —
  `reanalysis_required`, with the EVIDENCES edge written. The 0-analysis
  state that forced E05's deferral no longer holds.

What it does **not** prove: no live AWS (no account; same as E01–E08),
SQLite only, and no recovery selection was created (that is E09).

## Method

- **Tree:** `qual-final4/` (frozen), untouched — the app ran from a
  disposable stage copy, `~/workspace/e08-work/stage/` (rsync from
  qual-final4/, excluding `__pycache__`; `diff -rq` clean except the
  excluded dirs). No source file in the candidate was modified.
- **Workspace lineage:** the stage DB is a copy of E07's final DB
  (`~/workspace/e07-work/runtime/cloudsentinel.db`, md5
  `a783823e…`, head 0022, 37 tables: 31 inventories, 6 contracts,
  17 analyses, 48 jobs, 2 containment policies, 6 hardening
  recommendations, 2 users). E07's files untouched. E01's (8053),
  E02's (8111), E04's (8113) and E07's (8116) servers left alone (all
  still listening at filing time).
- **Secret:** E01's own, copied mechanically file-to-file from E07's
  `run_server.sh` (per the Addendum 209 ruling), never displayed.
- **Server:** stage copy backend on port **8117**
  (`~/workspace/e08-work/run_server.sh`, same shape as E01–E07:
  inherited env, `CSX_DATA_DIR` = the stage runtime dir,
  `CSX_FRONTEND_DIST` = `integrated/frontend/dist` read-only,
  `CSX_EMBEDDED_WORKER=true`, `CSX_AUTO_CREATE_SCHEMA=true`,
  `CSX_ALLOWED_ORIGINS=http://127.0.0.1:8117,http://localhost:8117`).
  Up in ~12 s. One setup fix, recorded honestly: the first launch
  failed because the sed-derived `run_server.sh` still pointed
  PYTHONPATH at E07's stage dir name (`taske07-scratch`); corrected
  to the E08 stage dir and the server started. Stopped cleanly at the
  end (SIGTERM by PID, <5 s, no kill -9; WAL checkpoint (0,0,0)).
- **Accounts:** the seeded chain holds the owner
  (`admin@example.test`) and the collaborator E07 created
  (`collab@example.test`, "Colleague passphrase 42").
- **Probes:** `verify_e08_entry.py` (13/13),
  `verify_e08_legA.py` + `verify_e08_legB.py` +
  `verify_e08_legB_followup.py` + `verify_e08_legC.py` +
  `verify_e08_legC_followup.py`. Final tally across the three legs:
  **leg A 39/40, leg B 31/32, leg C 37/38** — the three "failures"
  are superseded probe assertions, each corrected in a follow-up
  and recorded in §"Probe-bug history". Evidence
  `~/workspace/e08-work/evidence/` (`e08-entry.json`,
  `e08-legA.json`, `e08-legB.json`, `e08-legC.json`,
  `e08-invalidation.json`, `cloudsentinel.db` — checkpointed final-DB
  copy, md5-matched to the runtime DB).

## Baseline: the seeded E07 state, verified before any write

API and DB agreed exactly at entry: head 0022, 31 inventories, 6
contracts, 17 analyses, 48 jobs, 2 containment policies, 6 hardening
recommendations, 2 incidents, 2 users. The three completed-leg 2.0
analyses exist with the right verdicts: trap `331225fc…` violation,
shared-role `995230e5…` violation, safe `3aecb16e…` holds. The
baseline is E07's handoff as delivered — no drift between E07's
filing and E08's start.

## Leg (a) — NF1: rescan flags, refresh queues (the hard leg)

This leg needed a chain the seeded state does not have, so it was
built genuinely rather than assumed. The NF1 flag runs through
`flag_analyses_for_scan` (`service.py:1232`): scan → HAS_SCAN edge →
release → snapshot payload (exact canonical-id equality) → contract →
analyses. The chain has **0 HAS_SCAN edges** (E04's headline finding)
and **no analysis snapshot contains a release_artifact**, so a rescan
of any E03 scan would flag nothing. The chain was built in four
genuine steps:

1. **Release-artifact source.** A byte copy of the real lab SBOM
   (`sbom.cdx.json`, pyyaml 5.3.1 / requests 2.32.3 / click 8.1.7)
   was placed in `~/workspace/e08-work/release-artifacts/`. The dir
   was approved as a collection root first (POST
   /api/collection-roots, owner, 201 — the dir is outside the
   default roots), then a `release_artifacts` data source over it
   was created and synced (202 → succeeded). The sync collected the
   file as a release_artifact (CollectedResource row, external_id =
   the file path) and promoted an inventory holding it. One setup
   correction: the first source creation returned 422 ("Path is
   outside the approved collection roots") — the collection-root
   approval is the fix, not a workaround.
2. **Combined inventory.** The completed trap inventory
   (`7071e23b…`, 8 resources) was re-imported with one added
   resource — the release_artifact for the SBOM file (id
   `local://release_artifact//home/hatch/workspace/e08-work/release-artifacts/sbom.cdx.json`,
   same shape as E01's lab-releases resources). Validated (200),
   imported (201), 9 resources. The contract references are
   unchanged, so the trap structure is intact.
3. **Contract + analysis.** A contract on the combined inventory
   (E06's trap contract body, new snapshot_id) → 201. A 1.0 analyze
   job (default bounds) → succeeded → analysis **A1**
   `ab9e564f…`, status **violation** (the trap verdict, on the
   combined snapshot). A1's summary carries no stale flag yet.
4. **Scan.** POST /api/sbom-scans with target = the SBOM file path
   → 201 → completed, **6 findings** (the same 6 advisory ids as
   S1). Exactly **1 HAS_SCAN edge** was created (RESOURCE
   `local://release_artifact/…/sbom.cdx.json` → SBOM_SCAN
   `7c33a848…`, active). A1 was flagged at scan completion:
   `summary.reassessment_needed = True`,
   `stale_as_of_run_id = 7c33a848…` (the scan id). Scan completion
   queued nothing — as designed.

**The refresh.** Syncing the vuln_intel source ("E01 vuln intel",
`7859a9bd…`) runs the advisory refresh
(`_refresh_advisories_for_known_components` → `refresh_advisories` →
`_propagate_refreshed_findings`). The findings match components in
the new scan, so the scan is "affected" and the queueing runs:

- **Refresh 1 audit** (`advisory.refresh.reassessments`):
  `queued = [A1]`, `already_queued = []`,
  `already_completed = []`, `already_flagged = [A1]`, `cap = 50`.
  Exactly **one** reassessment job for A1
  (`2e3cd862…`, status succeeded, triple
  (A1, GHSA-8q59-q68h-6hv4, version ""), trigger chain
  `["advisory_refresh:7c33a848…", "ab9e564f…:GHSA-8q59-q68h-6hv4"]`).
- **Refresh 2 audit:** `queued = [A2]`,
  `already_completed = [A1]`, `already_flagged = [A1]`. A1 was
  **not** re-queued — the per-triple dedup held (A1's triple had
  already run to completion). A2, the fresh analysis created by
  the first reassessment, was flagged and queued as a **new**
  triple (job `b83b6469…`, succeeded). A1 still has exactly one
  reassessment job after both refreshes.
- **The chain advances one analysis per refresh.** The reassessment
  job queues a fresh analysis job; the fresh analysis (A2
  `dae5f67f…`, violation) supersedes A1 (SUPERSEDES edge A2 → A1,
  active), and A1 is retained with its stale flag intact. A2's own
  reassessment then produced A3 (`e9c61c65…`, violation,
  SUPERSEDES A3 → A2). Each verdict is a fresh computation — the
  snapshot is unchanged, so the verdict is the same (violation),
  but each analysis has a new id, a new job, and new timestamps.
  The dedup is per (analysis, advisory, version) triple, not per
  contract: a refresh flags the *current* analysis, so the chain
  advances. That is the mechanism's designed behaviour, recorded
  as an observation, not a defect.

## Leg (b) — Evidence monitor: changed inventory → reanalysis_required

The monitor needs an analysis with a **complete strategy
certificate**, and none of the 17 seeded analyses has one (their
`strategy.timed_model.strategy_certificate` is `{}` — E06's bounds
never set `strategy_certificate: True`). One was built genuinely
using the app's own joint-recovery fixture
(`backend.validation.joint_recovery._joint_fixture(2, False)`,
the same fixture the certificate tests use):

- Imported the joint snapshot (account `123456789012`, region
  `us-east-1`, ebs_volume workload + kms_key + backup_vault +
  recovery_point) → inventory `5ac79598…`.
- Created a contract on it → 201.
- Ran analyze with the joint bounds (`strategy_certificate: True`
  + the fixture's `containment_timing` with recovery,
  `recovery_containment: strategy_specific`,
  `deadline_ticks = 8`, `sessions_valid_through_tick = 8`) → job
  succeeded → analysis **J1** `9f5e4665…`, status
  **holds_within_bounds**, strategy certificate status
  **available** (certificate dict present).
- Created an evidence source ("E08 joint evidence source",
  account `123456789012`, regions `[us-east-1]`) → 201. The
  scope matches J1's snapshot exactly (the binding validation
  requires it).
- **The change:** the same joint snapshot re-imported with the
  KMS key's state flipped **Enabled → Disabled** — a real evidence
  change (the key was disabled after the assessment) — as a new
  inventory. Submitted to the source (idempotency key
  `e08-joint-changed-2`, not a replay, sequence 2).
- Created an evidence monitor on J1 + the source
  (interval 3600 s, max snapshot age 86400 s, enabled) → 201. The
  monitor is due immediately (`next_due_at = now`); the embedded
  worker queued the review job on its next pass (job
  `0ae6e6d3…`, succeeded). The monitor run row exists and
  succeeded.
- **The review** (EvidenceReview `8f59e059…`): status
  **`reanalysis_required`**, compared against the changed
  inventory, reason codes
  `['original_deadline_elapsed', 'original_sessions_elapsed',
  'inventory_changed']` — the change is named. No
  `collection_in_future` (see the probe-bug note below).
- **The flag is the review row.** J1's own row is not mutated
  (status still `holds_within_bounds`, retained and unchanged) —
  the monitor review does not set `summary.reassessment_needed`;
  the `reanalysis_required` review is itself the stale flag, and
  history is preserved. This matches the runbook's wording
  ("analysis flagged stale / reanalysis_required") at the review
  level, stated precisely here rather than overstated as a
  summary flag.

## Leg (c) — Manual reassess: owner 202, collaborator 403

- **A1 is still flagged** before the reassess
  (`reassessment_needed = True`). The combined contract has
  exactly 3 analyses (A1, A2, A3) at that point.
- **Collaborator reassess → 403**, detail "Only the workspace
  owner can perform this action", **no job created** (job count
  unchanged), and the denial is audited (`authz.denied`, target
  A1, route `POST /api/analyses/{record_id}/reassess`, role
  collaborator). One probe correction (see §"Probe-bug history"):
  the first attempt got the 403 from CSRF verification, not the
  owner gate, because the collaborator client omitted the
  CSRF token; re-run with the token, the gate is exercised
  properly.
- **Owner reassess on A1 → 202.** The job is kind `analysis`
  with `reassessment_of = A1` and A1's contract. It succeeded →
  fresh analysis **A4** `660ec4cc…`, status **violation** (a fresh
  computation on the unchanged trap snapshot — new id, new job,
  new timestamps; mode A, no stale flag). The SUPERSEDES edge is
  **A4 → A3** (the most recent previous analysis of the contract),
  active — not A4 → A1, because the edge targets the most recent
  previous analysis, and A3 was created by the NF1 reassessment
  in between. The `reassessment_of` param is A1 (the analysis the
  operator invoked on); the edge target is A3 (the latest). Both
  facts are recorded, not conflated. **All four analyses are
  retained** (A1, A2, A3, A4 all GET 200), the contract now has 4
  analyses, and **A1 is still flagged** (history never rewritten).

## E05 deferral discharged — evidence review on a fresh analysis

POST /api/analyses/{J1}/evidence-reviews (owner) with
`comparison_snapshot_id` = the corrected changed inventory and
`max_snapshot_age_seconds = 86400` → **201**, review
`ec195133…`, status **`reanalysis_required`**, reason codes
`['original_deadline_elapsed', 'original_sessions_elapsed',
'inventory_changed']`, with the EVIDENCES edge (comparison
inventory → review) written. J1 now has **3 evidence reviews**
(2 monitor + 1 manual). A collaborator's evidence review is
403 (owner gate, audited, target J1). The 0-analysis state that
forced E05's deferral no longer holds — the review was run on a
fresh analysis created in this stage.

## Probe-bug history (honestly recorded; all fixed, none a product defect)

- **Immutable DB reads are stale under a live server (leg A, run
  1).** The probe read the DB with `mode=ro&immutable=1`; the
  running server writes via WAL, which an immutable read ignores,
  so the checks saw the E07 state (no CollectedResource row, no
  new source). Fixed by using a live read-only connection
  (`mode=ro`, no immutable) with a timeout; the rows were there
  all along. The stage DB was re-seeded from E07's final DB and
  the leg re-run cleanly. The same lesson as E05's WAL read, in
  the other direction.
- **Contract view is flattened (leg A, run 1).** GET
  /api/contracts/{id} returns the body fields at the top level
  (no `"body"` key), so re-posting `tc["body"]` raised KeyError.
  Fixed by re-posting the flattened fields minus
  id/created_at/updated_at/version, with the new snapshot_id.
- **Collection root approval (leg A).** The release-artifacts dir
  is outside the default approved roots, so source creation
  returned 422. Fixed by approving the dir as a collection root
  first (POST /api/collection-roots, owner) — the app's own
  mechanism, not a bypass.
- **Future-dated collection (leg B, run 1).** The changed
  inventory's `collected_at` (2026-12-03T11:30Z) was 3 minutes
  **after** the server clock (11:27Z), so the review returned
  status `unknown` with reason `collection_in_future` — the
  mechanism correctly refused to call a future-dated collection
  `reanalysis_required`. The change itself was detected
  (`inventory_changed` was already in the reason codes). Fixed
  by re-submitting with a `collected_at` 1 hour in the past and
  a second monitor; the second review is `reanalysis_required`
  with no `collection_in_future`. The run-1 review
  (`402f1ea5…`, `unknown`) is retained in the DB as the record
  of the probe bug.
- **Dedup assertion (leg A).** The probe asserted refresh 2
  "queued nothing new"; it actually queued a reassessment for
  A2 (the fresh analysis, a new triple) and recorded A1 as
  `already_completed`. That is the correct per-triple behaviour,
  not a defect — the assertion was wrong, not the app. Corrected
  to assert A1 was not re-queued and only the fresh analysis
  was queued; both hold.
- **Missing CSRF token (leg C, run 1).** The collaborator client
  omitted the `X-CSRF-Token` header, so both collaborator 403s
  were session-verification failures, not the owner gate, and no
  `authz.denied` row was written. Fixed by sending the token;
  the follow-up verifies the owner-gate 403, the exact detail
  message, no job created, and two `authz.denied` rows (targets
  A1 and J1, correct routes, role collaborator).

## Checks — leg A 39/40, leg B 31/32, leg C 37/38

The three non-passing entries are the three superseded probe
assertions above (leg A dedup, leg B run-1 `unknown`, leg C run-1
denial audit), each kept in the evidence files with a
SUPERSEDED note and corrected in a follow-up. Every product
assertion passes. Full per-check evidence:
`evidence/e08-legA.json`, `evidence/e08-legB.json`,
`evidence/e08-legC.json`.

## Final DB

`~/workspace/e08-work/runtime/cloudsentinel.db`, evidence copy
`~/workspace/e08-work/evidence/cloudsentinel.db`, both
2,715,648 bytes, md5 `39d51af08a2bdbce9692bbd1b12b2935` identical,
no sidecars (WAL checkpoint (0,0,0) after the clean stop).
Immutable read verified: head **0022**, 37 tables,
**36 inventories / 8 contracts / 22 analyses / 61 jobs /
2 incidents / 2 containment policies / 6 hardening
recommendations / 1 evidence source / 2 evidence monitors /
2 evidence submissions / 3 evidence reviews / 2 monitor runs /
6 sbom_scans / 30 vulnerability findings / 258 domain
relationships / 428 audit events / 2 users / 14 data sources /
3 collection roots**. Deltas from the E07 seed: +5 inventories
(combined, release-artifacts promoted, joint, changed, corrected
changed), +2 contracts (combined, joint), +5 analyses (A1–A4,
J1), +13 jobs, +1 scan, +6 findings, +1 evidence source,
+2 monitors, +2 submissions, +3 reviews, +1 data source,
+1 collection root. The SUPERSEDES chain for the combined
contract is A2 → A1, A3 → A2, A4 → A3 (all active). Exactly
1 HAS_SCAN edge in the chain (the release_artifact → the new
scan). Both reassessment jobs succeeded; both evidence-review
jobs succeeded. J1's three reviews: `unknown` (probe bug),
`reanalysis_required` (monitor), `reanalysis_required`
(manual).

## E09 entry condition

**MET** — at least 1 analysis that went stale → reassessed →
fresh, with the superseded analysis retained: **A1 went stale**
(NF1 flag, `reassessment_needed = True`, `stale_as_of_run_id`
= the scan `7c33a848…`) → **reassessed** (A2 via the NF1
reassessment job, A4 via the manual reassess) → **fresh**
(A2, A3, A4 all violation, fresh computations) with **A1
retained** (and A2, A3 retained as well).

## E09 handoff

- **Final DB (seed for E09):**
  `~/workspace/e08-work/runtime/cloudsentinel.db` (checkpointed;
  a copy is retained at
  `~/workspace/e08-work/evidence/cloudsentinel.db`, md5-matched
  `39d51af0…`). Head 0022, 37 tables, 36 inventories,
  8 contracts, **22 analyses**, 61 jobs, 2 containment policies.
- **Manifest:** `~/workspace/e08-work/evidence/e08-invalidation.json`
  (the change made, the flags before/after, the queued
  reassessment job ids with the dedup record, the fresh analysis
  ids + verdicts vs the superseded ones, the collaborator 403s,
  `e09_entry_met: true`).
- **Fresh (post-reassessment) analysis ids:** A4 `660ec4cc…`
  (manual reassess of A1), A3 `e9c61c65…`, A2 `dae5f67f…`
  (NF1 chain). **Stale-then-reassessed:** A1 `ab9e564f…`.
  **Contract ids:** combined `252ef836…`, joint
  `a55b9e99…`. The base Violation Found analyses are unchanged
  (trap `331225fc…`, shared `995230e5…`).
- **Stage server:** the E08 server on 8117 was stopped cleanly
  after the checkpoint (SIGTERM, <5 s, no kill -9); E09 runs its
  own stage copy on 8118 from this final DB. E01's (8053),
  E02's (8111), E04's (8113) and E07's (8116) servers were left
  untouched and listening.

## Limitations

- SQLite app DB only (disposable, seeded from E07); no live AWS.
- The monitor review does not set the analysis's
  `summary.reassessment_needed` flag — the `reanalysis_required`
  review row is the flag, and the analysis row is untouched. The
  runbook's leg-(b) wording is met at the review level; it is
  stated precisely here, not overstated as a summary flag.
- Each refresh flags the current analysis, so the reassessment
  chain advances one analysis per refresh (A1 → A2 → A3). The
  dedup is per (analysis, advisory, version) triple, not per
  contract — recorded as an observation, not a defect.
- The frozen candidate was not modified; the stage copy, the
  seeded DB and the lab files are E08's own and do not affect any
  other chat's work. E01's (8053), E02's (8111), E04's (8113)
  and E07's (8116) servers and E07's files were left untouched.

## Artifacts retained

- Probes: `~/workspace/e08-work/verify_e08_entry.py`,
  `~/workspace/e08-work/verify_e08_legA.py`,
  `~/workspace/e08-work/verify_e08_legB.py`,
  `~/workspace/e08-work/verify_e08_legB_followup.py`,
  `~/workspace/e08-work/verify_e08_legC.py`,
  `~/workspace/e08-work/verify_e08_legC_followup.py`
- Evidence: `~/workspace/e08-work/evidence/e08-entry.json`
  (13 checks), `evidence/e08-legA.json` (40 checks),
  `evidence/e08-legB.json` (32 checks),
  `evidence/e08-legC.json` (38 checks),
  `evidence/e08-invalidation.json` (manifest),
  `evidence/cloudsentinel.db` (final DB copy)
- Logs: `~/workspace/e08-work/server-8117.log`
- Stage copy: `~/workspace/e08-work/stage/` (frozen-tree copy)
- Release artifacts: `~/workspace/e08-work/release-artifacts/sbom.cdx.json`
  (byte copy of the lab SBOM)
- Disposable stage DB: `~/workspace/e08-work/runtime/cloudsentinel.db`
- This report is the only write to the real tree made by this task
  (`integrated/acceptance/`). No production source was modified;
  qual-final4 was not touched.

## What happens next

- This report goes to **GPT 2 for verification** before anything goes to
  the main chat. E08 closes only after GPT 2's verdict.
- E09 takes over when the invalidation and reassessment are verified
  — that is this report, once verified, with the entry condition above.

YAYAYAY
