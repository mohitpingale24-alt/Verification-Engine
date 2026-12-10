# P5 proposals table — implementation note (Beta, 2026-12-07)

**Status:** implemented in the VM, tests green. MacBook verifies
before anything lands. **The Mac is offline** — this is built
against the best available VM copy (see §1); the landing is a
rebase when the Mac returns, in the order §7.

Implements the design (`~/workspace/v4-work/p5-action-space/
p5-action-space-design.md`, Addendum 366 VERIFIED PASS) under
rulings D1–D5: migration **0028** (down_revision 0027), the
dedicated `proposals` table, the list endpoint, and the
single-proposal endpoint. No apply endpoint. No new control kind
(D5: the table lands first, on its own).

## §1 Build base and staleness — read this first

The Mac is offline, so there is no fresh Mac read. The build
tree is `~/workspace/v4-work/p5-proposals-implementation/build/`:

- **Base:** the p5-followed-hop mac-mirror
  (`~/workspace/v4-work/p5-followed-hop/mac-mirror/`, Mac branch
  `7cce5b0` + the followed-hop fix). Its `policy_synthesis.py`
  is byte-identical to the Mac file (md5 `b64cb015…`, Addendum
  366). Migrations through 0026.
- **Plus P9's 0027** (Red Panda's work tree,
  `~/workspace/v4-work/p9-operational-lab/work/`): the migration
  file `0027_p9_lab_runs.py` (copied verbatim), the `P9LabRun`
  model (copied verbatim into `database.py` — P9's code, not
  P5's, marked as such in the comment), and the three head-pin
  test files + `test_data_collection_g3_reassessment.py` (copied
  verbatim). The P9 tree's own backend is stale for P5 (its
  `policy_synthesis.py` is `63c378c2…`, not the Mac's, and its
  `main.py` has no P5 routes) — it was used only as the source
  for the 0027 chain link and the head-pin tests, never as P5
  code.
- **Plus the demo inventory JSONs + `runtime/`** from the
  mirror root (the integration test needs the demo JSONs; the
  `runtime/session.key` is regenerated at runtime and is
  excluded from both patches).

Staleness to record, not hide: the mirror is the Mac at
`7cce5b0` plus the followed-hop fix. Any Mac landing after
`7cce5b0` that touches `database.py`, `main.py`, or `worker.py`
is not in this tree, and the rebase must reconcile it. The
patch (`proposals-0028.patch`, §7) is diffed against
`base/` (mirror + P9 assembly), not against the live Mac —
the lander applies P9 first, then this patch, then re-reads
the three files and re-runs the tests on the Mac.

`policy_synthesis.py` is **untouched** (it is pin-covered;
the R2 obligations machinery tracks its callers). The worker
calls `synthesize()` and `mapping_table_fingerprint()` — both
already in the app pin — so no new pin entry is needed for the
writer itself; the app pin as a whole changes (see §7) because
`database.py` / `main.py` / `worker.py` changed.

## §2 What was built

### Migration 0028 — `backend/migrations/versions/0028_proposals.py`

- `revision = "0028"`, `down_revision = "0027"`.
- Creates `proposals` with exactly the design §2.2 columns:
  `id` (uuid pk), `job_id` (FK jobs), `inventory_id` (FK
  inventories), `contract_ids` (JSON list), `graph_fingerprint`
  (String(64)), `engine_commit` (nullable), `mapping_fingerprint`,
  `status` (CHECK: draft / verified / unknown / stale /
  superseded / rejected), `cut_ids`, `findings_closed`,
  `advisories_closed` (JSON lists), `cost_total` (Float,
  nullable), `cost_is_lower_bound` (Boolean), `verification`
  (CHECK: verified / "not re-verified" / unknown), `verdicts`
  (JSON dict), `stale_reason` (200, nullable),
  `rejection_reason` (500, nullable), `supersedes_id` /
  `superseded_by_id` (self-FKs, nullable), `created_by` (FK
  users), `created_at`.
- Indexes: one per `index=True` column (`job_id`,
  `inventory_id`, `graph_fingerprint`, `status`,
  `supersedes_id`, `created_at`), the two composites
  (`inventory_id, status`; `status, created_at`), and
  `ix_proposals_created_id` (the keyset-pagination index the
  `database.py` loop adds for every model — `Proposal` was
  added to that loop).
- Downgrade refuses while proposal rows exist (RuntimeError,
  "Downgrade would discard recorded synthesis proposals
  (evidence — Addendum 366 D4)"), mirroring the 0026/0027
  precedent for persisted evidence. With no rows it drops the
  table and the head returns to 0027 (`p9_lab_runs` untouched).
- No data migration: there are no existing proposal rows to
  backfill; Job `params` stay exactly as they are.

### The model — `backend/app/database.py`, `Proposal`

Follows the `ContainmentPolicy` / `HardeningRecommendation`
patterns (`String(36)` uuid pk with `default=uid`,
`String(20)` status with CHECK, JSON detail, `created_by` FK
to `users.id`, `created_at` float indexed). Defaults are
Python-side only (no `server_default`), matching the
existing models — the migrated schema matches the ORM exactly
(`compare_metadata` == [], tested).

### The writer — `backend/app/worker.py`, `persist_proposal`

Called from `run_once`'s `policy_synthesis` branch, in the
**same transaction** as the Job result write (design §2.5):
the Job row's `params` get `{"input", "result"}` and the
Proposal row is added + flushed before the same `db.commit()`.
A failed proposal write rolls the result write back with it —
no partial write. The old "no table fits" comment on that
branch is replaced (the table now exists).

Status mapping (design §2.3), decided from the result's
`status` and the Stage-2 lists:

| Result | Row |
|---|---|
| `stage1_only`, closest present | `draft`, verification `"not re-verified"`, verdicts `{}` |
| `verified`, `alternatives[0]` present | `verified`, verification `"verified"`, verdicts = `alternatives[0]["verification"]["contracts"]` |
| `no_verified_proposal`, closest in `unknown_candidates` | `unknown`, verification `"unknown"`, verdicts `{}` |
| `no_verified_proposal`, closest not attempted (deadline) | `draft`, `"not re-verified"` (Stage 2 never ran on it) |
| `no_verified_proposal`, closest in `rejected` | **no row** |
| `unknown` / no closest (unsat, no finding-closing cut) | **no row** |

The "no row for a Stage-2-rejected closest" is a decision,
not an omission: the candidate is proven to break recovery,
and the design's `rejected` state is *operator* rejection
(P9 L6, "in the operator's words") — recording an
engine-rejected candidate as a draft would present a known-bad
policy as a proposal, and recording it as `rejected` would
conflate the two rejections. The rejection, witness, and
falsified plans already live in the Job result JSON's
`rejected` list, referenced by `job_id`. The `unknown` row
carries verdicts `{}` — the per-contract unknown detail lives
in the Job result JSON's `unknown_candidates`; the row's
status says what happened.

Cost: `cost_total` is the proposal's `cost_total` (NULL when
the cuts carry no hardening weight), `cost_is_lower_bound`
is the proposal's flag (D1: cost unknown for v1, no invented
weights). `graph_fingerprint` is the result's fingerprint;
`mapping_fingerprint` is `mapping_table_fingerprint()` at
write time; `engine_commit` is read from the result workspace's
`supporting_evidence.manifest` (None in the worker today —
`run_policy_synthesis` does not pass an engine commit to
`synthesize()` — the column is nullable by design).

### The endpoints — `backend/app/main.py`

- `GET /api/v4/policy-synthesis/proposals` (new, list) —
  owner-scoped (`created_by == user.id`; an operator sees
  their own proposals), filters `?inventory_id=&contract_id=
  &status=`, keyset pagination via the existing
  `collection_page` (limit 1–500, default 200, cursor scoped
  to the filter set). The `contract_id` filter is
  dialect-aware: `contract_ids` is a JSON list, and
  SQLAlchemy's JSON `.contains()` renders a LIKE substring
  match on both dialects — wrong (`contract-1` would match
  `contract-10`) — so the predicate is stated explicitly
  (Postgres: the JSONB `?` element operator; SQLite:
  `EXISTS (SELECT 1 FROM json_each(...))`). The Postgres
  branch is untested here (the migration tests are
  SQLite-only, per the programme's own convention).
- `GET /api/v4/policy-synthesis/proposals/by-id/{proposal_id}`
  (new) — one proposal row by its own id, owner-scoped (a
  row belonging to another user reads as 404). The path
  segment is separate from the Job poll on purpose: a Job id
  must never resolve as a proposal id, and a proposal id must
  never resolve as a Job id (design §2.6).
- `GET /api/v4/policy-synthesis/proposals/{record_id}` (the
  Job poll, unchanged in shape) — the response gains
  `proposal_id` once the Job completes (None while running
  or when the run produced no proposal). The lookup follows
  the poll's own gate (any authenticated user may poll any
  Job; the result already carries the proposal's content) —
  the row itself is readable only through the owner-scoped
  endpoints.
- `POST /api/v4/policy-synthesis/proposals` (202) and the
  preview route are unchanged. Preview still writes nothing.
- **No apply endpoint.** There is no route that applies a
  proposal, and the test asserts the route table contains no
  `policy-synthesis` + `apply` route.

### The rename — `worker.py`, `_policy_synthesis_mapping_controls`

The followed-hop control's title is now
`"Undeploy <release> from <instance>"` (Addendum 366 §iii,
one-line change in the worker's title string, not a semantic
change). The scan→component control keeps `"Remove
<component> from <release>"` — the rename applies only to
the RESOURCE → RESOURCE followed-hop branch, where the
component side is the scanned resource. The worked-example
numbers are unaffected (the design's script builds its
controls inline).

### The upgrade admission rule — `worker.py`, `upgrade_target_admissible`

```python
upgrade_target_admissible(fixed_version, target_version) -> str | None
# None = admissible; else the reason for excluded_controls.
```

- target ≥ fixed_version → admissible; target < fixed_version
  → `"target_below_fixed_version"`; **no fixed_version →
  `"no_fixed_version"`** (Addendum 366 clarification: an
  advisory with no `fixed_version` cannot be named by an
  upgrade control — there is no version the target could be
  shown to be at or above). The version comparison is a
  small dotted-version tuple comparator (digit parts
  numerically, other parts lexicographically) — stdlib only,
  no `packaging` dependency (the app does not use
  `packaging`, and the Mac venv is not assumed to have it).
- This is the rule, tested, waiting for its caller: the
  upgrade-control builder lands in the follow-up (D5), and it
  calls this helper and records the reason in
  `excluded_controls`. The control kind itself is **not**
  built here — no new control kind lands with the table.

## §3 D1–D5 as implemented

- **D1** — cost unknown (lower bound) for v1. `cost_total`
  NULL + `cost_is_lower_bound` True wherever the cuts carry
  no hardening weight. No weights invented anywhere.
- **D2** — the tie label is MANDATORY with any new control
  kind; no new control kind lands here, so the label does not
  land either. The kind-preference ordering (upgrade >
  remove-component > undeploy) is RECOMMENDED, subject to
  Mohit's confirmation — not implemented, not pinned. The
  rename (§2) addresses the same confusion for the existing
  top-ranked control. The worked-example test records the
  tie explicitly: all three single-cut alternatives tie, the
  lexicographic tie-break picks the undeploy as closest, the
  upgrade ranks third.
- **D3** — VEX assertions are owner-only. The `vex-not-affected`
  control kind is designed but not built here (D5); the
  owner-only gate will be enforced by its builder (the same
  gate as the propose route) with the VEX document id required.
- **D4** — proposal rows are evidence (never job-pruned;
  downgrade refuses while rows exist). The list endpoint lands
  with the table; the list UI lands later.
- **D5** — the table lands first, on its own, as migration
  0028. No new control kind is built in this increment.

Refusals (design §3.3 iv–vii, Addendum 366 confirmed): no
synthesis control names a HAS_SCAN edge (in any increment),
no PROTECTS cut, no collection-leg cut, no adding a contract.
Nothing in this implementation builds any of them; the
synthesis module's own classification already refuses
controls that close no finding.

## §4 Tests — `backend/tests/test_p5_proposals.py` (15 tests, all passing)

Run from the build root with the dev-v4 venv:
`TMPDIR=/var/tmp ~/workspace/v4-work/dev-v4/.venv/bin/python
-m pytest backend/tests/test_p5_proposals.py -q` → **15 passed**.

- **Worked example reproduces** (the brief's criterion):
  2 findings (`96890b9f0ab0…` GHSA, `e235a05b574a…` PYSEC),
  `stage1_only` / `proven_optimum`, 5 alternatives, the
  upgrade control closes both findings + both advisories with
  `touches: []`, `cost_total: None`, `cost_lower_bound: True`,
  `verification: "not re-verified"`. The fixture is copied
  into the tree (`tests/fixtures/p5-graph-response.schema7.json`,
  md5 `92e01fa7…`) so the test is self-contained.
- Writer: stage1_only → draft row (all fields asserted,
  including `mapping_fingerprint == mapping_table_fingerprint()`
  and `cost_total is None` + lower-bound True); verified (stub
  Stage 2 holding for every contract) → verified row with the
  per-contract verdicts; Stage-2-rejected closest → no row;
  Stage-2-unknown closest → unknown row; unknown result → no row.
- Endpoints: list (filters inventory / status / contract,
  owner scoping — a second user lists 0 and gets 404 on
  by-id), single by-id (200 for the owner; 404 for a Job id
  and for a missing id), poll carries `proposal_id` (and
  None when there is no proposal), no apply endpoint (route
  table + both plausible POST paths), list requires auth.
- Rename + admission helper (including `no_fixed_version`
  and the worked example's own values: 6.0 ≥ 5.4 and 6.0).
- Migration: fresh head is 0028 with `p9_lab_runs` present;
  the `proposals` columns / CHECKs / indexes / FKs match the
  design; `compare_metadata` (ORM vs migrated) == [];
  downgrade refuses with rows present and drops the empty
  table back to 0027.

Two test behaviours worth knowing, both found during the run
and fixed in the test (not in the app):

1. **Single-flush FK ordering.** The FKs here are plain id
   columns (no relationships), and SQLAlchemy 2.0.54 emits a
   new child insert before its new parent in one flush —
   verified against a minimal two-table repro. So test
   seeding flushes one row at a time (User, then Inventory,
   then Job), the way the API does it. This is a test-only
   pattern; the app never inserts a User and an Inventory in
   one flush.
2. **No-apply POSTs return 405, not 404.** POST
   `/proposals/apply` matches the GET poll route's path with
   the wrong method; the two-segment path falls through to
   static serving. The test asserts the route table (no apply
   route exists) and that neither POST succeeds.

3. **A stale head assertion in the G2 test.** The broad
   regression's one failure was
   `test_migration_0010_requalifies_stored_defective_scan`,
   asserting the head is `"0026"` after `migrate_database`.
   It failed identically on the base tree (head 0027 there)
   — pre-existing staleness from the P9 graft, not from
   0028. The assertion is the same class as the three
   head-pin files Addendum 366 named, so it was updated to
   `"0028"` in the build tree only (one line in
   `test_data_collection_g2_osv_correctness.py`, now part of
   the patch). The whole G2 file then passes, 39 passed,
   1 skipped.

Regression in the build tree (same command, same venv):

| File | Result |
|---|---|
| `test_p5_proposals.py` (new) | 15 passed |
| `test_p5_policy_synthesis.py` + conflicts + ranking | 39 + 13 + 12 passed (in the 97 below) |
| `test_evidence_review_migration.py` + `test_evidence_monitoring_migration.py` | passed, head-pin 0028 asserted (in the 97) |
| `test_step2a_relationships.py` | 26 passed, incl. `test_fresh_head_0028_schema` |
| `test_p5_policy_synthesis_integration.py` | 6 passed |
| `test_exposure.py`, `test_v4_security_graph.py`, `test_engine.py`, `test_recoverability.py`, `test_blast_radius.py`, `test_cut_sets.py`, `test_counterfactuals.py`, `test_data_collection.py`, `test_data_collection_g2_osv_correctness.py`, `test_data_collection_g3_reassessment.py` | **270 passed, 5 skipped, 0 failed** (2:31, re-run after the G2 head-pin fix; first run was 269 passed + the one stale-assertion failure) |

Total for the first five rows: **144 passed, 0 failed.** Broad
run: **270 passed, 5 skipped, 0 failed.** Build-tree total:
**414 passed, 5 skipped, 0 failed** (the 5 skips are the live-OSV
check and its siblings, skipped without `CSX_LIVE_OSV=1`).
The integration test initially failed 6/6 on a missing
`demo-inventory-safe.json` — a build-tree assembly gap (the
demo JSONs had not been copied into the build root), not a
code failure; after copying them, 6/6 pass.

## §5 Design corrections made

In `~/workspace/v4-work/p5-action-space/p5-action-space-design.md`:

- §2.5: migration 0027 → **0028** (down_revision 0027); the
  head-pin assertions move 0027 → 0028; the three files are
  now named (evidence-review, evidence-monitoring, step2a).
- §6: the head is 0027 after P9; 0028 is Beta's number.
- §5 D5: (0027) → (0028), plus a boxed note recording the
  Addendum 366 rulings for D1–D5 (they are decided now; §5
  is a record, not an open question).
- §3.3(i): the admission condition gains the no-fixed_version
  sentence (`excluded_controls` reason `no_fixed_version`).

## §6 What is NOT in this increment (follow-up)

- The `upgrade-component` and `vex-not-affected` control
  kinds (the worker does not build them yet). The upgrade
  builder calls `upgrade_target_admissible` (§2) and records
  exclusions; the VEX builder enforces owner-only + the
  required VEX document id.
- The D2 tie label (mandatory with any new control kind) and
  the kind-preference ordering (recommended, awaiting Mohit's
  confirmation).
- The list/search UI (the endpoint is the API for it).
- Any status transition beyond creation (draft / verified /
  unknown at write time). Re-verification (new row supersedes
  the old), staleness marking, and operator rejection (P9 L6)
  are writer/API follow-ups; the CHECK admits the six states
  and the design's transition rules are recorded in §2.3.
- The Postgres branch of the `contract_id` filter (untested
  here).
- A re-verified proposal on the Mac with the real snapshot
  (the worked example is Stage 1 only by construction).

## §7 Landing (rebase, when the Mac returns)

1. P9 lands first (migration 0027 + its model + its tests —
   Red Panda's, already verified). The Mac's head is then 0027.
2. Apply `proposals-0028.patch` (1,322 lines, 10 files) on top.
   It was diffed base → build and verified: `patch -p1`
   applies cleanly to a copy of `base/` and the result is
   byte-identical to `build/` (modulo `__pycache__` /
   `.pytest_cache` / `runtime/`). `p9-0027-base.patch` (1,914
   lines, 6 files) is the record of the P9 assembly only —
   it is not Beta's change and is not applied on the Mac
   (P9 lands through its own route).
3. Re-read `database.py`, `main.py`, `worker.py` on the Mac
   and re-run `test_p5_proposals.py` + the migration tests +
   the P5 suite on the Mac before anything counts as landed.
4. **Re-pin.** `database.py`, `main.py`, and `worker.py`
   changed, so the app pin moves. The pin must be recomputed
   on the Mac and MacBook-verified before the landing counts
   (the same re-pin discipline as the docstring re-pin,
   Addendum 361). `policy_synthesis.py` is untouched, so the
   synthesis pin does not move.
5. The design's §2.5/§6 corrections (§5) are already in the
   design note; no further doc change rides with the landing.

Changed files (build tree) and md5s:

| File | md5 |
|---|---|
| `backend/migrations/versions/0028_proposals.py` | `e5d057fe501ac69cb7a2c969d2063588` |
| `backend/app/database.py` | `1153d2d2cad2291c82e834961fb5388d` |
| `backend/app/main.py` | `b84e2a864ad6fc0f18fb8db989afca4e` |
| `backend/app/worker.py` | `f356083cd7c7a419fdb779a2c8edbde5` |
| `backend/tests/test_p5_proposals.py` | `abfd77d6e76e72bf58260258bf5cbfab` |
| `backend/tests/fixtures/p5-graph-response.schema7.json` | `92e01fa7219196954f3e827078544b52` |

YAYAYAY
