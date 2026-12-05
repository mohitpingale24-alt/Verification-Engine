# Consolidated fix round — CloudSentinel-X integrated candidate (2026-12-01)

**Coordinator:** implementation coordinator (separate track from qualification).
**Working tree:** `~/workspace/eri_data_collection/dev/` only, migration head **0015**.
**Frozen candidate:** `~/workspace/eri_data_collection/qual-final3/`, manifest
`~/workspace/eri_data_collection/acceptance/manifest-integrated-2026-12-01-r3.md`
(**2,208 files, 66,117,000+ bytes — exact counts in §8**).
**No PASS/ACCEPT verdict is claimed here.** The frozen candidate awaits
independent re-qualification; only that verdict accepts anything.
**Nothing was written to the Mac. No port.**

## 1. Verdict basis and scope

Two FAIL verdicts, both read in full before any fix:

- Phase 6 FAIL — `acceptance/FINAL-VERDICT-integrated-2026-12-01.md` (frozen
  `qual-final/`, head 0013): 30 backend failures, blocking findings B1–B10,
  lows L1–L11. Fix list §9.
- Round-2 FAIL — `acceptance/FINAL-VERDICT-integrated-r2-2026-12-01.md`
  (frozen `qual-final2/`, head 0013 ONLY; the 0014 allowlist was explicitly
  NOT judged): full suite GREEN 5,584/12/0, gates 262/1/0, browser 648 checks
  0 defects, OSV + B8 PASS, Postgres + recovery PASS, a11y 0 defects,
  evidence replay PASS — but independent review RECOMMENDS REJECT. Fix list
  §7, cited per item below.

This round completes: **B1–B10** (re-verified after the 0014 allowlist landed
in `dev/`, not assumed from the prior fix round), the **30 backend failures**
individually (§6), the round-2 extras **NF1, NF2, NF3, NF4, NF5, NF6**,
**L10**, the **inventory-deletion 500**, the **§5a invalidated-edge
restoration** required condition, the **0014 allowlist reconciliation**, and
the **0008 / 0015 schema-merge** (both Mac DB states). The six-item defect
register from the user's 2026-12-01 ~12:11 IST order (NF1, NF2, B7, B9, L10,
inventory deletion) is covered in §§2–3 with its verification bars.

**Preservation (verified before and after this round):**

| Tree | Before | After |
|---|---|---|
| `qual-r4/` (accepted baseline stab-20261129-r4) | 273/273 matched, 0 missing, 0 mismatched, 0 extras | 273/273 matched, 0 missing, 0 mismatched, 0 extras |
| `qual-final/` (rejected 0013 candidate) | 2,140 manifest files intact | 2,140/2,140, 0 missing, 0 real extra/mismatch |
| `qual-final2/` (round-2 frozen candidate) | 2,160/2,160 at verdict time | 2,160 manifest, 0 missing, 0 real extra/mismatch (6,172 ignored = node_modules/dist/__pycache__/runtime artifacts from qualification runs) |

Method: `acceptance/gate-browser-stab-20261129-r4/manifest_check_r4.py`
before/after; manifest re-hash for qual-final/qual-final2 with the
runtime-artifact exclusions the round-2 verify script uses (its
`node_modules/` prefix check misses `frontend/node_modules/`, so the
re-check was done with corrected ignore rules).

## 2. Per-finding evidence

### B1 — Migration head pins (Phase 6 §2, round-2 §7 held) — FIXED at 0015

All 13 pin sites moved to the true head **0015** at the same assertion
strength (the prior round's 0013 pins and the allowlist round's 0014 pins
were both stale by the time this round froze):

| # | File | Change |
|---|---|---|
| 1 | `backend/tests/test_data_collection_g2_osv_correctness.py:388` | `== "0014"` → `"0015"` |
| 2–5 | `backend/tests/test_data_collection_gate_original_defects.py:164-165,189,190-191,193` | Head asserts → `"0015"`; downgrade step `0015 → 0014` (one step back); docstring updated |
| 6 | Same file `:204,212-213` (B.6 grep-check) | Now requires `"0015"` present, `"0014"` absent, in **5** files (was 3) — the coverage gap that let the 0013 staleness escape (G2 + step2a-relationships pins were outside the grepped set) is closed |
| 7 | `backend/tests/test_evidence_monitoring_migration.py:74` | → `"0015"` |
| 8 | `backend/tests/test_evidence_review_migration.py:121` | → `"0015"` |
| 9 | `backend/tests/test_workspace_backup.py:33` | `== '0015'` |
| 10–11 | `backend/tests/test_step2a_relationships.py:844,900` | → `"0015"`; stale test name `test_fresh_head_0013_schema` → `test_fresh_head_0015_schema` |
| 12–13 | `dev/acceptance/step2a-migration-chain.py`, `step3-migration-chain.py` | Head asserts + log/docstring → `0015` (step3 was updated by Worker D; step2a by the coordinator) |

Verification: 8 pin-site tests pass; 8-file batch 156 passed, 1 skipped
(live-OSV); coordinator combined batch 270 passed, 1 skipped (§7). No
assertion weakened or deleted.

### B2 — D6/D7 repair tests vs `sanitize_telemetry` listener — RE-VERIFIED HOLDING

Listener intact (`backend/app/database.py:362-364` — the HANDOVER §11
`299-310` line refs are stale; corrected in HANDOVER §16). Raw-SQL planting
(`_plant_telemetry_rows_raw`) intact at all 3 tests; assertions unchanged.
7/7 in the batch. Repair path genuinely exercised (prior round's proof:
`{scanned: 5, repaired: 5}` first run, `0` second; 250 rows → 5 repaired
with bounded `LIMIT` SELECTs).

### B3 — C4 stale expectation — RE-VERIFIED HOLDING

Test asserts `cancelled` per the Step 2b pause-cancel contract
(`service.py:584` raises `Cancelled()` when a queued job finds its source
disabled; line moved from the verdict's 539–542 by 0014 code above it).
Pause-still-sticks and second-sync-409 asserts unchanged; accepts only
`cancelled`. Passes.

### B4 — Owner gate, Postgres scope — RE-VERIFIED HOLDING

PUT gate + 4 same-gap scan routes (create-scan, rescan, rederive,
flag-stale), postgres-kind only, all still gated. B4 file 14/14 in the
combined batch. Broader extension remains a user decision owed (see §9).

### B5 — One-way invalidation — RE-VERIFIED HOLDING + NF3 guard

Invalidated rows never resurrected by `write_relationships`; superseded
re-activates only on genuinely new evidence; upsert refreshes `evidence_id`.
**NF3 (Low) fixed on top:** a `where=(status != "invalidated")` guard on the
`on_conflict_do_update` (the review's `where_` spelling is rejected by this
SQLAlchemy version, 2.1.9 — the parameter is `where`; verified by probe)
plus a rowcount-0 re-check against the stored row (Core scalar, not the
identity-mapped instance). Fresh-session rule (`expire_on_commit=False`
trap) documented in the `write_relationships` docstring and the evidence
file. NF3 test deterministically reproduces the TOCTOU race via a patched
`Session.execute`. Guard executed live on SQLite only; Postgres
compile-verified — live PG leg owed to re-qualification (§9).
Evidence: `dev/acceptance/consolidated-fix-round/worker-b-nf1-nf3-nf4-restoration.md`.

### B6 — Stale advisory renders as "no link" — RE-VERIFIED HOLDING

Freshness computed before filtering in `impact_for`; stale edges always
reported at default parameters with `advisory_freshness == "stale"`.
Qualifier case test passes (8-day-old edge at default params).

### B7 — Reassessment fan-out + NF1 silent-skip — FIXED (both bars)

Prior fix (76 advisories → 1 reassessment job + 1 analysis job; cap test
exact at 50) re-verified holding (11 passed incl. B7 controls).
**NF1 (Medium) fixed:** the B7 fix only worked on the tested path. In the
common production sequence (scan completes *with* findings → analysis
flagged stale, 0 jobs queued → later refresh hits the already-flagged skip
→ 0 jobs, 0 audit rows, silently), the refresh now queues exactly one
reassessment per already-flagged analysis with no queued/running
reassessment. Mechanism (`service.py`, `_propagate_refreshed_findings`
tail + new `_already_flagged_analyses_for_scans`): the already-flagged
snapshot is taken *before* the fresh-flagging loop (after flagging, a newly
flagged analysis is indistinguishable from one flagged at scan completion);
already-flagged analyses queue on the same terms (existing-job check,
50-cap, sorted order). **Design decision:** queue in the `_propagate` tail,
not at scan completion — scan completion stays a pure flagging step and the
refresh is the event confirming the advisory is still live.
The `advisory.refresh.reassessments` audit row is now written whenever
findings reach an affected scan, even when nothing is queued (new keys
`already_flagged`, `reason_nothing_queued`) — disposition is never silent.
Regression test uses the live scan-with-findings → refresh sequence (not
the offline-scan sequence). **Verification bar (user order): reassessment
ACTUALLY QUEUES when required, including the NF1 common flow** — proven by
the new live test (scan with 1 finding → 0 jobs → refresh → exactly 1 job,
audit `queued == already_flagged == [analysis_id]`).
Evidence: worker-b file §1.

### B8 — Rescan supersedes its own AFFECTS edges — RE-VERIFIED HOLDING

Upsert refreshes `evidence_id`/`evidence_kind`/`producer`/`producer_ref`;
S1 rescan → 10 ACTIVE AFFECTS edges with `evidence_id ==` rescan;
requalify invalidates all 10. Combined batch green.

### B9 — Dark-theme contrast — RE-VERIFIED AS REGRESSION (not re-fixed)

Round-2 verdict: FIXED live in the browser, both themes, all ≥4.5:1
(dark primary 5.71, hover 7.17, danger 6.02, breadcrumb 5.41; light
breadcrumb 4.97), independently re-measured by two workers. This round
re-computed from token values: `b9-contrast-check.py` exit 0, all 31 pairs
× 2 themes ≥4.5:1; frontend suite 121/121. No test was weakened; no token
changed. **Live-app browser verification belongs to qualification** (not
claimed here). **Verification bar (user order): all defects ≥4.5:1,
verified live in the browser in both themes** — the live leg is the
qualification track's, as in round 2.

### B10 — One TMPDIR arrangement — RE-VERIFIED HOLDING

Single arrangement: `TMPDIR=/var/tmp/qual-suite`, chmod 0755 (parent-directory
traversability was the root cause, not os.chown). Lab 19/19 under it.
`/tmp` must not be used for the full suite (512 MB tmpfs; the lab file alone
peaked at 446/512 MB). Full suite runs under this arrangement in
qualification.

### NF2 — Collaborator owner-restricted operations — FIXED

Round-2 verdict §2 + §7.1. Evidence (live-reproduced pre-fix, fixed now):
collaborator PUT `/api/contracts/{id}` → 200 (version 1→2, rpo 60→0),
DELETE → 204 (really gone), incident resolve → 200/200.

Fix (`backend/app/main.py` only, gates after the 404, before any mutation,
B4-style): `POST/PUT/DELETE /api/contracts` and incident
resolve/status/recovery-decision now `require_owner`. Collaborator PUT
rename + rpo 60→0 → 403, contract unchanged; DELETE → 403; incident
open→investigating + resolve → 403. Owner operations still work; a fresh
analysis on an unweakened contract still verifies (live analyze job →
`violation`, as in L8) — the verifier is untouched. Incident reporting
(`POST /api/incidents`) and evidence-attach deliberately left
collaborator-operable (append-only, never rewrite the row).

Same-class disposition (verdict §7.1 — one pinning test per decision):

| Route | Decision | Test |
|---|---|---|
| `DELETE /api/inventories/{id}` | Gate to owner (evidence deletion) | Collab 403; owner GET still 200 + §3 delete tests |
| `POST /api/containment-policies` | Gate to owner (operator-created policy records) | Collab 403; owner 201 |
| `POST /api/jobs/{id}/cancel` | **Owner-or-creator** (creator may cancel their own queued job; anyone else's is owner-only) | Verdict §2 spot-check dedicated test: collab cancel of owner's queued job → 403, job stays `queued` (was 200 + cancelled); own job → 200 `cancelled`; owner cancels collab's job → 200 |
| `POST /api/live-environment/start\|stop` | Gate to owner (shared runner thread; nuisance/DoS) | Collab 403; owner 200 |
| `POST /api/evidence-sources` + `/submissions` | **Accepted collaborator scope, pinned** (idempotent, audited, existing inventories only; postgres sources already owner-gated) | Collab create 201, submit 201, replay 201 `replayed: true`, nonexistent inventory → 404/422 |

**Verification bar (user order): collaborators CANNOT perform
owner-restricted operations** — proven by the 24-test file (pre-fix
baseline: 12 genuine repro failures / 11 passed; post-fix 24 passed) plus
42 + 91 + 124 neighbour tests, no existing test modified, no regressions.
Evidence: `dev/acceptance/consolidated-fix-round/worker-c-nf2-nf5-delete.md`.
Broader owner-gate extension remains a user decision owed (§9).

### NF5 — Create-scan gate ordering — FIXED

Source resolved + postgres owner gate applied BEFORE path validation (as
rescan/rederive/flag-stale already do). Collaborator probing a missing
source with an invalid path → 404 (was 422 — the leak); existing postgres
source with invalid path → 403 (was 422); owner/local/unlinked behaviour
unchanged (422 where it applied). Pinned by tests with the exact code
table in worker-c §4.

### NF4 — Prior scans' HAS_SCAN edges — FIXED (not just documented)

`HAS_SCAN` added to the rescan-completion supersede set (`service.py:1521`).
Evidence: HAS_SCAN edges carry `evidence_id` = their scan id, so the
existing evidence-matched step covers them and the rescan's own edge is
spared. Test pins `{scan1: superseded, scan2: active}`.

### NF6 — Frozen candidate cannot run its own frontend suite — FIXED (process)

The frozen candidate now ships `.venv/bin/python` (126-byte shim execing
`/usr/bin/python3` with the user site-packages, same as `dev/`), so the
three frontend test files that exec `.venv/bin/python` can run from the
frozen tree standalone. The freeze exclusions were changed accordingly
(`.venv/` included; see §8). Not a code defect.

### §5a — Invalidated-edge restoration path — FIXED, no schema change (REQUIRED CONDITION)

Round-2 review §5a judgment: terminal invalidation as-shipped is NOT
acceptable for acceptance, but NO schema change is needed. The designed
workflow (g2 requalify invalidates a scan's edges → rescan with the fixed
correlator re-verifies the same advisory→component link) previously left a
true vulnerability link permanently invalidated, visible only as
`skipped_invalidated` in an audit detail. It fails safe, hence required
condition rather than critical — but leaving it as an undocumented dead end
is not acceptable.

Implementation (`relationships.py:502` `restore_invalidated_edges`, wired
into scan completion in `service.py:1485-1512`): a rescan genuinely
re-verifying a link creates a NEW row under bumped `source_version`
(max+1); the invalidated row is preserved as history; audited as
`relationship.restored` (edge, old row id, old/new versions, old
invalidation reason, actor, reason). **Owner-gated, fail-closed:** actor
must be the workspace owner; a non-owner restores nothing and the refusal
is audited as `relationship.restore.refused` — the call never raises into
the scan, so a collaborator rescan still records its findings. Only
AFFECTS edges are passed (CONTAINS/HAS_SCAN keys embed the scan id, so a
rescan never re-verifies the same key). Advisory-refresh propagation
deliberately does NOT restore (cache-derived evidence is weaker than a
fresh scan). A plain `write_relationships` re-write of an invalidated key
still returns `[]`. Tests: g2 requalify → owner rescan restores the link
(v0 invalidated + v1 active, evidence S2, audit with versions 0/1);
collaborator rescan restores nothing (refusal audited), later owner rescan
restores (v1, evidence S3). The open schema question from the prior fix
round is thereby RESOLVED — no migration was required.
Evidence: worker-b file §4.

### Inventory deletion 500 — FIXED (decision recorded)

Round-2 verdict §2 + §7.3; qual-r2-status Step 6. Defect: `DELETE
/api/inventories/{id}` for a sync-produced inventory → 500
(`sqlite3.IntegrityError: FOREIGN KEY constraint failed` at `main.py:553`).
The 409 guard checked contracts/analyses/evidence/jobs but NOT
`collection_runs`, whose `inventory_id` FK (`database.py:252`) has no
ondelete — and every sync-produced inventory has a collection run
referencing it, so **no sync-produced inventory could ever be deleted via
the API**. The 500 aborted before derived-edge cleanup, leaving **4 active
orphan edges (3 CONTAINS + 1 DERIVED_FROM)** — the earlier count of 3 was
wrong (it counted only the CONTAINS set). Imported unreferenced inventory
deleted cleanly (204).

**Decision: (b) null the FK + (c) retire the edges on delete, combined in
one transaction. (a) rejected.** (b) `collection_runs.inventory_id` is
already nullable, so no migration is needed; the run row survives as
history, no longer pointing at a deleted snapshot (matches
`remove_data_source`). (c) Every active edge evidenced by the inventory or
naming it as an endpoint is set to `superseded` with reason
`inventory_deleted` (the `remove_data_source` precedent; rows are never
deleted from the edge table). (a) Guarding the run with 409 was rejected —
it would make every sync-produced inventory undeletable forever (a run is
historical, not a live reference). The live-reference 409s (contract /
analysis / evidence review / submission / active job) are unchanged.
The delete is also owner-gated (§NF2 table) and the audit row records
`{"runs_detached": n, "edges_superseded": m}`.
**Verification bar (user order): inventory deletion PRESERVES valid
historical evidence — no orphan active edges, no silent loss.** Tests assert
exactly 4 active edges before delete (by rel_type) and 0 active after, run
survives with `inventory_id is None`, all 4 superseded with reason
`inventory_deleted`; imported unreferenced → 204; contract-referenced →
409. Evidence: worker-c §3.

### L10 — Downgrade data loss — FIXED (archive, per verdict §7.4)

The verdict settles the earlier "archive OR refuse" choice in favour of
**archive**: 0012→0011 renames `containment_policies` →
`containment_policies_0012_archive` (same pattern as incidents), restored
on re-upgrade with indexes intact. The migration docstring's "re-derivable
by re-running jobs" claim for this table is corrected (operator-created,
non-derivable — the round-2 migration worker's BLOCKING judgment).
**Verification bar (user order): downgrades must NOT silently destroy
data.** Test `test_l10_downgrade_0012_to_0011_archives_containment_policies`
proves archive → restore with indexes intact; sibling tables verified
dropped (derived/re-derivable). HANDOVER §14H corrected (the limitation is
RESOLVED); §8.2/§8.6 updated. Evidence: worker-d §1.
Residual: on Postgres, a downgrade to `base` fails while an L10 archive
exists (FK to `data_sources`); pre-existing, outside the required matrix.

### 0014 allowlist — reconciled into the candidate (not treated as accepted)

The 0014 allowlist (pg_destinations + pg_destination_audit +
`data_sources.destination_revoked`, default-deny, owner-only approval,
revocation refuses create/test/sync/connect immediately) was implemented
separately and is reconciled into this candidate — it was NOT judged in
round 2 and must be qualified as part of the new frozen candidate (§8).
Live evidence this round (Worker E, real Postgres 16.15): localhost
discovery 15/15 (approve 201 → test 200 ok → sync 202 → 1 resource, 2 `use`
audit rows); duplicate → 409; collaborator/reviewer approve/revoke/audit →
403; revoke flips `destination_revoked` immediately; create/sync against
revoked → 422 with denial audit rows; re-approve re-authorizes; negatives
(unlisted public, duplicate-host, hostaddr override, URL `?host=` override)
all 422 + 0 rows. **T1 concurrent advisory-cache upsert now verified LIVE
on real Postgres** (was compile-only): 25 rounds × 2 threads → 0 errors,
25 rows; 4 threads × 20 rounds same-key → 0 errors, exactly 1 row;
statement verified `ON CONFLICT ON CONSTRAINT uq_advisory_cache_entry DO
UPDATE`. Test files: allowlist 30/30, lab 19/19, D9 18/18, residuals 14/14.
Default-deny intact; no destination auto-authorized, including at port time.
Evidence: worker-e file; `dev/acceptance/allowlist-implementation.md`.

### L1–L9, L11, R1, RemoteDisconnected, R-F4a — RE-VERIFIED AS REGRESSION ONLY

Round-2 verdict: all held. This round did not re-fix or re-litigate them;
the targeted batches that touch them (Step 2a files, G2, L1, L8, gates
neighbours) pass in the combined run (§7). Honest residual carried:
PYSEC-2023-74 still `unknown` — its live OSV record carries no severity at
all (verified against live OSV; its alias GHSA-j8r2-6x86-q33q is scored
medium). D2 watch item (PytestUnhandledThreadExceptionWarning, worker
heartbeat DB-locked): once in the round-2 gates log, 0 times in the
round-2 full-suite log — watch, not blocking. The 12 [FAIL] lines in the
round-2 xdomain transcript are worker-attributed to driver/check bugs with
explanations in the log; not independently re-probed — not treated as new
findings here.

## 3. Migration graph, 0008 reconciliation, and the 0015 merge

### 3.1 The conflict (coordinator-verified first-hand on the Mac, 2026-12-01 ~12:07 IST)

- **VM `dev/`:** `0008_collection_roots.py`, revision `0008`, down `0007`.
  Creates `collection_roots` (id String(36) PK, path String(4096) NOT NULL,
  created_by String(36) FK users.id NOT NULL, created_at Float NOT NULL) +
  indexes `ix_collection_roots_created_at`, `ix_collection_roots_created_id`;
  downgrade drops the table. Origin: 2026-11-29 defect-2/4 boundary fix
  (owner-approved collection roots). SHA-256
  `47354309e1cbbedd8371c999125705dfedf960c3be95b9770d84f7ae7fd5cd3a`,
  756 bytes, identical in all 8 workspace trees (dev/, replica/, qual/,
  qual-r2/, qual-r3/, qual-r4/, qual-final/, qual-final2/). **NOT
  renumbered** — inside the accepted r4 chain (0008→0009→0010); renumbering
  would break r4 immutability. No second 0008 exists in the workspace
  (workspace-wide `*0008*` search finds only these 8 copies).
- **Mac:** `/Users/mohit/College/ERI/backend/migrations/versions/` holds
  ONLY 0001–0007 plus `0008_incidents.py` (854 bytes, created 2026-12-01
  04:26:46Z). Docstring: "Retain investigations linked to observed
  telemetry." revision `0008`, down_revision `0007`. Creates a narrow
  `incidents` table: id String(36) PK, event_id String(36) FK
  telemetry_events.id NOT NULL UNIQUE, status String(16) NOT NULL CHECK IN
  ('open','resolved') (`ck_incident_status`), created_by String(36) FK
  users.id NOT NULL, created_at Float NOT NULL; index
  `ix_incidents_created_id` (created_at, id). Downgrade drops the table.
  Same revision + same down_revision, different content → Alembic
  duplicate-revision error if both land in one versions directory.
- **Schema divergence:** dev incidents comes from the SQLAlchemy model
  (`database.py:577` class Incident — full columns incl. title/kind/severity/
  source_id/message/resource_id/details/finding_id/resolved_at, L1 four-value
  status, created_by nullable), created by `create_all`, NOT by any
  migration; 0013 alters it (adds finding_id, widens the status check).
  The Mac narrow table has none of the dev columns, HAS event_id (which
  dev's model lacked), requires created_by NOT NULL, allows only
  open/resolved.
- **Mac DB state, CONFIRMED** from the user's own sqlite3 run (~12:11 IST):
  `alembic_version.version_num = '0007'` — the Mac's 0008_incidents
  migration has NOT been applied to the Mac database. Nothing is claimed
  about Mac `data_sources` rows or the Mac incidents/collection_roots table
  list (that output did not come through). File presence ≠ DB state: the
  Mac DB revision was not established from the VM in the first check and is
  not claimed beyond the confirmed 0007.

### 3.2 The merge (dev/ only — green-lit by the application track, 2026-12-01 ~12:08 IST)

The application track confirmed NO dependence on the narrow Mac incidents
shape: all three `Incident()` producers in dev/ create incidents with NO
telemetry event (scan-failure in `data_collection/service.py`,
finding-linked in `main.py`, operator `POST /api/incidents`); no code in
dev/ references `event_id` for incidents at all (re-verified by grep);
`created_by` is nullable with code passing `None` when the user row is
missing (a required `created_by` would break dev); dev uses the full L1
status machine. The application track records the conflict as BLOCKED/OWED
and is NOT fixing it — the merge is this track's, in dev/ only.

- **Dev 0008 stays 0008.** Mac incidents renumbered to **0015**
  (`0015_incidents_merged.py`, down_revision 0014, new head).
- **Merged form:** dev's full model columns + the Mac's `event_id` as an
  OPTIONAL link (nullable FK `telemetry_events.id`, NOT unique, NOT NOT
  NULL). Status check = dev's four L1 values (open/investigating/contained/
  resolved) WITH the check constraint kept (`ck_incident_status`); severity
  check kept; `created_by` nullable. The Mac's open/resolved-only check
  does not survive the merge. No new endpoint, no producer changes, no
  privilege change — `event_id` is preserved as data, not as a new way to
  create incidents or a new authorization rule (security-track constraints,
  confirmed by both tracks).
- **Model change required for a clean autogenerate:** `event_id` added to
  the SQLAlchemy model (`database.py:606-608`, nullable FK named
  `fk_incidents_event_id`). Without it the migrated DB would carry a column
  the model lacks and the autogenerate diff at head would be non-empty.

### 3.3 Both Mac DB states supported (user order, 2026-12-01 ~12:11 IST)

The merged migration supports BOTH possible Mac database states, even
though the live Mac DB is currently at 0007: (a) database remains at 0007,
and (b) database has already applied the Mac-specific 0008_incidents
migration. It does NOT rely exclusively on the Alembic revision number to
tell them apart (the two 0008s represent different schemas). Detection is
by actual schema via the SQLAlchemy inspector (`_shape()`):

- No `incidents` table → **create** the full merged table.
- Mac narrow table (`event_id` present, `title` missing) → **transform in
  place** (Postgres: ALTERs; SQLite: explicit rebuild — batch mode cannot
  drop an inline UNIQUE, which the inspector does not even report).
  Columns added, `event_id` relaxed to nullable with uniqueness dropped,
  status check widened to the four L1 values, `created_by` made nullable,
  rows preserved (event associations + status history). Table never
  dropped on this path. Fill values for columns the narrow table lacks are
  placeholders, not invented data (`kind=''`, `severity='medium'` (model
  default), `title=''`, `message=''` (model default), `details='{}'`
  (model default); source_id/resource_id/finding_id/resolved_at NULL).
- Dev full-model table via `create_all` (`title` present, no `event_id`)
  → **add the `event_id` column only** (plus `finding_id` if missing).
- Already merged → no-op (idempotent).
- **Collection-roots gap (found during testing):** a path-(b) DB carries
  version 0008 from the Mac migration but never received dev 0008's
  `collection_roots` table, so the dev chain from version 0008 would never
  create it (`alembic check` reported `add_table collection_roots`).
  0015 therefore creates `collection_roots` if missing (exactly 0008's
  DDL); the downgrade never drops it. Both upgrade paths converge on the
  same head schema.
- **Downgrade reverses per path, never destroying pre-existing rows:**
  narrow-transform path is recorded in a marker VIEW
  `_0015_incidents_origin` (invisible to `alembic check`/autogenerate —
  probe-verified) and reversed with rows preserved (fail-closed: rows
  violating narrow constraints abort the reverse, transaction rolls back);
  created-table path with 0 rows → drop the table; with rows → drop only
  the `event_id` column (documented deviation: a created-by-0015 table
  that gained rows keeps them instead of being dropped).
- **No manual stamp was used anywhere.** The path-(b) fixture applies the
  narrow DDL (the schema transform the Mac's 0008 performs) and records
  the version that migration would record — fixture construction on a
  disposable copy with the transform applied, not a bare stamp.

### 3.4 0013 / 0012 tolerance fixes (ordering problem, investigated)

In the dev chain 0012 DOES create `incidents`, so a fresh dev-DB upgrade
never hits 0013-without-incidents. The tolerance still matters for (a) the
explicit case (iii) re-upgrade path — after a 0015 create-path downgrade
drops the table, the way back up runs 0013 with no `incidents` table — and
(b) port-time databases. Probe-verified before fixing: 0013 upgrade with
`incidents` missing → `NoSuchTableError`; 0012 upgrade with a narrow
`incidents` present → `OperationalError: table incidents already exists`.

- **0013:** upgrade skips the incidents alter entirely when the table does
  not exist (0015 creates it in final form); the two Step 3 tables +
  indexes are still created unconditionally. Downgrade guards the incidents
  block by `has_table("incidents")` and the `finding_id` drop by column
  presence.
- **0012:** upgrade skips creating `incidents` (and its indexes) when the
  table pre-exists — required for path (b) to reach 0015 at all. Strictly
  more permissive: when the table is absent (normal chain) behaviour is
  unchanged.
- **Coordinator-found fix (2026-12-01, after all workers finished):**
  0012's downgrade renames are now guarded by `has_table` — 0015's
  downgrade drops an EMPTY incidents table, and the unguarded rename
  aborted the step2a chain script's 0012→0011 downgrade on its empty
  chain DB (error `[SQL: ALTER TABLE incidents RENAME TO
  incidents_0012_archive]`). Same guard on `containment_policies` for
  symmetry. The step2a chain now passes (see §7).

### 3.5 Test matrix (disposable copies, both states, both dialects)

| Case | Result |
|---|---|
| (i) Fresh install → head 0015 (SQLite) | PASS; `alembic check` CLEAN; autogenerate EMPTY; merged schema verified (14 cols, event_id+created_by nullable, 4-value status check, severity check, 6 indexes, 4 FKs); 34 model tables + `alembic_version` |
| (ii-a) Path (a) step-upgrade 0007→…→0015 (SQLite) | Every step PASS; downgrades 0015→0014→0013→0012→0011 PASS (L10: both archives hold rows); re-upgrade to head PASS (both rows restored) |
| (iii) Explicit 0013-against-merged-table case (SQLite) | 0014 → DROP incidents → 0015 (create path) → seed open + `contained` rows → downgrade to 0012 PASS (0013's downgrade acted on the merged-created table: finding_id gone, `contained`→`investigating`) → re-upgrade 0012→0013 PASS (0013's alter applied cleanly to the merged-created table) → 0014 → 0015: merged schema verified, check clean, diff EMPTY, both rows present. **ALL PASS** |
| (iii-empty) Create-path empty-table round-trip (SQLite) | 0015 creates → downgrade drops it (0 rows) → re-upgrade 0013 skips the alter (no table) → 0015 recreates; diff EMPTY. **ALL PASS** |
| (iv-b) Path (b) narrow table applied (SQLite) | Fixture (0007 + narrow DDL + 2 rows, version `0008`) → step upgrades to 0015, every step PASS; rows preserved with event associations + status history; marker view present; downgrade 0015→0014 PASS (narrow shape restored: 5 cols, event_id NOT NULL UNIQUE — duplicate insert correctly rejected — created_by NOT NULL, open/resolved check, rows preserved, view dropped); re-upgrade to head PASS, check clean, diff EMPTY. **ALL PASS** |
| (v) Merged schema == create_all model schema | PASS (14 cols, checks, 6 indexes) |
| Postgres matrix (throwaway DBs, run as `postgres` user) | **ALL PASSED** — fresh install (check CLEAN, diff EMPTY, checks compared by value set); downgrades 0015→0011 with L10 seeds (both archives hold rows) + re-upgrade; path (b) narrow fixture → step upgrades to 0015, rows preserved, downgrade restores narrow shape (duplicate `event_id` rejected), re-upgrade clean. The Postgres inspector DOES report the narrow auto-named unique constraint (`incidents_event_id_key`) — the transform's discovery path is confirmed on Postgres |
| Coordinator re-run of the SQLite matrix after the 0012 guard fix | **ALL 0015 MATRIX CHECKS PASSED** |

Bugs found by the matrix runs (all fixed): SQLite `op.add_column` with a
foreign key raises `NotImplementedError` (fixed with batch mode); batch-mode
`add_column` with an FK requires a NAMED constraint (fixed by naming it
`fk_incidents_event_id` in the model and all 0015 paths — this also caused a
live SQLite breakage window ~12:20–12:22 IST, caught by Worker E's live run:
every fresh-SQLite app start failed with `ValueError: Constraint must have
a name`; fixed in-round, 30/30 + 51/51 after); Postgres narrow `status`
VARCHAR(16) vs model String(20) (fixed by widening in the transform and
restoring in the reverse).
Observation (not in the required matrix): on Postgres, a downgrade to `base`
fails while an L10 archive exists (`cannot drop table data_sources because
other objects depend on it` — the archive's FK); pre-existing, recorded.

### 3.6 Graph (final)

Linear 0001→0015, single head 0015, no branches. `alembic check` clean and
autogenerate diff empty on fresh head DBs (SQLite + Postgres). Fresh install
→ head 0015; step upgrades 0009→0010→0011→0012→0013→0014→0015; downgrades
0015→0014→0013→0012→0011; re-upgrade to head. Both chain scripts ALL PASSED
(§7).

### 3.7 0008 outcome — mandatory wording

**Reconciled in the dev/ candidate (0015); Mac file disposition remains
OPEN until port time, owned by the security track.** Do NOT write "0008
fully closed" or "reconciled" without that qualifier anywhere in the
freeze/qualification report.

**Ownership split:** application track records the conflict as BLOCKED/OWED
and is NOT fixing it; security track owns Mac-side reconciliation at
integration time (retiring/replacing the Mac's `0008_incidents` with the
renumbered schema-merge migration, preserving any rows, confirming the Mac
DB's applied head and incidents row count from the Mac side); this track
owns the dev-side merge (0015). **Port-time row preservation (OPEN, owned
by the security track, NOT this track):** if the Mac DB turns out to have
actually applied `0008_incidents` and holds incident rows, the port must
migrate those rows into the merged schema, not drop/recreate the table.
No port step was attempted; nothing was written to the Mac. Mac 0001–0007
byte-equality is unverified from the VM (the Mac versions directory was
confirmed to hold ONLY 0001–0007 + `0008_incidents.py`, but byte equality
was not established); if Mac 0001–0007 differed, the port-time run would
surface it.

## 4. PostgreSQL — live results (Worker E)

Cluster 16 main online :5432, PostgreSQL 16.15, scram-sha-256 TCP auth.
Full results in §2 (0014 allowlist). Two environment findings:

- **Lab-auth flake — cause DETERMINED:** the `postgres` role password is
  shared mutable state. Every live-test harness re-sets it to its own
  constant; concurrent tracks clobber each other (last writer wins). At
  ~12:24 IST the password stopped authenticating while the cluster stayed
  up; re-setting the identical password immediately restored auth. For
  Mac-side runs: set the lab password immediately before the run and
  expect to re-set it if another process re-sets it in between; do not
  treat a sudden auth failure as a cluster or code problem.
- **Shared-TMPDIR collision:** a concurrent round-2 pytest session's
  numbered-dir cleanup deleted another session's basetemp mid-run (11
  errors, all setup errors, no code defect). The allowlist file was re-run
  solo after other sessions exited (30/30). Qualification must not run two
  pytest sessions on the same TMPDIR concurrently.
- Docker: `docker: command not found` — Docker-dependent functionality
  explicitly unqualified here (Mac acceptance per HANDOVER §8.5).

## 5. B9 — contrast (regression evidence)

Computed ratios from token values (`b9-contrast-check.py`, exit 0, all 31
pairs × 2 themes ≥4.5:1): primary dark 5.71:1 (was 2.54), hover 7.17:1
(was 1.98), danger 6.02:1 (was 2.93), breadcrumb 4.97:1 light / 5.41:1
dark (was 1.53/1.74). Frontend 121/121. Live-app browser check owed to
qualification.

## 6. The 30 backend failures — per-failure table

Source: `acceptance/full-suite-integrated-2026-12-01-rerun.log` (30 failed /
5,495 passed / 12 skipped in 857.52s). "Fix" names the consolidated-round
fix; "Evidence" is the targeted re-run in current `dev/` (head 0015 after
the pin pass, §7). **No failure has a distinct root cause outside B1–B10 /
the §4 settings fix**, with the one nuance that #30 is not a head pin at all
(its cause is the Step 2a 3-key summary annotation, a separate test-only
fix already applied in the prior round).

### 6a. Postgres lab — 16 failures (B10, environmental)

| # | Test id | Verdict attribution (log evidence) | Fix | Targeted re-run evidence |
|---|---|---|---|---|
| 1 | `test_postgres_lab.py::test_protected_lifecycle_local` | B10 — initdb `CalledProcessError` (log:545-621; `su postgres` initdb exit 1) | B10: single TMPDIR `/var/tmp/qual-suite`, chmod 0755 | 19/19 pass |
| 2 | `test_postgres_lab.py::test_unprotected_lifecycle_local` | B10 — same initdb failure | B10 | 19/19 pass |
| 3 | `test_postgres_lab.py::test_containment_before_restore_local` | B10 — same initdb failure | B10 | 19/19 pass |
| 4 | `test_postgres_lab.py::test_validate_postgres_payments_unit` | B10 — same initdb failure | B10 | 19/19 pass |
| 5 | `test_postgres_lab.py::test_app_login_and_orders_after_restore_local` | B10 — same initdb failure | B10 | 19/19 pass |
| 6 | `test_postgres_lab.py::test_workflow_postgres_recovered_local` | B10 — same initdb failure | B10 | 19/19 pass |
| 7 | `test_postgres_lab.py::test_scenario_app_unavailable_local` | B10 — same initdb failure | B10 | 19/19 pass |
| 8 | `test_postgres_lab.py::test_scenario_backup_unavailable_local` | B10 — same initdb failure | B10 | 19/19 pass |
| 9 | `test_postgres_lab.py::test_scenario_compromised_app_identity_local` | B10 — same initdb failure | B10 | 19/19 pass |
| 10 | `test_postgres_lab.py::test_scenario_recovery_identity_unavailable_local` | B10 — same initdb failure | B10 | 19/19 pass |
| 11 | `test_postgres_lab.py::test_scenario_backup_integrity_failure_local` | B10 — same initdb failure | B10 | 19/19 pass |
| 12 | `test_postgres_lab.py::test_scenario_shared_dependency_failure_local` | B10 — same initdb failure | B10 | 19/19 pass |
| 13 | `test_postgres_lab.py::test_scenario_wrong_business_data_local` | B10 — same initdb failure | B10 | 19/19 pass |
| 14 | `test_postgres_lab.py::test_scenario_deadline_exceeded_local` | B10 — same initdb failure | B10 | 19/19 pass |
| 15 | `test_postgres_lab.py::test_scenario_interrupted_recovery_local` | B10 — same initdb failure | B10 | 19/19 pass |
| 16 | `test_postgres_lab.py::test_correspondence_checker_rejects_tampered_entry` | B10 — same initdb failure | B10 | 19/19 pass |

Only 16 of the file's 19 tests failed in the suite re-run (3 passed there);
all 19 pass now under the fixed arrangement.

### 6b. Stale head pins — 5 failures (B1, test-code defect)

| # | Test id | Verdict attribution (log evidence) | Fix | Targeted re-run evidence |
|---|---|---|---|---|
| 17 | `test_data_collection_g2_osv_correctness.py::test_migration_0010_requalifies_stored_defective_scan` | B1 — `assert '0013' == '0012'` (log:119-120) | B1 pin → 0015 (§2) | Passes in combined batch (§7) |
| 18 | `test_data_collection_gate_original_defects.py::test_b6_migration_head_is_0009_upgrade_downgrade_reupgrade` | B1 — `assert '0013' == '0012'` (log:350-351) | B1 pin → 0015 + downgrade step → 0014 (§2) | Passes in combined batch (§7) |
| 19 | `test_evidence_monitoring_migration.py::test_upgrade_from_review_revision_preserves_all_prior_rows_and_reviews` | B1 — `assert '0013' == '0012'` (log:394-395) | B1 pin → 0015 (§2) | Passes in combined batch (§7) |
| 20 | `test_evidence_review_migration.py::test_upgrade_from_previous_revision_preserves_every_prior_row_and_is_repeatable` | B1 — `assert '0013' == '0012'` (log:503-504) | B1 pin → 0015 (§2) | Passes in combined batch (§7) |
| 21 | `test_workspace_backup.py::test_backup_restore_preserves_evidence_and_stops_pending_work` | B1 — `assert '0013' == '0012'` (log:2230-2231) | B1 pin → 0015 (§2) | Passes in combined batch (§7) |

The B.6 grep-check itself (`test_b6_migration_tests_expect_0009`) did not
fail in the suite run — it passed while enforcing the stale pin. Its 0015
update is part of this round (§2).

### 6c. D6/D7 repair — 3 failures (B2, test-planting defect)

| # | Test id | Verdict attribution (log evidence) | Fix | Targeted re-run evidence |
|---|---|---|---|---|
| 22 | `test_data_collection_gate_d6_d7_telemetry_repair.py::test_d6_repair_is_idempotent` | B2 — repair `{scanned: 5, repaired: 0}`, expected repaired 3 (log:205-211); unrecorded `sanitize_telemetry` listener self-redacted ORM-planted rows | B2: plant via raw SQL; listener kept intact | Passes in combined batch (§7) |
| 23 | `test_data_collection_gate_d6_d7_telemetry_repair.py::test_d7_repair_selects_use_bounded_batches` | B2 — same listener cause (250 rows → `{scanned: 250, repaired: 0}`, expected 5; log:254-255) | B2: raw-SQL planting | Passes in combined batch (§7) |
| 24 | `test_data_collection_gate_d6_d7_telemetry_repair.py::test_d7_repair_reports_progress` | B2 — same listener cause | B2: raw-SQL planting | Passes in combined batch (§7) |

### 6d. §4 scan-`failed` — 4 failures (test-helper defect)

| # | Test id | Verdict attribution (log evidence) | Fix | Targeted re-run evidence |
|---|---|---|---|---|
| 25 | `test_step2a_invalidation_requalify.py::test_scan_finding_flags_dependent_analysis_via_release_chain` | §4 — scan ended `failed`, `tool: 'pending'` (log:2056-2063); verdict's "contended VM" attribution is WRONG — deterministic: helpers called `_run_sbom_scan` without `settings=`, so `validate_filesystem_path` shrank approved roots to the repo root and rejected the `tmp_path` target | §4-settings-fix (prior round, worker F): pass `settings=` in the test helpers, exactly as production does (`worker.py:347-350`) | 4/4 pass by node ID (12.66s) |
| 26 | `test_step2a_invalidation_requalify.py::test_scan_finding_without_release_link_flags_nothing` | §4 — same scan-`failed` root cause | §4-settings-fix | 4/4 pass by node ID |
| 27 | `test_step2a_invalidation_requalify.py::test_requalify_endpoint_auth_and_edge_invalidation` | §4 — same scan-`failed` root cause | §4-settings-fix | 4/4 pass by node ID |
| 28 | `test_step2a_relationships.py::test_no_string_matching_prefix_has_scan` | §4 — same scan-`failed` root cause | §4-settings-fix | 4/4 pass by node ID |

### 6e. C4 + evidence-review application — 2 failures

| # | Test id | Verdict attribution (log evidence) | Fix | Targeted re-run evidence |
|---|---|---|---|---|
| 29 | `test_data_collection_gate_combined_failures.py::test_c4_concurrent_sync_and_config_change` | B3 — run came back `cancelled`, test expected `succeeded` (log:163-168: `'cancelled' == 'succeeded'`) | B3: assert `cancelled` per Step 2b pause-cancel contract (`service.py:584`) | Passes in combined batch (§7) |
| 30 | `test_evidence_review_application.py::test_contract_edits_do_not_rewrite_prior_review_history_or_exports` | **Not a head pin** — the verdict §3 mislabels it as a 6th pin site; no `0012` string exists in that file. Real cause (prior round, worker A): after a contract update, `GET /api/analyses/{id}` gains exactly three summary keys (`reassessment_needed: True`, `stale_as_of_run_id: "contract-update:<id>"`, `stale_reason: …`) added deliberately by Step 2a (`_mark_flagged_analyses_stale`), while the test asserted strict `GET == saved` | Test-only annotation fix (prior round): the three keys are popped with exact-value asserts, then `fetched == saved`, so any other added/changed key still fails | Passes in combined batch (§7) |

### 6f. Distinct-root-cause check

**No failure in the 30 has a distinct root cause outside B1–B10 / the
§4-settings-fix**, with the one nuance recorded above (#30). Every other
failure maps exactly to B1 (5), B2 (3), B3 (1), B10 (16), or the §4
settings fix (4), plus #30's annotation fix — 5+3+1+16+4+1 = 30. No
production defect was found hiding inside the 30 in this re-verification.

## 7. Coordinator verification runs (final tree state, head 0015)

All runs from `dev/`, `PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages`,
`TMPDIR=/var/tmp/qual-suite` (chmod 0755), `-p no:cacheprovider`, after all
five workers finished (tree quiet — no concurrent edits):

| Run | Result |
|---|---|
| 16-file backend batch (G2, B.6/B1, monitoring/review migration, workspace backup, review application, combined-failures/C4, D6/D7, B4, step2a relationships, step2a invalidation, NF2/NF5/DELETE, Worker B NF1/NF3/NF4/§5a, L1, L10, allowlist) | **270 passed, 1 skipped** (live-OSV skip) in 300.73s, exit 0 |
| `acceptance/step3-migration-chain.py` | **ALL MIGRATION CHAIN CHECKS PASSED** (fresh head 0015, 0012→0013, 0013→0012, re-upgrade 0015) |
| `acceptance/step2a-migration-chain.py` | **ALL MIGRATION CHAIN CHECKS PASSED** (fresh head 0015, 0009→0012 chain, 0012→0011→0010 downgrades, re-upgrade 0015) — after the coordinator's 0012-guard fix (§3.4); the pre-fix run failed on the unguarded rename, which is how the defect was found |
| Frontend suite (`node --test tests/*.test.mjs`, from `dev/frontend`) | **121 passed, 0 failed** |
| SQLite 0015 matrix re-run (after the 0012 guard fix) | **ALL 0015 MATRIX CHECKS PASSED** |
| 8 pin-site tests by node ID | **8 passed** |
| §4 tests by node ID | **4 passed** |

Notes on transient failures observed and resolved (not defects): the first
8-file batch run during the round showed 1 failure
(`test_age_policy_requires_bounded_strict_positive_integer[True]`) while
Worker C was mid-edit of `main.py`; the same test passes solo (8/8) and in
the quiet-tree combined batch. Worker E's combined run hit a shared-TMPDIR
collision (§4) and a mid-edit 0015 breakage window (§3.5); both re-ran
green after the tree stabilized. The full backend suite (~100 min) was NOT
run in this track — it belongs to the re-qualification track, under the
single TMPDIR arrangement.

## 8. Frozen candidate

- **Directory:** `~/workspace/eri_data_collection/qual-final3/` — fresh copy
  of `dev/` via `rsync -a`.
- **Exclusions at copy:** `runtime/`, `__pycache__/`, `*.pyc`,
  `.pytest_cache/`, `node_modules/`, `frontend/dist/`, `.tmp-test*`.
  **`.venv/` is INCLUDED** (126-byte python shim — NF6 fix, §2).
- **Manifest:** `~/workspace/eri_data_collection/acceptance/manifest-integrated-2026-12-01-r3.md`
  (generator `acceptance/gen-manifest-integrated-r3.py`) — **2,208 files,
  66,170,290 bytes**, verify 0 missing / 0 mismatched.
  **Head: 0015, single head, no branches.**
- **Freeze checks:** `diff -rq` vs `dev/` (same exclusions) = 0 differences
  at freeze; manifest verify 0 missing / 0 mismatched. (One hygiene catch
  during freezing: an `alembic heads` probe run from inside the frozen tree
  wrote 15 `__pycache__` `.pyc` files into it; they were removed and the
  manifest regenerated before verification.)
- **Handover:** `dev/HANDOVER.md` §16 (consolidated fix round) + §14H
  correction (L10 resolved) + §8.2 updated to 0007→0015 with the 0015 step
  + §8.6 bullet corrected. These handover edits were made AFTER the first
  rsync pass, so the frozen tree was re-synced and the manifest regenerated
  to include them — the counts above are the final ones.

**Qualification handover:** a SEPARATE independent qualification coordinator
is spawned by the implementation coordinator to qualify this exact frozen
revision only — full backend suite (single TMPDIR arrangement), frontend
suite/build/typecheck, migration chain (incl. both-states 0015 matrix on
disposable copies with actual-schema inspection), security gates, live OSV,
Postgres + recovery (incl. live T1 hammer and the NF3 guard's live PG leg),
browser incl. live B9 in both themes, accessibility, evidence replay,
independent security review. **Do NOT combine passing results from 0013,
0014 and r4 into a single acceptance verdict** — each candidate's verdict
stands alone. The 0014 allowlist must be qualified as part of this frozen
candidate (round-2 explicitly did not judge it).

## 9. Open items / decisions owed (NOT decided here)

1. **Audit gap (coordinator decision owed):** URL `?host=` / forbidden-keyword
   DSN rejections return 422 with 0 rows stored but write NO `deny` audit row
   (the syntax gate runs before the allowlist check that audits). Security
   outcome correct; the attempt is invisible in the audit trail. Fix the
   audit or document it as intentional. (Worker E §6 item 1.)
2. **NF3 live-Postgres leg:** the `where=` upsert guard is executed on
   SQLite only (Postgres compile-verified). Re-qualification's Postgres leg
   should confirm it live (and that `rowcount == 0` is reported the same way
   by psycopg).
3. **Advisory-refresh restoration intentionally unwired** (§5a): only a fresh
   scan restores an invalidated link. Separate decision if wanted.
4. **Postgres downgrade to `base`** fails while an L10 archive exists (FK to
   `data_sources`); pre-existing, outside the required matrix.
5. **Broader owner-gate extension** (all source kinds/scans, reassess, lab
   rebuild, recovery-selection creation, evidence monitors): user decision
   owed. Incident reporting + evidence-attach deliberately left
   collaborator-operable (append-only).
6. **B7 audit wart (pre-existing, not changed):** a repeat refresh counts an
   already-succeeded job id in `queued` though no new job was created.
7. **Mac 0001–0007 byte-equality unverified from the VM**; Mac `data_sources`
   rows / table list still owed from the Mac side.
8. **Port-time row preservation** (security track): if the Mac DB holds
   incident rows, migrate them into the merged schema, never drop/recreate.
   Mac file disposition remains OPEN until port time.
9. **`.cjs` corrupt-profile vs workflow-gate archive fallback** unresolved;
   **`demo-inventory-safe-complete.json`** still absent from dev/.
10. **Postgres auth flake — cause determined** (§4): shared mutable role
    password; set immediately before a run.
11. **Docker absent in this VM** — Docker-dependent functionality explicitly
    unqualified here (Mac acceptance per HANDOVER §8.5). No live-cloud
    evidence anywhere in this round.

## 10. Evidence index

- This report: `dev/acceptance/consolidated-fix-round-2026-12-01.md`
- Worker A (pins, re-verification, 30-failure table):
  `dev/acceptance/consolidated-fix-round/worker-a-pins-and-30failures.md` +
  `b9-contrast-worker-a.log`
- Worker B (NF1/NF3/NF4/§5a):
  `dev/acceptance/consolidated-fix-round/worker-b-nf1-nf3-nf4-restoration.md`
- Worker C (NF2/NF5/DELETE):
  `dev/acceptance/consolidated-fix-round/worker-c-nf2-nf5-delete.md`
- Worker D (migrations, L10, 0008/0015):
  `dev/acceptance/consolidated-fix-round/worker-d-migrations-l10-0008.md`
- Worker E (Postgres live):
  `dev/acceptance/consolidated-fix-round/worker-e-postgres-live.md`
- Preserved 0015 matrix scripts + logs + live Postgres JSON:
  `dev/acceptance/consolidated-fix-round/evidence/` (`worker-d-0015-matrix.py`,
  `pg-0015-matrix.py`, `worker-d-probe.py`, `worker-d-0015-matrix.log`,
  `worker-d-pg-0015-matrix.log`, `worker-d-probe.log`,
  `worker_e_live_results.json`)
- Frozen manifest:
  `acceptance/manifest-integrated-2026-12-01-r3.md` (generator
  `acceptance/gen-manifest-integrated-r3.py`)
- Prior round (context, not this round's evidence):
  `dev/acceptance/fix-round-integrated.md` (873 lines, head 0013 round);
  `dev/acceptance/allowlist-implementation.md` (0014)
- Verdicts judged: `acceptance/FINAL-VERDICT-integrated-2026-12-01.md`
  (Phase 6 FAIL); `acceptance/FINAL-VERDICT-integrated-r2-2026-12-01.md`
  (round-2 FAIL); independent review
  `acceptance/independent-review-integrated-r2.md` (REJECT);
  round-2 status `acceptance/qual-r2-status.md`
- Handover: `dev/HANDOVER.md` §16 (this round), §14H correction (L10
  resolved), §8.2 (0007→0015), §15 (allowlist)

## 11. What this track does NOT claim

- No PASS/ACCEPT verdict on the candidate — that belongs to the independent
  re-qualification track, which qualifies the frozen `qual-final3/` revision
  only (full suite, gates, OSV, Postgres, browser, a11y, evidence replay,
  independent review).
- No full-suite green claimed (not run here — ~100 min; the re-qualification
  track runs it under the single TMPDIR arrangement).
- No live-app browser verification of B9 (computed ratios + frontend suite
  only); the live-app check belongs to re-qualification.
- No Docker qualification (Docker absent in this VM).
- No Mac-side acceptance (no Mac writes in this track): live OSV re-scan,
  live Postgres + Docker discovery, Docker image execution, `.cjs` browser
  qualification, real VoiceOver run, axe-core sweep, full suites on the Mac,
  the three complete demo inventories + 2.0 recoverability dashboard run.
- The 0008 outcome is "reconciled in the dev/ candidate (0015); Mac file
  disposition remains OPEN until port time, owned by the security track" —
  never "0008 fully closed".

## 12. Addendum — NF2 denial-audit fix in dev/ AFTER the qual-final3 freeze (2026-12-01 ~13:00–13:12 IST)

**Status of this section: recorded, not fixed by this track. The fix below was
made by the security track (GPT 1) in `dev/` only, after the freeze. This
track did not write, overwrite, or revert it.**

### 12.1 What happened

GPT 1 ran its user-assigned standalone independent verification of the NF2
recovery-contract authorization (PUT/DELETE `/api/contracts/{id}`) LIVE
against `dev/`, on this track's gates. Result **14/15 passed**; the one
failure was genuine: **authorization denials were never recorded in the
audit log** — 0 denial rows after 4 denied contract requests (collaborator
PUT/DELETE, cross-workspace PUT/DELETE); only `contract.created` /
`relationship.written` rows were present. The user's NF2 brief explicitly
requires denials in the sanitized audit log.

This track had confirmed the same gap read-only from the code earlier the
same day (~13:00 IST): `auth.require_owner` (`auth.py:109-116`) opens a
session only to read the Workspace row and raises 403 with no `audit()`
call; the contracts routes audit only on success (`contract.created` /
`contract.updated` / `contract.deleted`). The gap is systemic to
`require_owner` denials, not contracts-specific — GPT 1's fix covers the
two contract routes only (see §12.3).

### 12.2 The fix (dev/ only, security track)

- `dev/backend/app/main.py`, PUT and DELETE `/api/contracts/{id}` ONLY:
  the `auth.require_owner(request)` call is wrapped in try/except — on a
  403 it writes ONE `authz.denied` row (actor = denied user, target =
  contract id, details = `{"route": "contract.update" | "contract.delete",
  "role": user.role}`) via the existing sanitized `audit()` helper, in a
  SEPARATE session that commits before the 403 re-raises (the request
  session rolls back on the raise, so a row written in it would be lost).
  Verified in `dev/` at `main.py:1529` (PUT) and `main.py:1576` (DELETE).
  No gate logic, no status codes, no other route changed.
- NEW test file `dev/backend/tests/test_nf2_contract_denial_audit.py`
  (4 tests).

Evidence (GPT 1's report, matching the parent's own diff check):
independent verification script **15/15**; new file **4/4**; post-edit
regression batch **70 passed / 0 failed** (NF2 24 + new 4 + B4 +
invalidation + L1 + reviewer + G3 + L8, 141 s). GPT 1 has NOT touched
`qual-final3/` and will not.

### 12.3 Divergence — dev/ vs frozen qual-final3

Confirmed by this track's own `diff -rq` (2026-12-01 ~13:11 IST,
excluding `runtime/`, `__pycache__/`, `.pytest_cache/`, `node_modules/`,
`dist/`, `.tmp-test*`, `*.pyc`): **dev/ differs from `qual-final3/` by
EXACTLY these two files** — `backend/app/main.py` (differs) and
`backend/tests/test_nf2_contract_denial_audit.py` (only in `dev/`).
Frontend identical; no other `dev/` file touched by GPT 1. GPT 1 verified
`main.py` and `auth.py` were byte-identical to `qual-final3/` before
editing.

**Consequences:**
- `qual-final3/` **is STALE for the NF2 denial-audit item.** Do NOT present
  `qual-final3/` as the candidate carrying the complete NF2 fix.
- Do NOT re-freeze over `qual-final3/`. The re-freeze decision sits at
  parent level: the next freeze must be a NEW frozen directory picking up
  `dev/` as it now stands (including this fix), with a new manifest,
  followed by full independent qualification of THAT revision only.
- The hold on the contracts routes (`main.py:1478–1560`) and the NF2 test
  file was **LIFTED 2026-12-01 13:12 IST** (GPT 1's verification complete,
  no further edits planned by GPT 1 in that area). The two files are part
  of the corrected `dev/` candidate — do not overwrite or revert them.
- The independent qualification coordinator spawned by this track
  **had already started against `qual-final3/`** (~12:46 IST; running at
  last check ~13:11 IST). It was reported to the parent immediately; the
  parent decides whether it finishes as a `qual-final3` record or stops
  for the re-freeze. This track did not stop it and did not spawn a
  replacement against `qual-final3/`.

### 12.4 Known remaining limitations (GPT 1, out of scope — do NOT fix here)

- POST `/api/contracts` create-denials and reviewer-dependency 403s happen
  before route code and **remain unaudited** — they would need a shared
  change, out of scope for the NF2 verification task. Broader owner-gate
  denial auditing (incidents, B4 Postgres gates, other `require_owner`
  routes) is likewise not covered by this fix; it remains an open item for
  the parent/user to decide.

## 13. Addendum — NF2 incident denial-audit fix in dev/ AFTER the qual-final3 freeze (2026-12-01 ~13:20 IST)

**Status: fix LANDED in `dev/`; GPT 1's post-fix regression batch result
still awaited at time of writing. This track did not write, overwrite, or
revert the fix. The hold on the incident routes continues until GPT 1
reports the fix + test results.**

### 13.1 What GPT 1 verified (Task 2, NF2 incident authorization)

Standalone user-assigned task in `dev/`: POST `/api/incidents/{id}/resolve`
and POST `/api/incidents/{id}/status`. GPT 1's own script (scratch app +
DB, real HTTP), run against the existing code: **26 of 27 checks pass** on
the first run (the 27th was a bug in GPT 1's own script — it tested a GET
`/api/incidents/{id}` route that does not exist; reads go through the list
endpoint `GET /api/incidents`, confirmed by this track: no single-item GET
route exists in `main.py`. The app was correct. After fixing the script:
**27/27**) —
owner legal transitions all succeed incl. the full machine, reopen, and
`/resolve`; every illegal transition 409; collaborator resolve/status 403
with the incident row and its audit history unchanged; cross-workspace
resolve/status 403; owner and collaborator reads work. The SINGLE
failure, exactly as predicted: **ZERO authorization-denial audit rows
after four denied incident requests** (collaborator resolve, collaborator
status, foreign resolve, foreign status) — no `authz.denied` row for any
of them.

### 13.2 The fix (dev/ only, security track)

LANDED in `dev/` (verified by this track ~13:21 IST; `main.py` mtime
13:20:34 IST). Same minimal pattern as Task 1 (§12), scoped to the two
assigned routes only:

- `resolve_incident` (`main.py:2090`; `authz.denied` row at `:2108-2109`)
  and `change_incident_status` (`main.py:2115`; `authz.denied` row at
  `:2147-2148`): the `auth.require_owner(request)` call is wrapped so a
  403 writes one sanitized `authz.denied` row (actor = denied user, target
  = incident id, details = `{"route": "incident.resolve" |
  "incident.status", "role": user.role}`) via the existing `audit()`
  helper in a separate session committed before the 403 re-raises.
- NEW test file `dev/backend/tests/test_nf2_incident_denial_audit.py`
  (4 tests).
- No gate logic, no status codes, no L1 machine change, no other route
  touched. Scope respected (verified by this track): the recovery-decision
  route (`main.py:2181`) is untouched — 0 `authz.denied` occurrences in
  `:2181-2200`. The Task 1 contracts fix is intact (`:1529`, `:1576`).

**Post-fix evidence (GPT 1, confirmed by the parent's own diff check):**
independent script **27/27**; new test file **4/4**. The parent verified
`diff -rq` dev/ vs frozen qual-final3: backend differs by exactly ONE file
(`main.py`) plus the TWO new test files; frontend identical; the `main.py`
diff is confined to FOUR wrapped `require_owner` sites —
`contract.update`, `contract.delete`, `incident.resolve`,
`incident.status` — each writing one sanitized `authz.denied` row via
`audit()` in a separate committed session before re-raising the 403. No
gate logic, no status codes, no L1 machine change, recovery-decision
untouched. **Post-edit regression batch LANDED GREEN 2026-12-01 ~13:31
IST: 66 passed / 0 failed (416 s)** — NF2 file 24 + new incident
denial-audit file 4 + Task 1 contract denial-audit file 4 + L1 + reviewer
+ B4 + invalidation. Nothing else in `dev/` moved. **Hold on the
incident routes LIFTED 13:31 IST** — GPT 1 has no further edits planned
there and is stopping until the user instructs the next task. Task 2 is
COMPLETE.

### 13.3 Divergence — dev/ vs frozen qual-final3 (updated)

Confirmed by this track's own `diff -rq` (~13:21 IST, standard
exclusions). `dev/` differs from `qual-final3/` by:

- **Code (GPT 1, Tasks 1 + 2):** `backend/app/main.py` (contracts
  routes + incident routes) and the two new test files
  `backend/tests/test_nf2_contract_denial_audit.py` (Task 1) and
  `backend/tests/test_nf2_incident_denial_audit.py` (Task 2).
- **Documentation only (this track, post-freeze):** `dev/HANDOVER.md`
  (§16 addendum) and `dev/acceptance/consolidated-fix-round-2026-12-01.md`
  (§12, §13) — handover/report edits, not code.

Same rule as Task 1: `qual-final3/` is STALE for both NF2 denial-audit
items. Do NOT present it as carrying the complete NF2 fix, and do NOT
re-freeze over it. The next freeze must be a NEW frozen directory picking
up `dev/` as it then stands (including both fixes), with a new manifest
and full independent qualification of THAT revision only; the re-freeze
decision sits at parent level. Do not treat GPT 1's verification or fix
as this track's own re-qualification.

### 13.4 Known remaining limitations (do NOT fix here)

- **Recovery-decision denials remain unaudited** — deliberately out of
  Task 2 scope (`main.py:2181` untouched, same gate pattern). Its
  unaudited denials, if any, are a reported limitation, not a fix.
- **POST `/api/contracts` create-denials and reviewer-dependency 403s
  remain unaudited** (Task 1 scope limit — they happen before route code
  and need a shared change). Broader `require_owner` denial auditing
  beyond the four wrapped sites is likewise not covered; it remains an
  open item for the parent/user to decide.

## 14. Addendum — NF2 job-cancel denial-audit fix in dev/ AFTER the qual-final3 freeze (2026-12-01 ~13:37 IST)

**Status: fix LANDED in `dev/`; GPT 1's post-fix regression batch result
still awaited at time of writing. This track did not write, overwrite, or
revert the fix. The hold on the cancel route continues until GPT 1
reports the fix + test results.**

### 14.1 What GPT 1 verified (Task 3, NF2 job cancellation authorization)

Standalone user-assigned task in `dev/`: POST `/api/jobs/{id}/cancel`,
one route only. GPT 1's own script (scratch app + DB, real HTTP), run
against the existing code: **26 of 27 checks pass** — owner cancels a
queued job (200, terminal cancelled, scan row terminal,
`job.cancel.requested` audited); owner cancels a running job (200, stays
running, `cancel_requested` set); the real worker-interruption path
verified end to end (flagged job claimed, first progress checkpoint
raises Cancelled, handler terminates job + scan row and writes
`job.cancelled`); collaborator/reviewer/cross-workspace cancels all 403
with job, scan and audit records unchanged; collaborator cancelling their
own job 200 per the owner-or-creator rule; terminal jobs
(succeeded/failed/cancelled) 409 and unchanged; reads preserved. The
SINGLE failure, exactly as predicted: **ZERO authorization-denial audit
rows after the collaborator and cross-workspace 403s**. The `require_owner`
call inside the cancel route is bare, same class as Tasks 1 and 2.

### 14.2 The fix (dev/ only, security track)

LANDED in `dev/` (verified by this track ~13:37 IST; `main.py` mtime
13:37:03 IST). Same minimal pattern as Tasks 1 and 2, scoped to this one
route only:

- `cancel` (`main.py:1722`): the conditional `auth.require_owner(request)`
  call (inside `if record.created_by != user.id:`) is wrapped so a 403
  writes one sanitized `authz.denied` row (actor = denied user, target =
  job id, details = `{"route": "job.cancel", "role": user.role}`) via the
  existing `audit()` helper in a separate session committed before the 403
  re-raises. Verified in `dev/`: audit call at `:1741`, details at `:1742`.
- NEW test file `dev/backend/tests/test_nf2_job_cancel_denial_audit.py`
  (4 tests).
- No gate logic, no status codes, no worker behaviour change, no other
  route touched. Scope respected (verified by this track):
  recovery-decision still untouched (0 `authz.denied` in its region);
  Task 1 contracts fix intact (`:1530`, `:1577`); Task 2 incident fix
  intact (`:2120`, `:2159` — line numbers shifted by the cancel fix's
  added lines above them).

**Design point (unchanged):** the owner-or-creator gate stands as Worker
C's deliberate disposition, pinned by
`test_sameclass_job_cancel_owner_or_creator_only`
(`backend/tests/test_nf2_nf5_delete_inventory.py:449`). Strict owner-only
would be a POLICY decision for the user — neither GPT 1 nor this track
changes it unilaterally. If verification surfaces it as a question,
record it as a user decision owed, do not implement it.

**Post-fix evidence (GPT 1, confirmed by the parent's own diff check):**
independent script **27/27** (26/27 on the existing gate, 27/27 after
the fix); new test file **4/4**. The parent verified `diff -rq` dev/ vs
frozen qual-final3: backend differs by exactly ONE file (`main.py`) plus
the THREE new test files (contract, incident, job-cancel denial audit);
frontend identical; `dev/` `main.py` now has FIVE `authz.denied` sites
(`:1529`, `:1576` contracts; `:1741` job.cancel; `:2119`, `:2158`
incidents) while `qual-final3/` has ZERO. The cancel change is confined
to the conditional `require_owner` call inside
`if record.created_by != user.id:` — one sanitized `authz.denied` row via
`audit()` in a separate committed session before the 403 re-raises. No
gate logic, no status codes, no worker behaviour change, no other route
touched. **Still owed:** nothing. **Post-edit regression batch LANDED GREEN
2026-12-01 ~13:44 IST: 72 passed / 0 failed (368 s)** — NF2 file 24 +
new job-cancel file 4 + Task 1 contract file 4 + Task 2 incident file 4 +
B4 + reviewer + collection lifecycle + D3/D4/D5 lifecycle. Nothing else
in `dev/` moved. **Hold on the cancel route LIFTED 13:44 IST** — GPT 1
has no further edits planned there and is stopping until the user
instructs the next task. Task 3 is COMPLETE.

### 14.3 Divergence — dev/ vs frozen qual-final3 (updated, third item)

`dev/` now diverges from `qual-final3/` by THREE items (Tasks 1, 2 and
3): `backend/app/main.py` — FIVE wrapped `require_owner` sites
(`contract.update`, `contract.delete`, `incident.resolve`,
`incident.status`, `job.cancel`) — plus THREE new test files
(`test_nf2_contract_denial_audit.py`, `test_nf2_incident_denial_audit.py`,
`test_nf2_job_cancel_denial_audit.py`), plus this track's post-freeze
handover/report edits (documentation only, not code). Same rule as Tasks
1 and 2: `qual-final3/` is STALE for all three NF2 denial-audit items.
Do NOT present it as carrying the complete NF2 fix, and do NOT re-freeze
over it. The next freeze must be a NEW frozen directory picking up
`dev/` as it then stands (including all three fixes), with a new manifest
and full independent qualification of THAT revision only; the re-freeze
decision sits at parent level. Do not treat GPT 1's verification or fix
as this track's own re-qualification.

### 14.4 Known remaining limitations — consolidated across Tasks 1–3 (do NOT fix here)

- **Reviewer 403s produce no `authz.denied` row:** reviewer denials fire
  in the `require_user` dependency before route code runs, so no route
  wrapper ever sees them. Same pre-route limitation as Tasks 1–2; fixing
  it needs a shared (dependency-level) change.
- **Recovery-decision denials remain unaudited** (Task 2 scope limit —
  `main.py:2181` deliberately untouched, same gate pattern).
- **POST `/api/contracts` create-denials remain unaudited** (Task 1 scope
  limit — the `Depends(auth.require_owner)` denial happens before route
  code).
- **Owner-or-creator rule is a deliberate design** (Worker C's
  disposition, pinned by `test_sameclass_job_cancel_owner_or_creator_only`):
  a collaborator may cancel a job they queued themselves. Strict
  owner-only would be a POLICY decision for the user — not changed by
  GPT 1 or this track.
- **Broader owner-gate extension still owed** (user decision) — denial
  auditing beyond the five wrapped sites (`contract.update`,
  `contract.delete`, `incident.resolve`, `incident.status`, `job.cancel`)
  is not covered by Tasks 1–3.

## 15. Addendum — Task 4A shared denial-audit layer in dev/ AFTER the qual-final3 freeze (2026-12-01 ~13:54 IST)

**Status: LANDED in `dev/` BEFORE the hold request arrived (retrospective
hold). This track did not write, overwrite, or revert it. GPT 1's
verification results are still owed; nothing about Task 4A is closed.**

### 15.1 What changed (verified by the parent via diff + code read; confirmed read-only by this track)

- `backend/app/auth.py` AND `backend/app/main.py` were both modified
  08:24 UTC (~13:54 IST), about a minute before GPT 1's coordination
  message arrived.
- **Shared mechanism in `auth.py`:** `require_user` audits reviewer
  write 403s (`:108`), `require_owner` audits owner-gate 403s (`:121`),
  via `_audit_denial` (`:168`) — one sanitized `authz.denied` row in a
  separate committed session with swallow-on-error logging. The comment
  block (`:124+`) explains the consolidation: Tasks 1–3 found the same
  defect three times and scattered the mechanism across five routes; the
  single mechanism now lives here.
- **The five route-level try/except wraps in `main.py` are GONE:** bare
  `auth.require_owner(request)` calls with Task 4A comments at the five
  former wrap sites — contracts PUT (`:1522`), DELETE (`:1562`); job
  cancel (`:1721`); incident resolve (`:2090`), status (`:2121`). No
  `authz.denied` remains in `main.py`. The only `except HTTPException`
  left in `main.py` is the unrelated `/api/auth/me` check (`:332`).
- **New test file** `backend/tests/test_authz_denial_audit.py` (9,592
  bytes, 8 tests) in `dev/` only.
- **Design details (Task 4A record):** route labels keep the exact short
  labels the Tasks 1–3 tests pin (`contract.update`/`delete`,
  `incident.resolve`/`status`, `job.cancel`, plus `contract.create` and
  `incident.recovery_decision`); other routes are labelled method + path
  template (placeholders, no ids). 401s are not audited (no actor);
  CSRF/origin 403s before user load are not audited. `require_owner` was
  restructured only so its workspace session closes before the audit
  write (same decision/message).
- **Process note:** the Tasks 1–3 "tell first before touching anything"
  protocol was NOT followed for this task — the parent has said so plainly
  to GPT 1. GPT 1 has owned the breach plainly (it sent the coordination
  message and the edits in the same turn, so the code landed ~1 min
  before the hold request reached the parent) and commits to the rule
  going forward: send the notice, WAIT for the hold confirmation, and
  only then edit. The parent has accepted that ownership; the rule is now
  recorded in the durable memory for this project. The substance matches
  the design as described; the process did not.

### 15.2 Divergence — dev/ vs frozen qual-final3 (updated, fourth item)

Confirmed by this track's own `diff -rq` (~13:56 IST, standard
exclusions). `dev/` differs from `qual-final3/` by:

- **Code:** `backend/app/main.py` + `backend/app/auth.py` + FOUR new
  test files (`test_nf2_contract_denial_audit.py`,
  `test_nf2_incident_denial_audit.py`,
  `test_nf2_job_cancel_denial_audit.py`, `test_authz_denial_audit.py`)
  + the MODIFIED Task 3 test file `test_nf2_job_cancel_denial_audit.py`
  — changed in exactly one place (verified by the parent reading the
  file): 4 test defs (unchanged count), exactly one "Task 4A" mention
  (line 114, the reviewer test comment), and the reviewer test now
  asserts exactly one denial row with role reviewer (lines 117–119).
  The contract and incident denial files have zero Task 4A mentions
  (untouched). Parent's `diff -rq` verification: backend differs by
  exactly TWO files (`auth.py` + `main.py`) plus the FOUR new test files;
  frontend identical; `authz.denied` appears 3 times in `auth.py`
  (comment `:129`, docstring `:169`, audit call `:179`) and ZERO times
  in `main.py` — the five route-level wraps are fully gone, and the five
  "Task 4A" comments point at the shared auditing.
  `auth.py` differs (shared `_audit_denial` + labels + the two audit
  calls; `require_owner` restructured so its workspace session closes
  before the audit write; parent verified 76 diff lines).
- **Documentation only (this track, post-freeze):** `dev/HANDOVER.md`
  (§16 addenda) and `dev/acceptance/consolidated-fix-round-2026-12-01.md`
  (§12–§15).

Same rule as Tasks 1–3: `qual-final3/` is STALE for the NF2 denial-audit
items (now consolidated in the shared layer). Do NOT present it as
carrying the complete NF2 fix, and do NOT re-freeze over it. The next
freeze must be a NEW frozen directory picking up `dev/` as it then
stands (including Task 4A), with a new manifest and full independent
qualification of THAT revision only; the re-freeze decision sits at
parent level.

### 15.3 Constraints on this track

- Do NOT edit `backend/app/auth.py` (whole file) or the five former wrap
  sites in `main.py` (PUT/DELETE contracts, job cancel, incident
  resolve/status) until GPT 1's verification results land. Do NOT revert
  the shared layer and do NOT re-add the route-level wraps — the
  single-row property depends on exactly one mechanism writing the row.
- Do NOT treat GPT 1's verification as this track's own
  re-qualification. Its test evidence (own scripts + Tasks 1–3 test files
  + neighbours + regression batch) is still owed; nothing about Task 4A
  is closed until those results land and the parent verifies the diff.

### 15.4 Watch item — app-wide denial auditing (limitations CLOSED)

`require_user` / `require_owner` now audit EVERY reviewer/owner denial
app-wide (team, data sources, pg destinations, collection roots, ...),
not just the five routes. **This closes the three carried limitations
from §12.4 / §13.4 / §14.4:** POST `/api/contracts` create-denials,
reviewer-dependency 403s, and recovery-decision denials are now all
audited by the shared layer. The remaining watch item is the regression
risk: existing tests asserting audit-row counts could break. If GPT 1's
neighbour/regression runs show breakage, that is a Task 4A result to
report, not something to fix unilaterally.

### 15.5 Verification evidence so far (GPT 1's report — not yet independently re-run by the parent)

New file **8/8**: reviewer denial one row; collaborator owner-op denial
one row; contract-create denial audited (`contract.create`, target null);
recovery-decision denial audited; five denials across the old wrap sites
→ exactly five rows (no duplicates); authorized ops unaffected (owner
PUT 200 + version bump, owner create 201, collaborator reads 200, zero
denial rows); no sensitive info in any denial row (details keys exactly
`{route, role}`, fake-token contract name never appears); audit failure
simulated (monkeypatched `audit` raising) → still 403, record unchanged.
Post-edit regression batch LANDED GREEN 2026-12-01 ~14:02 IST: **78
passed / 0 failed (349 s)** — NF2 file 24 + new shared-audit file 8 +
three Tasks 1–3 denial files 12 + B4 + reviewer + L1 + invalidation. **No
existing test asserting audit-row counts broke** — the watch item came
back clean, and nothing was fixed unilaterally. **Hold on `auth.py` and
the five former wrap sites LIFTED 14:02 IST** — GPT 1 has no further
edits planned there and is stopping until the user instructs the next
task. Task 4A is COMPLETE. Do not treat GPT 1's verification as this
track's own re-qualification.

**Limitations carried (not open items to fix):** 401s and pre-user-load
CSRF/origin 403s remain unaudited BY DESIGN (no actor); broader
owner-gate extension still a user decision owed. The three carried
limitations from §12.4 / §13.4 / §14.4 (POST create-denials,
reviewer-dependency 403s, recovery-decision denials) are CLOSED by Task
4A — record them as closed, not as still open (see §15.4).

## 16. Addendum — Task 4B hold: consistent data-source authorization (2026-12-01 ~14:05 IST)

**Status: HOLD IN FORCE from 14:05 IST. Notice-first protocol followed
properly this time — no edits have been made yet. This track will not
edit the five routes below until GPT 1 reports its fix + test results
and the parent lifts the hold.**

### 16.1 Scope (main.py data-source routes only)

- POST `/api/data-sources` (create, ~636–646)
- PUT `/api/data-sources/{record_id}` (update incl. enable/disable,
  ~656–692)
- DELETE `/api/data-sources/{record_id}` (~693+, already owner-only —
  verify-first, likely no change)
- POST `/api/data-sources/{record_id}/test` (~814–825)
- POST `/api/data-sources/{record_id}/sync` (~826–852)

### 16.2 Current state (verified read-only by this track ~14:05 IST; matches the parent's verification of GPT 1's read)

- Create (`:636`): `if body.kind == "postgres_db": auth.require_owner(request)` — postgres-only gate.
- Update (`:656`): B4 comment at `:667` — "Non-postgres kinds keep their
  current collaborator behaviour"; `if record.kind == "postgres_db":
  auth.require_owner(request)` — postgres-only. The enable/disable path
  likewise gates postgres only (`if body.enabled and record.kind ==
  "postgres_db"`).
- DELETE (`:693`): already owner-only via `Depends(auth.require_owner)`.
- Test (`:814`) and sync (`:826`): `if record.kind == "postgres_db":
  auth.require_owner(request)` — postgres-only.
- `main.py` mtime 08:24:55 UTC, `auth.py` mtime 08:24:48 UTC — untouched
  since Task 4A. Tree quiet.

### 16.3 Expected change (narrow)

Extend the owner gate to all supported data-source kinds on
create/update/test/sync, keeping the Postgres default-deny destination
authorization (0014 allowlist), filesystem boundaries, network
restrictions, credential protection and resource limits EXACTLY as they
are. `auth.py` is a read dependency only — GPT 1 does not expect to edit
it; denials flow through the shared Task 4A mechanism (one row per
denial, no duplicates). If GPT 1 finds it must touch `auth.py`, it will
re-notify first — do not assume.

Out of scope for Task 4B (GPT 1 will not touch them, neither will this
track in this area while the hold runs): software scan authorization,
recovery execution, job retry, migrations, unrelated endpoints.

### 16.4 Gap confirmed live (GPT 1, 2026-12-01 ~14:07 IST) — fix approved, NOT yet applied

GPT 1's own script (scratch app + DB, real HTTP): **13 of 34 checks
fail, all exactly the predicted gap.**

- Collaborator creates `local_directory` → 201 and `git_repo` → 201.
- Collaborator PUT renames the owner's local source → 200, disables it
  → 200, disables the git source → 200.
- Collaborator POST test on the local source → 200 AND the test actually
  ran ("Discovered 2 items under /var/tmp/...") — the denied attempt
  reached the collector, a requirement-7 violation live.
- Collaborator POST sync → 409 not 403, only because the collaborator's
  earlier PUT disable had already paused the source, so the enabled
  check fired before any gate existed.
- Cross-workspace PUT on the local source → 200 — the source was actually
  renamed to "foreign rename" and disabled by a foreign-workspace user.
- Denial audit 7 rows instead of 16 (only the already-gated operations
  recorded).
- Everything else passes: DELETE already owner-only (403), reviewer
  mutations 403 via the dependency, owner operations all succeed (create
  201, PUT 200, test 200, sync 202 + job queued), reads work, Postgres
  allowlist still refuses an unapproved destination with 422, no
  collection job queued by denied syncs.

**The fix (approved by the parent, `main.py` only, four routes):**
replace each postgres-only `if kind == "postgres_db":
auth.require_owner(request)` with an unconditional
`auth.require_owner(request)` right after the 404 — in create, update,
test and sync. DELETE is already owner-only and stays untouched. No
change to the Postgres allowlist checks, filesystem boundaries, network
restrictions, credential handling or resource limits; denials flow
through the shared Task 4A auditing in `auth.py`. **NOTE: the sync gate
must sit BEFORE the enabled check (409)** — GPT 1 flagged this itself.

**One existing test WILL change (authorized, direct consequence of the
user-ordered behaviour change — not a weakening):**
`test_b4_collaborator_put_on_local_source_unchanged`
(`backend/tests/test_b4_owner_gate_put.py:120`) pins collaborator PUT on
a local source as 200; after the fix it must be 403 with the record
unchanged. GPT 1 will update that one test to the new expectation and say
so plainly in its report. One new test file for 4B coverage, then a
data-source + authorization regression batch.

**Fix LANDED in `dev/` (verified by this track ~14:12 IST; `main.py`
mtime 08:37:31 UTC) and verified by the parent via `diff -rq`:**
- `main.py` has ZERO `authz.denied` sites — all auditing flows through
  the shared Task 4A layer in `auth.py`.
- The four gates are exactly as described, each unconditional right
  after its 404: create (`:642`), update (`:673`, B4 comment at `:669`
  updated — "Task 4B extends the gate to every kind"), test (`:830`,
  before `test_connection` runs — a denied attempt never reaches the
  collector), sync (`:845`, BEFORE the allowlist check and the enabled
  check — a denied sync on a paused source is 403, never 409). The 0014
  allowlist re-enable check in update (postgres-only, 422) is intact
  below the gate (`:683`).
- DELETE untouched (already owner-only).
- The one B4 test change is exactly the authorized one:
  `test_b4_collaborator_put_on_local_source_unchanged` →
  `test_b4_collaborator_put_on_local_source_is_403_and_unchanged`
  (`test_b4_owner_gate_put.py:120`).
- New test file `backend/tests/test_4b_data_source_authorization.py`
  (9 test defs).

**GPT 1's evidence (not yet independently re-run by the parent):**
live script **34/34** (was 21/34 before the fix); new file **9/9** —
collaborator create of five kinds all 403 with one audit row each;
collaborator PUT rename/disable/schedule 403 with record unchanged;
collaborator test/sync 403 with zero collection jobs queued; denied sync
on a paused source 403 not 409; reviewer mutations 403; cross-workspace
PUT/DELETE/sync 403 with records unchanged; owner ops all succeed; reads
200; Postgres allowlist intact (unapproved destination 422; collaborator
on a postgres source still 403 before the destination check). The three
post-fix "failures" were GPT 1's own script count arithmetic (16 vs the
correct 15 denials) — the script was fixed, not the app. Post-edit
regression batch (B4 + new 4B + Task 4A + three Tasks 1–3 denial files +
allowlist + D9 network + D10 boundaries + reviewer + NF2) LANDED GREEN
2026-12-01 ~14:17 IST: **141 passed / 0 failed (463 s)** — B4
(including the updated local-source test) + new 4B file 9 + Task 4A file
8 + three Tasks 1–3 denial files 12 + allowlist + D9 network + D10
boundaries + reviewer + NF2 file 24. The Postgres allowlist and
filesystem/network boundary regressions are green alongside the
authorization change, and the scan-route gates in the B4 file are
untouched and still passing. **Hold on the five data-source routes LIFTED
14:17 IST** — GPT 1 has no further edits planned there and is stopping
until the user instructs the next task. Task 4B is COMPLETE. Do not treat
GPT 1's verification as this track's own re-qualification.

**Limitations carried (not open items to fix):** software scan
authorization deliberately untouched (B4 scan-route gates stay
postgres-only — separate task); broader owner-gate extension beyond data
sources/contracts/incidents/jobs still a user decision owed.

### 16.5 Divergence — dev/ vs frozen qual-final3 (updated, fifth item)

Total divergence is now Tasks 1–4A PLUS Task 4B: `auth.py` + `main.py`
+ FIVE new test files (`test_nf2_contract_denial_audit.py`,
`test_nf2_incident_denial_audit.py`, `test_nf2_job_cancel_denial_audit.py`,
`test_authz_denial_audit.py`, `test_4b_data_source_authorization.py`)
+ the MODIFIED B4 test file (`test_b4_owner_gate_put.py` — one test
renamed + re-expectation, old 200/200 → new 403/403 unchanged) + the
one-place Task 3 test update, plus this track's post-freeze
handover/report edits (documentation only, not code). Same freeze rule:
do NOT re-freeze over `qual-final3/` — the next freeze must be a NEW
frozen directory picking up `dev/` as it then stands, with a new
manifest and full independent qualification of THAT revision only.

**Owner-gate decision note:** Task 4B CLOSES the carried broader
owner-gate decision for DATA SOURCES specifically (the user assigned
this task). The broader owner-gate extension beyond data
sources/contracts/incidents/jobs remains a user decision owed — do not
extend the gate elsewhere on your own.

## 17. Addendum — Task 4C hold: consistent software scan authorization (2026-12-01 ~14:18 IST)

**Status: HOLD IN FORCE from 14:18 IST. Notice-first protocol followed,
as in 4B — no edits have been made yet. This track will not edit the
scan routes below until GPT 1 reports its fix + test results and the
parent lifts the hold.**

### 17.1 Scope (main.py software/SBOM scan routes only)

- POST `/api/sbom-scans` (create, ~949)
- POST `/api/sbom-scans/{record_id}/rescan` (~1087, gate at ~1110)
- POST `/api/sbom-scans/{record_id}/rederive` (~1133, gate at ~1155)
- POST `/api/sbom-scans/{record_id}/components/{component_id}/flag-stale`
  (~1224, gate at ~1248)
- POST `/api/admin/sbom-scans/requalify` (~1925 — already owner-only via
  `Depends(require_owner)`; verify-first, likely no change)
- Manual vulnerability-intelligence refresh route — the parent could NOT
  find a refresh endpoint decorator in `main.py` (only `db.refresh` /
  409-message mentions), so GPT 1 will locate it in its read-only
  inspection and name it in the gap notice; if it lives outside `main.py`,
  the hold extends to that route's file.

### 17.2 Current state (verified read-only by this track ~14:18 IST; matches the parent's verification of GPT 1's read)

- Create-scan (`:949`): gate at `:970` —
  `if source.kind == "postgres_db": auth.require_owner(request)`, with
  the B4 comment: "a scan linked to a postgres source is a postgres-kind
  target — a collaborator must not attach a scan (and queue a job) to the
  owner's postgres source. Unlinked / non-postgres scans keep the current
  collaborator behaviour."
- Rescan (`:1087`), rederive (`:1133`), flag-stale (`:1224`): same B4
  postgres-only pattern — gates at `:1109`, `:1154`, `:1247`
  (`if source is not None and source.kind == "postgres_db":`).
- Requalify (`:1925`): already owner-only —
  `def requalify_scans(user=Depends(auth.require_owner))`.
- Refresh route: no refresh endpoint decorator exists in `main.py` —
  only `db.refresh` calls (`:1478`, `:1764`) and 409-message mentions
  (`:406`, `:1457`, `:1747`). Service functions exist in
  `data_collection/service.py` (`_refresh_advisories_for_known_components`
  `:785`, `refresh_advisories` `:1206`) but no HTTP endpoint decorator
  was found by this track either. GPT 1 will locate and name it.
- `main.py` mtime 08:37:31 UTC (Task 4B), `auth.py` 08:24:48 UTC
  (Task 4A) — untouched since. Tree quiet.

### 17.3 Expected change (narrow)

Extend the owner gate to all scan targets and source types including
unlinked scans, while preserving automatic scans and scheduled worker
operations (the worker runs without HTTP auth — GPT 1 will verify that
path, not assume it), collaborator/reviewer reads, filesystem
boundaries, destination authorization, resource limits and secret
protection. `auth.py` is a read dependency only — GPT 1 does not expect
to edit it; denials flow through the shared Task 4A mechanism (one row
per denial). If GPT 1 finds it must touch `auth.py`, it will re-notify
first — do not assume.

Out of scope for Task 4C (GPT 1 will not touch them, neither will this
track in this area while the hold runs): recovery execution, job retry,
migrations, UI, unrelated endpoints.

### 17.4 Gap confirmed live (GPT 1, 2026-12-01 ~14:22 IST) — fix approved, NOT yet applied

**Refresh-route question — ANSWERED AND CHECKED BY THE PARENT: there
is NO separate HTTP refresh endpoint.** The manual vuln-intel refresh
runs through the `vuln_intel` data-source kind — syncing/testing such a
source calls `_refresh_advisories_for_known_components`
(`service.py:597-598`, confirmed by this track: `if kind ==
"vuln_intel": result = _refresh_advisories_for_known_components(...)`).
Those HTTP entry points (POST `/api/data-sources/{id}/sync` and `/test`)
have been owner-gated since Task 4B, and GPT 1 verified it live
(collaborator sync/test on a `vuln_intel` source → 403, owner sync →
202). No new route to hold, nothing to re-fix — verified-already-covered.
Do NOT add a refresh route or touch the `vuln_intel` path.

GPT 1's own script (scratch app + DB, real HTTP): **12 of 39 checks
fail, all the predicted gap.**

- Collaborator creates an unlinked scan → 201, a local-linked scan →
  201, cross-workspace user creates an unlinked scan → 201.
- Collaborator rescans an unlinked scan → 201 and a local-linked scan →
  201, cross-workspace rescan → 201.
- Collaborator rederives an unlinked scan → 200 and flag-stales its
  component → 200 — the rederive actually rewrote that scan's components
  and edges.
- Three `sbom_scan` jobs were queued by the denied creates.
- Denial audit 10 rows instead of 18.
- Everything else passes: postgres-linked create/rescan/rederive/
  flag-stale already 403, requalify already owner-only (403), reviewer
  writes 403 via the dependency, owner operations all succeed (create
  201, rescan 201, rederive 200, flag-stale 200, requalify 202), reads
  work, and the worker completes an owner-queued offline scan end to end
  through a real `run_once`.

**The fix (approved by the parent, `main.py` only, four routes):**
replace each postgres-only gate with an unconditional
`auth.require_owner(request)` right after the 404 — in create (after the
source lookup, before path validation, preserving the NF5 404→403→422
order — the parent read the code and the NF5 comment confirms that
order), rescan, rederive and flag-stale (in each case before any unseal,
mutation or edge rewrite). Requalify stays untouched (already
owner-only). No change to the worker path, filesystem boundaries,
destination authorization, resource limits or secret handling; denials
flow through the shared Task 4A auditing in `auth.py`.

**FOUR existing B4 tests WILL change (authorized, direct consequence of
the user-ordered behaviour change — not a weakening; the parent
confirmed all four exist in `tests/test_b4_owner_gate_put.py` at lines
162/186/207/230, confirmed by this track):**
`test_b4_collaborator_create_unlinked_scan_unchanged`,
`test_b4_collaborator_rescan_unlinked_scan_unchanged`,
`test_b4_collaborator_rederive_unlinked_scan_unchanged`,
`test_b4_collaborator_flag_stale_unlinked_scan_unchanged` — each
currently pins collaborator success on an unlinked scan; each will
become 403 with records unchanged, with old and new expectations named
side by side in GPT 1's report. One new test file for 4C coverage, then
a scan + authorization regression batch.

**Fix LANDED in `dev/` (verified by this track ~14:29 IST; `main.py`
mtime 08:52:20 UTC) and verified by the parent via `diff -rq`:**
- `main.py` has ZERO `authz.denied` sites — all auditing flows through
  the shared Task 4A layer in `auth.py`.
- The four scan gates are unconditional, right after their 404s: create
  at `:971`, rescan at `:1108`, rederive at `:1151`, flag-stale at
  `:1243`. NO `kind == "postgres_db"` gate remains in any of the four
  scan route ranges.
- The B4 file carries all five `is_403_and_unchanged` tests — the 4B PUT
  test at line 120 plus the four 4C tests at lines 162/194/224/256 — and
  no old-style names remain (all 5 `_unchanged(` occurrences in the file
  are the new `is_403_and_unchanged` names).
- New test file `backend/tests/test_4c_scan_authorization.py`
  (8 test defs).

**GPT 1's evidence (not yet independently re-run by the parent):**
live script **39/39** (was 27/39 before the fix); new file 8/8 + B4
file 14/14 = **22/22** — the two post-fix failures in the new test file
were GPT 1's own test bugs (a stale component id after rederive, and
creating the reviewer while logged in as collaborator), fixed in the
tests, not the app. Coverage: collaborator create/rescan/rederive/
flag-stale on unlinked, local-linked and postgres-linked scans all 403;
reviewer writes 403; cross-workspace create/rescan 403; denied requests
leave scan rows, components and job queues unchanged and queue no
scanner jobs; 18 denials produce exactly 18 sanitized audit rows; owner
create/rescan/rederive/flag-stale/requalify all succeed; collaborator
and reviewer reads 200; the worker completes an owner-queued offline
scan end to end through a real `run_once`; vuln-intel refresh stays
owner-only via the Task 4B data-source gate (collaborator sync/test 403,
owner sync 202). Post-edit regression batch LANDED GREEN in aggregate 2026-12-01
~15:14 IST: **final batch 202 passed / 4 failed / 2 skipped** — the 4
failures were all D9 psql-fallback tests, because a VM restart had wiped
the apt PostgreSQL (no `/usr/bin/psql`); GPT 1 correctly did NOT touch
the apt lock while this side's install was running and stuck on update.
D9 re-run with the surviving pgserver `psql` on PATH → **18/18**, green
in aggregate. Independent live script **39/39**. The 83 first-batch
errors did not reproduce on any re-run (transient batch environment, 0
errors on re-runs). Focused 4-file run (NF2 + job-cancel + 4C + B4)
**50/50**. **Hold on the scan routes LIFTED 15:14 IST — the lift stands
confirmed, no caveat remains** (GPT 1's formal close-out arrived and
matches, item for item, the recorded evidence). GPT 1 has no further
edits planned in the scan routes. Do not treat GPT 1's verification as
this track's own re-qualification.

**Last unchecked detail, verified by the parent itself:**
`seed_own_scan_job` is defined once in `gate_helpers.py` (line 154) and
used by both test files (job-cancel lines 22/141, NF2 file lines
63/472); the job-cancel file has ZERO local seed helpers left — the
cross-import fix is exactly as described. The three knock-on test fixes
are all direct consequences of the user-ordered behaviour change with
old→new expectations named (own-job fixture seeded directly, cancel rule
unchanged; two NF5 tests 422 → 403, owner still 422). **FINAL DIFF FOR
THE RECORD (dev/ vs qual-final3):** `main.py` (four scan routes,
unconditional owner gates), `auth.py` (shared Task 4A auditing,
unchanged by 4C), six new test files, updated B4 test file, updated NF2
test file, updated job-cancel test file, `gate_helpers.py` (one shared
seed helper). No other files.

### 17.5 Divergence — dev/ vs frozen qual-final3 (updated, sixth item)

Total divergence is now Tasks 1–4A + 4B + 4C: `auth.py` + `main.py` +
SIX new test files (`test_nf2_contract_denial_audit.py`,
`test_nf2_incident_denial_audit.py`, `test_nf2_job_cancel_denial_audit.py`,
`test_authz_denial_audit.py`, `test_4b_data_source_authorization.py`,
`test_4c_scan_authorization.py`) + the updated B4 test file
(`test_b4_owner_gate_put.py` — FIVE renamed tests: the 4B PUT test +
the four 4C scan tests) + the one-place Task 3 test update, plus this
track's post-freeze handover/report edits (documentation only, not
code). Same freeze rule: do NOT re-freeze over `qual-final3/` — the next
freeze must be a NEW frozen directory picking up `dev/` as it then
stands, with a new manifest and full independent qualification of THAT
revision only.

**Owner-gate decision note:** Task 4C CLOSES the owner-gate extension
for SOFTWARE SCANS specifically (user-assigned). The vuln-intel refresh
has no separate HTTP endpoint and stays covered by the Task 4B
data-source gate — do NOT add a refresh route. The broader owner-gate
extension beyond data sources/contracts/incidents/jobs/scans remains a
user decision owed — do not extend the gate elsewhere on your own.

## 18. Addendum — Task 7 hold: L10 containment-policy downgrade preservation (GOT 3, 2026-12-01 ~15:06 IST)

**Status: HOLD IN FORCE from 15:06 IST. Notice-first protocol followed
— no edits have been made yet. This track will not edit the two files
below until GOT 3 reports its verification/fix + test results and the
parent lifts the hold.**

### 18.1 Scope (dev/ only)

Verify and, only if a gap is found, complete the L10 fix for the
0012→0011 downgrade — preserve operator-created `containment_policies`
records via the agreed archival approach, preserve contents and
identifiers, verify restoration on re-upgrade, preserve existing
incident archival behaviour, prevent silent data loss. Test on
disposable databases (SQLite + Postgres), plus existing migration
regressions. No authorization, recovery, UI or unrelated file changes.
Frozen candidates untouched.

### 18.2 Files under hold (two files)

- `backend/migrations/versions/0012_domain_relationships.py`
- `backend/tests/test_l10_incident_downgrade_preserves.py`

### 18.3 Current state (verified read-only by this track ~15:06 IST; matches the parent's verification of GOT 3's read)

The archival fix IS present in `dev/` 0012:

- Header lines 41–45: "Downgrade drops three tables and renames
  `incidents` and `containment_policies` aside to `*_0012_archive`
  (L10): incident and containment-policy rows are operator-created and
  not derivable, so dropping the tables destroyed them. The 0012 upgrade
  renames the archives back, restoring the rows."
- Incidents rename-back 435–452: guarded by
  `has_table("incidents_0012_archive")`; rename back restores the rows;
  a renamed-back table keeps its indexes.
- L10 `containment_policies` rename-back 473–483: same rename-archive
  pattern as incidents — "containment-policy rows are operator-created
  (via POST /api/containment-policies; the engine never invents one) and
  not derivable. If the archive exists, rename it back — restoring the
  rows — instead of creating an empty table."
- Guards 576–589: the `has_table` guard note (0015 dropped the empty
  incidents table and the unguarded rename aborted the 0012→0011
  downgrade — the coordinator-found defect fixed before the freeze).
- Test file has both tests:
  `test_l10_downgrade_0012_to_0011_archives_incidents` (line 60),
  `test_l10_downgrade_0012_to_0011_archives_containment_policies`
  (line 127).

So this task is primarily independent verification of that fix, plus
fixing anything the verification finds — as GOT 3 said. (Worker D
already worked on 0012 in the fix round — that is exactly why this hold
matters; this track will not re-enter that file.)

- `0012_domain_relationships.py` mtime 07:10:52 UTC, test file
  06:37:35 UTC — untouched since the fix round. Tree quiet for these
  files.

### 18.4 Residual disposition — Postgres downgrade-to-base STAYS OUT-OF-MATRIX

Confirmed by the parent, recorded here: the Postgres downgrade-to-base
failure while an L10 archive exists STAYS OUT-OF-MATRIX for Task 7 —
recorded as a known limitation, NOT fixed in this task. The evidence:
consolidated report §L10 + residuals item 4 and Worker D §6.3 both
record it as "pre-existing, outside the required matrix" —
`cannot drop table data_sources because other objects depend on it`
(`incidents_source_id_fkey` on `incidents_0012_archive`); on SQLite it
is invisible (FK enforcement off); the required downgrade matrix stops
at 0011 and does not include base; the archive tables are expected to
persist as orphans at 0011/0010/0009; Worker D restructured the Postgres
matrix to use a second database instead of a downgrade-to-base reset,
and changed no migration code for it. That disposition matches the
round-2 verdict §7 L10 requirement exactly (archive on 0012→0011 +
restore on re-upgrade + test — nothing about base). **IF Task 7's
verification finds the 0012→0011 path itself broken on either engine,
THAT is in scope to fix — the base-downgrade failure alone is not.**

### 18.5 Process

GOT 3 will verify first, then report what it found (gap or clean) with
the exact diff + test results if anything changed. The hold lifts only
when that report lands and the parent verifies it.

### 18.6 Divergence outlook

Task 7 is an independent verification of the L10 archival fix in `dev/`
0012 (plus the out-of-matrix Postgres base-downgrade residual recorded
as a known limitation). If its verification finds a gap and fixes it,
that fix adds to the `dev/` vs `qual-final3/` divergence (Tasks 1–4A +
4B + 4C so far: `auth.py` + `main.py` + 6 new test files + 1 updated B4
test + 1 one-place Task 3 test update). Same freeze rule: do NOT
re-freeze over `qual-final3/` — the next freeze must be a NEW frozen
directory picking up `dev/` as it then stands, with a new manifest and
full independent qualification of THAT revision only.

### 18.7 Update — Task 7 edit landed under the hold (2026-12-01 ~15:14 IST)

`test_l10_incident_downgrade_preserves.py` changed at 09:41 UTC — GOT 3
Task 7 added `test_l10_downgrade_0012_to_0011_preserves_full_rows`
(full-row byte-identical snapshot; def at line 198, spanning ~179–301).
That edit is UNDER the Task 7 hold (confirmed 09:37 UTC, before the
edit) — authorized, and GOT 3's report is still awaited. Do NOT touch
that file while the Task 7 hold runs. (Verified by this track: the test
exists at `:198`; file mtime 09:41:13 UTC.)

### 18.8 Close-out — Task 7 COMPLETE, hold lifted (2026-12-01 ~15:18 IST)

Verified by the parent itself (not taken on report):

- Report exists: `dev/acceptance/task7-l10-downgrade-preservation.md`,
  12,597 bytes.
- **0012 migration SHA-256 IDENTICAL to `qual-final3/`'s copy**
  (`7f2384b54e5d2ddd4cab65f5b4ffa39eaee7276c4aafadf39b6e6c7932c9dc81`) —
  no migration change was made, as reported. Confirmed by this track:
  same hash in both trees; `diff -rq` on the migrations dirs (excluding
  `__pycache__`) exits 0 — only `__pycache__` dirs differ.
- Only the test file changed (172 → 301 lines, confirmed by this track)
  plus the report.
- L10 tests run by the parent: 3 passed in 2.48 s (matches the reported
  3 passed in 2.68 s).
- `qual-r4` re-hashed against its manifest by the parent: 273 entries,
  0 bad — all sizes and SHA-256 match. (A raw `find` count of 6,270 is
  inflated by excluded dirs like `node_modules`/`dist`; the manifest
  check is the correct one.)
- Reported evidence accepted as stated: SQLite case A 0012→0011→0012
  36/36, case B 0015→0011→0015 70/72; Postgres 16.2 (throwaway pgserver,
  dropped after) 71 pass / 0 fail; step2a + step3 chain scripts + pin
  files all passed.

**Close-out:** the L10 fix was already present and correct — the gap was
test coverage, now closed with the new full-row test (every column,
byte-identical archive/restore, no duplicates, indexes intact). L10
itself (0012→0011) is complete on both engines. The Postgres
downgrade-to-base failure stays out-of-matrix as agreed, recorded as a
known limitation. **Hold on `0012_domain_relationships.py` and
`test_l10_incident_downgrade_preserves.py` LIFTED 15:18 IST** — this
track may resume work in those areas.

### 18.9 NEW OPEN FINDING — NOT fixed, follow-up owed (do NOT fix unilaterally)

On the 0015→0011 path only, a non-NULL incident `finding_id` or
`event_id` is silently dropped by the 0013/0015 downgrades before 0012
archives the table — reproduced on both engines (seeded `f-l10` /
`ev-l10` → restored `None` / `None`). The row survives; the associations
don't. That is the 2 short in case B (70/72). Fixing it needs a
FOLLOW-UP task with its own hold on `0013_step3_pages.py` /
`0015_incidents_merged.py` — 0012 cannot recover values already dropped
upstream. Recorded here as an open follow-up item, exactly as stated.
Do NOT start it, do NOT touch 0013 or 0015, until a new task is assigned
with its own hold.

## 19. Awareness note — GPT 4 archive fallback, app-gaps/ only (2026-12-01 ~15:14 IST)

**No action from this track; do NOT edit `app-gaps/`. Recorded here
only because it bears on the endgame merge and on the integrity of this
track's divergence record.**

- GPT 4 (new track) was assigned one standalone task by the user:
  genuine archive fallback only, in the existing recovery workflow, in
  `app-gaps/` ONLY. Scope: `backend/app/lab/workflow.py` (fallback
  selection + decision recording) and
  `backend/tests/test_gaps_recovery.py` (new tests), plus
  `lab/software.py` or `adapter.py` read-only unless inspection showed a
  gap. No new restore endpoints, job retry, notifications, search,
  exports or UI.
- **COMPLETE in `app-gaps/` only.** The parent verified by mtime that
  GPT 4 touched NOTHING in `dev/`: `dev/` `main.py` last modified 08:52
  UTC and `auth.py` 08:24 (both before GPT 4's 09:37–09:40 UTC work); the
  `app-gaps/` files (`workflow.py`, `test_gaps_recovery.py`) are mtime
  09:40 UTC. Confirmed by this track: `dev/` `main.py` mtime 08:52:20
  UTC, `auth.py` 08:24:48 UTC.
- Results as reported: fallback now returns a decision record
  (selected/blocked, per-requirement outcomes) on both success and
  block; independent archive re-validation, fail-closed; 7 new tests +
  updated no-eligible/control assertions; `test_gaps_recovery` 24 passed
  / 1 failed (Postgres no-archive test — pre-existing environmental
  failure, identical in the pre-edit baseline); combined recovery
  regression 397 passed / 1 failed (same test); 373 passed across the
  other recovery files. No gate weakened; bundles still verify.
- Limitations recorded: Postgres archive behaviour unverifiable in this
  VM; no independent qualification verdict — merge + full qualification
  still owed at the end.
- PROCESS NOTE (for the record, not an accusation): GOT 3's hold
  confirmation did NOT arrive before GPT 4 edited — the work stayed in
  the isolated `app-gaps/` copy only, so no collision occurred, but the
  notice + hold-confirmation-before-editing protocol was not followed on
  that leg.
- The parent-level merge of `dev/` + `app-gaps/` happens only once BOTH
  workstreams report complete, as a NEW freeze with its own full
  qualification. Nothing about this task changes this track's holds
  (Task 7 0012 + L10 test file) or the freeze rule.

## 20. Addendum — Task 4D.1 hold: recovery selection authorization (GPT 4, 2026-12-01 ~15:20 IST)

**Status: HOLD IN FORCE from 15:20 IST. Notice-first protocol followed,
as in 4B/4C — no edits have been made yet. This track will not edit the
three routes below until GPT 4 reports its fix + test results and the
parent lifts the hold.**

### 20.1 Scope (dev/ only, main.py routes)

- POST `/api/recovery-selections` (create, ~2322)
- POST `/api/recovery-selections/{selection_id}/approve` (~2388 —
  already owner-only, verify-first, likely no change)
- POST `/api/incidents/{record_id}/recovery-decision` (~2182 — already
  calls `auth.require_owner(request)` in-body after its 404;
  verify-first, likely no change)

### 20.2 Current state (verified read-only by this track ~15:20 IST; matches the parent's verification of GPT 4's read)

- Create (`:2322`): `user=Depends(auth.require_user)` — a collaborator
  can create a selection (the gap).
- Approve (`:2388`): `user=Depends(auth.require_owner)` — already
  owner-only.
- Recovery-decision (`:2182`): `auth.require_owner(request)` in-body
  after the 404.
- `main.py` mtime 08:52:20 UTC (Task 4C), `auth.py` 08:24:48 UTC
  (Task 4A) — untouched since. Tree quiet.

### 20.3 Expected change (narrow)

Owner-only creation, preserving the analysis/lab alternative validation
(404s) and the 404→403→422 order. Approve and recovery-decision are
expected to stay untouched if live verification confirms they hold.
`auth.py` is a read dependency only — GPT 4 does not expect to edit it;
denials flow through the shared Task 4A mechanism (one row per denial).
If GPT 4 finds it must touch `auth.py`, it will re-notify first — do
not assume.

Out of scope for Task 4D.1 (GPT 4 will not touch them, neither will this
track in this area while the hold runs): actual restore execution,
archive fallback, migrations, unrelated routes.

### 20.4 Process

GPT 4 will do live verification now (read-only, scratch app + DB), then
send the gap notice with live results BEFORE applying any fix (Tasks
4B/4C pattern), then report the exact diff + test results. The hold
lifts only when that report lands and the parent verifies it.

### 20.6 Close-out — Task 4D.1 COMPLETE, hold lifted (2026-12-01 ~15:31 IST)

Verified by the parent itself (not taken on report):

- `main.py` mtime 09:52 UTC (15:22 IST) — AFTER the parent's 15:20 IST
  hold confirmation. The process note checks out: the confirmation
  existed before the edit; the delayed handoff delivery is a runtime
  quirk, not a protocol breach.
- `auth.py` untouched (mtime 08:24, Task 4A era). Confirmed by this
  track.
- Gate placement, read directly (confirmed by this track): 
  `create_recovery_selection` now takes `request: Request` and calls
  `auth.require_owner(request)` (line 2381) after the
  alternative-existence checks (all 404s) and immediately before
  `db.add(record)` (line 2387) — the Tasks 4B/4C placement, NF5
  404→403→422 order preserved. A comment points at the Task 4A
  mechanism.
- Approve route untouched: still `Depends(auth.require_owner)` (line
  2396, confirmed by this track). Recovery-decision untouched: still
  in-body `require_owner` after its 404 (confirmed by this track).
- New test file run by the parent: 10 passed in 34.73 s (confirmed by
  this track: 10 test defs).
- Reported evidence accepted as stated: live probe post-fix 20/21 (the
  one miss is the probe calling a non-existent GET
  `/api/incidents/{id}`; reads verified via list endpoints); regression
  batch 476 passed / 0 failed (398 s).

**Close-out:** collaborator + cross-workspace users could create real
recovery selections (201); now 403 with exactly one audit row each, no
rows created; owner flows unchanged. Approve and recovery-decision were
already owner-only and are untouched. **Hold on the three recovery
routes LIFTED 15:31 IST** — this track may resume work in those areas.

**Limitations recorded:** approve/create denial audit rows carry
`target_id` None (path param is `selection_id`, not `record_id` —
`_audit_denial` only reads `record_id`); route label + role are recorded
and pinned by the tests. A collaborator posting a malformed body gets
422 before the gate (validation error, no row, no audit row). No
independent qualification verdict — merge + full qualification still
owed.

### 20.7 Divergence — dev/ vs frozen qual-final3 (updated, seventh item)

Task 4D.1 adds: `main.py` (create route only — `request` param + one
`require_owner` call) + ONE new test file
(`test_4d1_recovery_selection_authorization.py`, 10 tests). Total
divergence is now Tasks 1–4C + Task 7 + Task 4D.1. Same freeze rule: do
NOT re-freeze over `qual-final3/` — the next freeze must be a NEW frozen
directory picking up `dev/` as it then stands, with a new manifest and
full independent qualification of THAT revision only.

**Hold separation:** the Task 7B hold (0013 + 0015 migration files, GOT
3) is still in force and unaffected by this lift.

### 20.6 SEPARATE NOTE (not a hold, for awareness) — Task 7B assigned to GOT 3

The Task 7 follow-up (§18.9) has been assigned to GOT 3 as Task 7B —
preserve non-NULL incident `finding_id` (0013) and `event_id` (0015)
through downgrade and re-upgrade. GOT 3 has NOT yet sent its
notice/hold request for 0013/0015; when it does, the parent will confirm
that hold separately. **Do NOT touch `0013_step3_pages.py` or
`0015_incidents_merged.py` in the meantime.** (Verified by this track:
both files untouched since the fix round — mtimes 06:48:23 UTC and
06:56:52 UTC respectively.)

## 21. Addendum — Task 7B hold: incident association preservation (GOT 3, 2026-12-01 ~15:21 IST)

**Status: HOLD IN FORCE from 15:21 IST. Notice-first protocol followed,
as in Task 7 — no edits have been made yet. This track will not edit the
two migration files below until GOT 3 reports its fix + test results and
the parent lifts the hold.**

### 21.1 Scope (dev/ only)

Prevent non-NULL incident `finding_id` and `event_id` from being
silently dropped during migration downgrade and re-upgrade. Test on
disposable databases (SQLite + Postgres), including the 0015→0011→0015
cycle (all 72 checks), both/neither associations populated, multiple
consecutive cycles, L10 + migration-chain regressions, fresh install. No
r4 migrations (0001–0010), frozen candidates, authorization, recovery or
UI touched. Stop after this task.

### 21.2 Files under hold (two migration files + one NEW test file to be created by GOT 3)

- `backend/migrations/versions/0013_step3_pages.py` (`finding_id`)
- `backend/migrations/versions/0015_incidents_merged.py` (`event_id`)
- `backend/tests/test_7b_incident_association_preservation.py` (new file)
- GOT 3 will NOT touch the Task 7 test file.

### 21.3 Root cause (verified read-only by this track ~15:21 IST; matches the parent's verification of GOT 3's read)

- **0013 downgrade (lines 110–136):** after remapping
  `'contained'`→`'investigating'` (`UPDATE incidents SET
  status='investigating' WHERE status='contained'`), it drops the
  `finding_id` column outright — Postgres
  `op.drop_column('incidents', 'finding_id')`, SQLite batch
  `drop_column('finding_id')`. Values silently discarded. The code
  itself notes the `'contained'` status is not recoverable on re-upgrade.
- **0015 downgrade (lines 389–415):** when the incidents table has rows,
  it drops only the `event_id` column — Postgres
  `op.drop_column("incidents", "event_id")`, SQLite batch
  `drop_column("event_id")` — silently discarding non-NULL `event_id`
  values. Empty table → drops the table, no loss; narrow-transform path
  reverses the transform fail-closed. (Comment: "Preserve rows: drop only
  the column 0015 added.")
- Both files untouched since the fix round (0013 mtime 06:48:23 UTC,
  0015 mtime 06:56:52 UTC) — tree quiet. The new test file does not exist
  yet.

### 21.4 Relationship to Task 7

Task 7B is a follow-up to the Task 7 finding (§18.9): on the 0015→0011
path only, a non-NULL incident `finding_id` or `event_id` is silently
dropped by the 0013/0015 downgrades before 0012 archives the table. **The
fix belongs in 0013/0015, not in 0012** — 0012 cannot recover values
already dropped upstream.

### 21.5 Hold separation (do not confuse the holds)

- The **Task 7 hold is already lifted** (0012 + L10 test file) — that
  hold is separate and closed.
- The **4D.1 hold** (three recovery routes in `main.py`, GPT 4) is also
  running in parallel — different files, no overlap with Task 7B.

### 21.6 Process

GOT 3 will verify/test first, then report the exact diff + test
results. The hold lifts only when that report lands and the parent
verifies it.

### 21.8 Close-out — Task 7B COMPLETE (GOT 3, dev/ only, ~15:40 IST)

Recorded in the durable memory (`~/MEMORY.md`, "TASK 7B COMPLETE
2026-12-01 ~15:40 IST") and verified read-only by this track:

- **Root cause:** 0013's downgrade dropped `finding_id` outright,
  0015's downgrade dropped `event_id` (+ `finding_id` on the narrow
  path), silently, before 0012 archived the table.
- **Fix:** durable side archives in those two migrations only —
  downgrade stashes the association (+ original status before remap),
  upgrade restores where the parent still exists and the live value is
  still NULL; unrestorable stays archived with a loud warning; a
  leftover archive refuses the next downgrade outright (rolled back,
  nothing lost). L10 untouched — 0012 byte-identical to the frozen
  copy (confirmed by this track: SHA-256
  `7f2384b54e5d2ddd4cab65f5b4ffa39eaee7276c4aafadf39b6e6c7932c9dc81`,
  identical in `dev/` and `qual-final3/`; 0012 mtime 07:10:52 UTC).
- **Files changed (confirmed by this track):** 0013 + 0015 (mtimes
  10:03:03 UTC — after the 15:21 IST hold confirmation, consistent
  with the notice-first protocol), the new test file
  `test_7b_incident_association_preservation.py` (6 test defs, mtime
  10:01:53 UTC) + report
  `dev/acceptance/task7b-incident-association-preservation.md` (16,239
  bytes, 10:09 UTC).
- **Evidence (as recorded):** SQLite 0015→0011→0015 72/72, 3 consecutive
  cycles byte-identical, dangling-parent keep-and-warn + loud refusal,
  narrow-path preservation; L10 3 passed; pins 44 passed; step2a +
  step3 chains all passed; fresh install autogenerate diff empty;
  Postgres 16.15 89 checks / 0 failures.
- **Limitations (as recorded):** narrow-path dev-column loss
  pre-existing (placeholders after narrow-origin round trip —
  associations + status survive); status-only archive rows for
  incidents deleted at the lower version dropped with the archive;
  lingering side-archive table shows in autogenerate diff at head until
  resolved; dangling-parent test SQLite-only.
- qual-r4 273/273 intact (as recorded).

**Hold status: LIFTED 2026-12-01 ~15:40 IST** (formal hold-lift handoff
from the parent, verified by the parent itself — not taken on report).
The formal handoff supersedes the earlier note that it had not yet
arrived.

Parent-verified close-out details:

- Report exists: `dev/acceptance/task7b-incident-association-preservation.md`,
  16,239 bytes.
- 0012 SHA-256 IDENTICAL to `qual-final3/`'s copy — the L10 mechanism
  is untouched (confirmed by this track).
- Migrations diff vs `qual-final3/`: ONLY 0013 (136 → 266 lines) and
  0015 (415 → 552 lines) differ (confirmed by this track: 266 / 552 /
  new test file 541 lines). New test file 541 lines, 6 tests.
- The new test file run by the parent: 6 passed in 10.60 s (matches the
  reported 6 passed in 11.31 s).
- Mechanism spot-checked in code (confirmed by this track):
  side-archive names present (9 mentions in 0013; 8 lines in 0015 by
  this track's line count); RuntimeError refusal exists in both files
  (0013:67, 0015:342 and 416); WARNING prints exist (0013:138,
  0015:394); restore guard confirmed in the 0013 docstring — restores
  `finding_id` only where the parent finding still exists AND the live
  value is still NULL.
- qual-r4 re-hashed against its manifest by the parent: 273 entries,
  0 bad.
- Reported evidence accepted as stated: SQLite 0015→0011→0015 72/72
  (case A 36 + case B 36), 3 cycles byte-identical, partial cycle,
  dangling-parent keep-and-warn + loud refusal, narrow-path finding
  preservation; L10 3 passed; pins 44 passed; step2a + step3 chain
  scripts all passed; fresh install autogenerate diff empty; Postgres
  16.15, 89 checks, 0 failures.

**Close-out:** the Task 7 finding is fixed — non-NULL `finding_id`
and `event_id` are no longer silently dropped on the 0015→0011 path.
Durable side archives (`incidents_0013_archive`: id, finding_id,
status; `incidents_0015_archive`: id, event_id) are written before the
lossy step and consumed on re-upgrade; unrestorable rows stay archived
with a loud WARNING naming ids/values/remediation; a leftover archive
refuses the next downgrade loudly (RuntimeError, transaction rolled
back). The original `'contained'` status is preserved precisely.

**Limitations recorded:** narrow-path dev-column loss is pre-existing
(post-merge kind/title/message refilled with placeholders after a
narrow-origin round trip — associations and status survive; redesigning
the reverse transform was out of scope); status-only archive rows for
incidents deleted at the lower version are dropped with the archive; a
lingering side-archive table shows in autogenerate diff at head until
resolved; dangling-parent test is SQLite-only; no full backend suite
run.

**Divergence:** 0013 (136 → 266 lines) + 0015 (415 → 552 lines) + one
new test file (`test_7b_incident_association_preservation.py`, 541
lines, 6 tests) + the report. Total `dev/` vs `qual-final3/`
divergence is now Tasks 1–4C + Task 7 + Task 7B + Task 4D.1, plus GPT
4's 4D.2 work in progress (`main.py` edited 10:04:51 UTC under hold,
report pending — confirmed by this track). Same freeze rule: next
freeze is a NEW directory, never re-freeze over `qual-final3/`.

**Hold separation:** the Task 4D.2 hold (POST
`/api/analyses/{id}/reassess` in `main.py`, GPT 4) is still in force
and unaffected by this lift.

## 22. Addendum — Task 4D.2 hold: manual reassessment authorization (GPT 4, 2026-12-01 ~15:33 IST)

**Status: HOLD IN FORCE from 15:33 IST. Notice-first protocol followed,
as in 4D.1 — no edits have been made yet. This track will not edit the
route below until GPT 4 reports its fix + test results and the parent
lifts the hold.**

### 22.1 Scope (dev/ only, one route)

- POST `/api/analyses/{record_id}/reassess` (~1928)

### 22.2 Current state (verified read-only by this track ~15:33 IST; matches the parent's verification of GPT 4's read)

- The route runs under `Depends(auth.require_user)` — no owner gate:
  `def reassess_analysis(record_id: str, user=Depends(auth.require_user))`.
- It does two 404s ("Analysis not found", "Recovery contract not
  found") and then calls `save_job(db, user, "analysis", {...})`.
- `main.py` mtime 09:52:21 UTC (Task 4D.1), `auth.py` 08:24:48 UTC
  (Task 4A) — untouched since. Tree quiet.

### 22.3 Expected change (narrow)

Owner-only gate placed after the two 404s and before `save_job` — the
Tasks 4B/4C/4D.1 placement, NF5 404→403→422 order — so denied requests
create zero jobs and never reach job admission. `auth.py` is a read
dependency only — GPT 4 does not expect to edit it; denials flow through
the shared Task 4A mechanism (one row per denial). If GPT 4 finds it
must touch `auth.py`, it will re-notify first — do not assume.

Automatic reassessment (service-layer `queue_reassessment`, advisory
refresh / evidence-change paths, worker handler) does NOT go through
this route and stays untouched — GPT 4 will verify that live with a
dedicated test. NF1 corrections, relationship logic, migrations and
unrelated routes are out of scope.

### 22.4 Process

GPT 4 will do live verification now (read-only, scratch app + DB), then
send the gap notice with live results BEFORE applying any fix (Tasks
4B/4C/4D.1 pattern), then report the exact diff + test results. The hold
lifts only when that report lands and the parent verifies it.

### 22.5 Divergence outlook

Task 4D.2 will add to the `dev/` vs `qual-final3/` divergence (Tasks
1–4C + Task 7 + Task 4D.1 so far). Same freeze rule: do NOT re-freeze
over `qual-final3/` — the next freeze must be a NEW frozen directory
picking up `dev/` as it then stands, with a new manifest and full
independent qualification of THAT revision only.

### 22.6 Hold separation

The **Task 7B hold** (0013 + 0015 migration files, GOT 3) is still in
force in parallel — different files, no overlap with Task 4D.2.

## 23. Addendum — Round-3 independent qualification verdict: PASS / ACCEPT (2026-12-01 ~15:38 IST)

**Verdict file:** `acceptance/FINAL-VERDICT-integrated-r3-2026-12-01.md`
(24,311 bytes, 10:08 UTC). **Verdict: PASS / ACCEPT.** The frozen
candidate `qual-final3/` (migration head 0015) is accepted on its own
evidence. Nothing from the 0013 candidate, the 0014 allowlist-as-judged-
alone, or r4 is combined into this verdict — every result was measured
against this frozen tree alone. Independent security review:
`acceptance/independent-review-integrated-r3.md` (21,835 bytes, 10:07
UTC) — **RECOMMEND ACCEPT** on its own evidence (confirmed by this
track: "RECOMMEND ACCEPT" at line 189). **Blocking list: None. Fix
list: None** — the candidate is accepted, so there is no fix list.
Every round-2 §7 item is verified fixed; the independent review found
no new Medium or blocking finding.

### 23.1 Per-step results (all 11 steps, frozen `qual-final3/` head 0015 only)

| Step | Result |
|---|---|
| 1. Manifest + migration chain | PASS — manifest 2,208 rows, 0 missing/mismatch before AND after; single head 0015; step chains + SQLite/Postgres 0015 matrices all pass (both Mac-DB states, L10 archives hold rows) |
| 2. Full backend suite | PASS — 5,548 passed in-run + all 111 disk-full-affected tests green on re-run (169/169), 12 skipped. The 53+58 in-run failures were a `/var/tmp` disk-full event (another track's 1.2 GB scratch), not code — see §23.2 |
| 3. Frontend | PASS — 121/121, `.venv`-exec files 14/14 (NF6 fixed), build + typecheck exit 0 |
| 4. Security gates | PASS — 344 passed, 1 skipped (live-OSV skip, covered in step 5); 4B frozen check: collaborator PUT on local source = 200 (pinned B4 behaviour for this candidate) |
| 5. Live OSV + B8 | PASS — 10 findings, S1 repeat identical, B8 10/10 ACTIVE AFFECTS edges carry the rescan |
| 6. Postgres + recovery | PASS — D9 18/18, lab 19/19, acceptance script 12/12 incl. mandatory `data_deletion` gate, SQLite recovery 41/41, restart persistence, T1 hammer (50 + 1 rows, 0 errors), NF3 live-PG leg (guarded upsert rowcount 0), allowlist live all pass |
| 7. Six-item register | PASS — repro suite 13/13: NF1 queues exactly 1 job, NF2 all 403s, B7 76→1, inventory delete 204 with 0 orphans from the exact 4-edge shape, L10 archives/restores, §5a owner rescan restores as new v1 row |
| 8. Browser + live B9 | PASS — 648/648 checks (108 combos, 0 defects), 3/3 controls with API-verified effects, B9 all ≥4.5:1 both themes (dark base 5.71:1, danger 6.02:1, separator 5.41:1) |
| 9. Accessibility | PASS — 0 unnamed interactive nodes on all 18 pages; no axe sweep claimed |
| 10. Evidence replay | PASS — clean verified, 7 tamper variants rejected, oversize 1.1 MB + 2 MB verified, hand re-derivation 0 mismatches |
| 11. Independent security review | COMPLETE — RECOMMEND ACCEPT |

### 23.2 The disk-full suite event (step 2, diagnosed not assumed)

Attempt 3 (from the repo root, single TMPDIR `/var/tmp/qual-suite`):
53 failed, 5,548 passed, 12 skipped, 58 errors in 1,830 s. All 53 +
58 are a disk-full event: `/var/tmp` hit 100% (2.0 GB tmpfs), 31×
`OSError: [Errno 28] No space left on device` in the log, caused by
another track's `/var/tmp/gaps-int-full` (1.2 GB) plus the suite's own
721 MB. The other track's directory was **moved** (not deleted) to
`/home/hatch/tmp-archive-gaps-int-full` (preserved, recoverable);
`/var/tmp` went to 41% and the suite's dots resumed. Re-run of the 15
affected files on the freed disk (separate TMPDIR): 169 passed, 0
failed in 318 s (exit 0). Net position: 5,548 passed in-run + all 111
disk-full-affected tests green on re-run + 12 skipped. **All 30
Phase-6 failures pass in-suite.**

### 23.3 Non-blocking follow-ups (not acceptance conditions)

- **R3-L1 (Low, audit-completeness).** In the frozen candidate,
  authorization denials are NEVER audited — `require_user` /
  `require_owner` raise 403 without recording anything. Confirmed live:
  `?host=`/forbidden-keyword DSN rejections return 422 with 0 deny rows
  (allowlist leg, deny events 3 → 3); contract PUT/DELETE 403s, incident
  403s, job-cancel 403s, recovery-decision 403s and reviewer-write 403s
  are likewise unaudited in the frozen candidate. Corroborated
  independently by the `dev/` Tasks 1–4A, which each found 0 denial
  rows and fixed it in `dev/` only (shared `auth.py` `_audit_denial`).
  Fix the audit or document it as intentional in the next round.
  **Precise split for this track:** the `require_user` /
  `require_owner` 403 denial auditing IS now in `dev/` (Tasks 1–4A);
  the `?host=`/forbidden-keyword DSN **422** path (syntax gate runs
  before the allowlist check that audits) still writes no deny row —
  that sub-part remains open (this report's open item #1). R3-L1 is
  therefore partially closed in `dev/` and partially still open.
- **R3-L2 (Low, process) — NEW.** Two mutation routes lack an explicit
  collaborator-scope decision: `PUT /api/evidence-monitors/{id}` (a
  collaborator can rewrite a monitor's policy; optimistic-concurrency
  guarded and audited) and `POST /api/inventories/import` (a
  collaborator can inject a fabricated snapshot; audited, `created_by`
  recorded; same class as the pinned evidence-intake scope). Neither
  rewrites or deletes an existing verified object. Recommend pinning
  tests or owner gates in the next round. This adds to the broader
  owner-gate extension decision owed — do not extend the gate
  unilaterally.
- **R3-L3 (Low, pre-existing, carried).** B7 audit wart: a repeat
  refresh counts an already-succeeded job id in `queued` though no new
  job was created. (This report's open item #6.)
- **R3-L4 (Low, pre-existing, carried).** Postgres downgrade to `base`
  fails while an L10 archive exists (FK to `data_sources`); outside the
  required matrix. (This report's open item #5 / Task 7 residual.)

### 23.4 Integrity at verdict time

Manifest BEFORE (before any test run): 2,208 rows, 0 missing, 0
real-extra/mismatch, 0 ignored-runtime-extra, total 66,170,290 bytes.
Manifest AFTER (after all runs): **2,208 rows, 0 missing, 0
real-extra/mismatch, 26 ignored-runtime-extra** (runtime caches on the
generator's ignore list). No writes were made to `dev/`, `qual-r4/`,
`qual-final/`, `qual-final2/` or `replica/`; nothing was written to
the Mac; no port was performed. All qualification servers were
stopped; no listeners remain on the qualification ports.

### 23.5 Evidence-loss disclosure (two VM resets during qualification)

The VM rebooted ~07:36 UTC and again ~09:28 UTC 2026-12-01, wiping
`/var/tmp` both times. The first reset lost the first suite run, the
migration logs and the first-generation scripts; steps 1 and 3 and the
repro suite were re-run and pass again. The second reset lost ALL
round-3 scripts and logs for steps 2/4/5/6 (suite, gates, OSV, PG,
allowlist, 4B check, repro, CVSS) after their results had been
directly observed and recorded in `acceptance/qual-r3-status.md` and in
the qualification coordinator's context; the browser and replay scripts
were rewritten from the round-2 method files and re-run in full (steps
8–10). The counts in the verdict are the observed counts, recorded
contemporaneously; **the raw logs for steps 2/4/5/6 no longer exist to
re-read.** Postgres was reinstalled from the apt cache after the first
reset and again (by the system os-intent replay) after the second; the
PG-dependent steps had already completed before the second reset.

### 23.6 Carried items (not findings against this candidate)

- **Post-freeze `dev/` divergence.** The verdict §8 lists Tasks 1–4C
  (shared authz-denial auditing Task 4A; Task 4B data-source
  authorization 34/34 live, regression 141; Task 4C scan authorization
  39/39 live; four B4 tests updated). The frozen candidate still has
  the Postgres-only gates (verified live: collaborator PUT on a local
  source = 200). **Current divergence is larger than the verdict §8
  lists** — it is now Tasks 1–4C + Task 7 + Task 7B + Task 4D.1, plus
  GPT 4's 4D.2 work in progress (`main.py` edited 10:04:51 UTC under
  hold, report pending). The next freeze must be a new directory with
  a new manifest + full re-qualification, and must pick all of these
  up. This divergence does not change this verdict.
- **Mac DB state.** The Mac's database is at head 0007 (the Mac's
  0008_incidents migration has NOT been applied, per the user's own
  sqlite3 run 2026-12-01 ~12:11 IST). The 0015 reconciliation supports
  BOTH Mac DB states (0007, and 0008_incidents applied) with
  actual-schema inspection; the Mac file disposition remains OPEN until
  port time. Mac-side qualification is still owed at port time, as is
  the 0001–0007 byte-equality check. **No port has happened; nothing
  from this candidate is accepted for the Mac until the user says the
  word and Mac-side acceptance passes.**
- **Docker-dependent functionality stays explicitly unqualified**
  (Docker is absent in this VM); nothing here is live-cloud evidence.
  The GitHub repo still does not exist (must be created private and
  completely empty before any push); the repo stays Private until a
  provisional patent is filed.
- **`/home/hatch/tmp-archive-gaps-int-full`** (1.2 GB, another track's
  scratch moved off `/var/tmp` during the disk-full event) still sits
  in home — the owning track should reclaim or delete it; it was not
  deleted unilaterally.
- **Postgres role password flaked once mid-run** in an earlier round
  for an undetermined reason (shared mutable state is the known cause
  class); verify auth immediately before any Mac-side run.

### 23.7 Scope caveat — what this acceptance does and does not cover

- The acceptance covers **`qual-final3/` ONLY** (head 0015, as frozen
  before Tasks 1–4C, Task 7, Task 7B and Task 4D.1 landed in `dev/`).
  It does NOT cover current `dev/`, and it does NOT extend to the
  final integrated application — the parent-level merge of `dev/` +
  `app-gaps/` into ONE final integrated application, frozen as a NEW
  candidate with complete qualification against that exact revision,
  is still owed before ANY Mac deployment (user direction 2026-12-01
  12:47 IST). Do not present a qual-final3 acceptance as acceptance
  of the final integrated application.
- No port has happened. Nothing from this candidate is accepted for
  the Mac until the user says the word and Mac-side acceptance passes.

### 21.9 Task 7C hold: narrow-schema incident field preservation (GOT 3, 2026-12-01 ~15:41 IST)

**Status: HOLD IN FORCE from 15:41 IST. Notice-first protocol followed,
as in Tasks 7 and 7B — no edits have been made yet. This track will not
edit the two migration files below until GOT 3 reports its fix + test
results and the parent lifts the hold.**

Task 7C fixes the 7B limitation (narrow-path dev-column loss —
placeholders after a narrow-origin round trip). Scope (dev/ only): on
the narrow-schema path (Mac-origin incidents table), the 0015
downgrade/re-upgrade round trip must preserve full incident records
instead of refilling kind/title/message/etc. with placeholders. Reuse
the Task 7B durable archival mechanism where appropriate; never
overwrite legitimate changes made while operating at the lower
revision; refuse unsafe downgrades explicitly. Test on disposable
databases (SQLite + Postgres): full records survive the round trip, 3
consecutive cycles, Tasks 7 and 7B stay green, fresh install. No r4
migrations (0001–0010), frozen candidates, authorization, recovery or
UI touched. Stop after this task.

Files under hold (two migration files + one NEW test file to be created
by GOT 3):

- `backend/migrations/versions/0015_incidents_merged.py` (the narrow
  transform/reverse live there)
- `backend/migrations/versions/0013_step3_pages.py` (the 7B finding
  archive the narrow path writes into, in case the design extends it)
- `backend/tests/test_7c_narrow_field_preservation.py` (new file)
- GOT 3 will NOT touch the Task 7 or 7B test files.

Root cause (verified read-only by this track ~15:42 IST; matches the
parent's first-hand verification of GOT 3's read):

- 0015's upgrade adds the dev columns with placeholder fills
  (docstring lines 40–41: kind='', severity='medium', title='',
  message='', details='{}', source_id/resource_id/finding_id/
  resolved_at NULL; server defaults 'medium'/'{}' in the column
  definitions).
- The downgrade drops those columns outright on Postgres
  (`op.drop_column` per dev column, line 493) or rebuilds the narrow
  table selecting only id, event_id, status, created_by, created_at on
  SQLite — every dev-column value is silently discarded; re-upgrade
  re-adds the columns with placeholders, so the originals are gone.
- Associations and status survive (Task 7B); the rest does not. The
  marker view `_0015_incidents_origin` records the narrow path
  (line 105).
- Both files untouched since the 7B edits (mtime 10:03:03 UTC) — tree
  quiet. The new test file does not exist yet.

Hold separation: the **Task 7B hold is already lifted (closed)** —
that hold is separate; this is a NEW hold on the same two files for
7C. The **4D.2 hold** (POST `/api/analyses/{id}/reassess` in `main.py`,
GPT 4) is also running in parallel — different file, no overlap.

Process: GOT 3 will test first, then report the exact diff + test
results. The hold lifts only when that report lands and the parent
verifies it. Same freeze rule: next freeze is a NEW directory, never
re-freeze over `qual-final3/`.
