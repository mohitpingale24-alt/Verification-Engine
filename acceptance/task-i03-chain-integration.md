# Task I03 — Database models and verified 0022 migration-chain integration

**Status: COMPLETE (awaiting GPT 2 verification).** The merged target
`integrated/` is built, the verified mseries/ chain (head 0022) is
landed byte-identical, the model union is confirmed, fresh installs
and both Mac-origin upgrade paths are green on SQLite AND PostgreSQL.
No independent qualification verdict — this is I03's foundation only;
the full merge + freeze + qualification are still owed.

## 1. Brief and hold

- **Brief (Mohit, 2026-12-01 ~22:28 IST):** wait for I01's ownership
  plan + GPT 2's confirmation, then carry the verified mseries/
  migration chain (head 0022, 22 files) into the merged copy per
  I01's plan: migrations byte-identical to mseries/, models = the
  union (dev/ + gaps models + five search indexes), env.py with the
  gaps imports. Reconcile outdated migration-head test assertions;
  verify single head 0022, fresh install on both engines,
  autogenerate diff empty, Mac-0007 and Mac-0008 upgrade paths still
  green. Mohit's six mandatory conditions apply. Never write to dev/
  or app-gaps/ directly; never modify a frozen candidate.
- **Hold (GPT 2, Addendum 68, 2026-12-01 ~22:42 IST)** — both
  decisions as I proposed:
  1. **Pins:** I03 does NOT retarget any revision-string pin. I01
     §4.5/§10.9 — I09 owns every pin. The brief's retarget
     instruction is superseded by the confirmed plan on this point.
     test_9's six head-pin failures (and the other pin failures
     below) are the known-stale state for I09.
  2. **Gaps modules:** copy the five gaps_\*.py modules byte-identical
     from mseries/ as part of the foundation (no edits; content stays
     owned by I05/I06/I07). Without them env.py's imports break
     Alembic outright.

## 2. Build record

**Base:** `~/workspace/eri_data_collection/integrated/`, created
2026-12-01 ~22:42 IST via rsync from dev/:

```
rsync -a --exclude=.git --exclude=node_modules --exclude=runtime \
  --exclude=.venv --exclude=__pycache__ --exclude=.pytest_cache \
  --exclude=.tmp-test --exclude=acceptance/step4-work dev/ integrated/
```

- Exclusions per I01 §9: runtime/, .venv/, \_\_pycache\_\_/,
  .pytest_cache/, .tmp-test/, and explicitly
  dev/acceptance/step4-work/ (scratch DB 1,130,496 bytes +
  session.key — credential-like, NOT copied). frontend/node_modules/
  excluded as regenerable. dev/ has no .git.
- Byte-identity verified before editing: `diff -rq` with the same
  exclusions reported dev/ and integrated/ IDENTICAL.
- `integrated/PROVENANCE.md` written before any edit (1,998 bytes).
  One correction: the integrated/ directory carries dev/'s preserved
  mtime 13:59:21 UTC — that is the source timestamp, NOT the copy
  time; the copy was made ~17:12 UTC / 22:42 IST.

**Overlay from mseries/** (all verified byte-identical to mseries/
with `cmp`):

| Item | Destination |
|---|---|
| versions 0019–0022 | backend/migrations/versions/ |
| env.py | backend/migrations/env.py (also byte-identical to app-gaps' env.py) |
| gaps_exports.py, gaps_notify.py, gaps_recovery.py, gaps_retry.py, gaps_search.py | backend/app/ |
| test_m02_merged_chain.py | backend/tests/ |

Renumbered migration md5s (mseries/): 0019
`2e7c83d36df9851f9b89d88921f29813`, 0020
`f5018be0239a6e8910efb1b0a96cd2c2`, 0021
`5b3d4c3609d4c9c1fe380ab6041100af`, 0022
`ee96e11f1a5be7c498a3658318becb81`.

**database.py — model union:** exactly five `index=True` additions
at lines 67, 222, 335, 429, 599 (same lines as M02). Verified: diff
vs dev/ is exactly those five lines; diff vs mseries/ database.py
is EMPTY (byte-identical). The gaps models are NOT defined in
database.py — they live in the five gaps_\*.py modules, as I01 §10.3
requires.

**Chain:** `alembic heads` in integrated/ → exactly one head:
`0022 (head)`. 22 version files present.

## 3. Verification

### 3.1 M02 chain checks on the target — 5 passed

`backend/tests/test_m02_merged_chain.py`: **5 passed in 3.06s**
(chain head 0022, single head, linear walk 0022→0001, dev-file md5
pins, renumbered-operations-intact, fresh SQLite install head 0022 +
empty autogenerate diff with all gaps objects present, head cycle
0022→0021→0022 with the downgraded diff exactly the five add_index
ops).

### 3.2 Fresh install + Mac-origin upgrades, both engines — 71/71

Probe `/tmp/verify_i03.py` (dialect-aware helpers; test_9's own
helpers are SQLite-only). Reuses test_9's Mac fixtures
(MAC_NARROW_DDL, `_seed_parents`, expected placeholder fills).
**71/71 checks passed, ALL CHECKS PASSED.** Disposable PostgreSQL
role `i03` + DBs `i03_fresh`/`i03_m07`/`i03_m08`, all dropped after
(0 remain — verified by query).

| Section | Checks |
|---|---|
| fresh install / SQLite | version 0022, `command.check`, autogenerate diff empty, dedupe_key + partial unique index, retry columns, recovery_executions + notifications tables, five search indexes, retry index |
| fresh install / PostgreSQL | same set |
| Mac-0007 origin / SQLite + PG | 0007 (no incidents table), seed parents, upgrade to head 0022, users + data_sources rows preserved, sbom_scans G2-correction row (status unknown, advisory_stale, correction_notice), incidents empty, no leftover archives, merged incidents schema, diff empty |
| Mac-0008 origin / SQLite + PG | 0007 + narrow DDL + version stamped 0008, shape "narrow", both narrow rows preserved with documented placeholder fills (kind "", severity "medium", details "{}", source/resource/finding NULL), `_0015_incidents_origin` marker view present, no leftover archives, merged schema, diff empty |

Three probe bugs found and fixed during the run (all probe-side,
none in the target):

1. First run 66/71: four "status/severity check" failures — the
   probe compared against the literal SQLite rendering
   `status IN (...)`; PostgreSQL stores the predicate as
   `= ANY (ARRAY[...])`. Fixed by comparing value sets. (Same
   correction as the 5B live-PG leg.)
2. One "narrow rows" failure — psycopg2 returns a JSON column as a
   dict, SQLite as the raw string `"{}"`. Fixed by normalizing
   dict → JSON string before comparing.
3. Teardown leak — the first run left DB `i03_m08` + role `i03`
   behind because the probe never disposed its engines (a pooled
   session blocked DROP DATABASE). Fixed by disposing all engines
   before teardown; leftovers dropped manually and re-verified 0
   remain; the re-run's teardown is clean.

PostgreSQL auth verified immediately before the PG sections; the
flake remedy (re-set the identical password once) was NOT needed
this run.

### 3.3 R05 backfill behaviour on the merged tree — 64/64

Probe `/tmp/verify_i03_r05.py` (the test file's own helpers, head
answered as 0022): **64/64 checks passed.** Backfill matrix (14
seeded rows: reconstructable live → keyed, earliest per triple,
ambiguous/missing/null/failed/cancelled → NULL, "" version keyed
with trailing colon, keyed holder never stolen) and the
0016→0022→0016→0022 round-trip (keys survive downgrade and
re-upgrade) all green.

### 3.4 I03-owned test batch — 70 passed, 8 skipped, 17 failed (all pins)

`test_5b`, `test_r03`, `test_r03b`, `test_r05`, `test_7b`, `test_7c`,
`test_l10`, `test_evidence_monitoring_migration`,
`test_evidence_review_migration`, `test_9`:
**17 failed, 70 passed, 8 skipped** (reproduced exactly on re-run).
The 8 skips are env-gated by design (r03/r03b Postgres legs need
`CSX_R03_PG_URL`; live-OSV check).

**Every one of the 17 failures is a head-pin assert** (`'0022' ==
'0018'` / `get_current_head() == "0018"` / `== "0018"` after upgrade
to head) — verified by grepping the failure output. List:

- test_5b (3): chain_head_0018, fresh_install_head_0018,
  downgrade_reupgrade_preserves_job_rows (fails at its `== "0018"`
  asserts, lines 141/151)
- test_r03 (2): chain_single_head_0018, fresh_install_head_0018
- test_r05 (4): chain_head_0018, fresh_install_head_0018,
  backfill_matrix, downgrade_reupgrade_keeps_backfilled_keys (the
  last two fail at their `== "0018"` version asserts; the backfill
  logic itself is verified by §3.3)
- test_evidence_monitoring_migration (1),
  test_evidence_review_migration (1): `== "0018"` after upgrade to
  head
- test_9 (6): single_linear_chain, fresh_install_head,
  mac_0007_upgrade, mac_0008_upgrade, 0013_alter_both_origins,
  full_cycle_0018_to_0011_and_back

These are I09's to retarget. No pin value was touched by I03.

### 3.5 Behavioural regression — worker-B 14 passed

`backend/tests/test_worker_b_nf1_nf3_nf4_restoration.py`: **14
passed** on integrated/ (41.32s). The NF1/R05 runtime corrections
behave identically on the merged tree.

## 4. Merge interaction found and fixed (test-only)

**Root cause.** The two R05 tests that seed legacy rows at revision
0016 failed in integrated/ with `table jobs has no column named
retried_from_job_id`. The merged tree's Job model declares the 0021
retry columns: gaps_retry mutates `Job.__table__` at import, and
env.py imports the gaps modules during any Alembic run. An ORM
insert/SELECT on a 0016-schema DB therefore references columns that
do not exist yet. This never surfaced in either source tree: dev/
has no gaps_retry, and app-gaps/ has no test that touches the ORM
against an intermediate-revision DB.

**This is a test-mechanics incompatibility, not an app defect.** At
head 0022 (the only revision the merged app runs at) the columns
exist; M07 verified the full downgrade/re-upgrade matrix on the
same model union. The production hazard does not exist; only
revision-targeted tests that seed via the ORM are affected.

**Fix (integrated/ only, test_r05 file — content I03 owns; no pin
touched):** `_seed_legacy_rows` and `_read_jobs` now use raw SQL
with the 0016-era column list instead of the ORM. Two subtleties
found by the probes and matched to the ORM's behaviour:

- The 0001 DDL marks `progress`, `message`, `cancel_requested`
  NOT NULL — the raw INSERT supplies the ORM's Python-side
  defaults (0, "Waiting for worker", 0).
- The ORM's JSON type stores Python `None` as the literal `'null'`,
  not SQL NULL (`params` is NOT NULL) — the raw INSERT always
  `json.dumps(params)`, and the reader `json.loads` a string back.

Stored values are identical to what the ORM wrote in dev/. The
diff vs dev/'s test_r05 is exactly this helper rewrite (77 diff
lines, all inside the two helpers + their docstrings). dev/'s file
is untouched.

## 5. What I03 did NOT do

- No pin retargeted (I09 owns all revision-string pins — §3.4).
- No app code changed anywhere: the only file I03 edited beyond
  the overlay is integrated/'s test_r05 helper rewrite (§4).
  dev/ and app-gaps/ untouched; no frozen candidate touched.
- No app-level merge (I02/I04/I05/I06/I07/I08 own their files in
  Phase 2/3); no config/dependency changes; no Mac involvement.
- No qualification claim: this report verifies the I03 foundation
  only. The integrated app still needs the remaining merges, a
  fresh freeze, and full independent qualification before any Mac
  deployment.

## 6. Handoff to I09 (known-stale state)

- 17 tests fail only on head pins (list in §3.4). At retarget time
  the R05 file's chain/fresh-install tests move to 0022; the two
  R05 behaviour tests need only their `== "0018"` version asserts
  updated — their seeding now works at any head (verified §3.3).
- test_gaps_retry.py's 0018→0021 and
  test_gaps_notify_search_exports.py's 0017→0020 are also I09's
  (I01 §4.5).
- I02/I04/I05/I06/I07 may start once integrated/ lands (GPT 2's
  word). I03's foundation is in place: single head 0022, model
  union confirmed, both engines green, Mac upgrade paths green.

## 7. Independent verification (GPT 2, Addendum 69, 2026-12-01 ~23:13 IST)

**I03 VERIFIED and CLOSED.** GPT 2 verified independently, not from
this report alone: its own `diff -rq` (same exclusions) shows dev/
vs integrated/ differ ONLY in the expected places (PROVENANCE.md,
this report, database.py, env.py, the five gaps modules, versions
0019–0022, test_m02, test_r05 helper rewrite); database.py vs dev/
exactly the five index=True lines, vs mseries/ empty; env.py
byte-identical to mseries/ + app-gaps'; the four migration md5s
match mseries/ exactly. It ran test_m02 (5 passed), worker-B (14
passed), and the I03-owned batch itself — reproduced exactly 17
failed / 70 passed / 8 skipped, every failure a head-pin assert
including the two R05 behaviour tests (backfill logic passes, fail
only at their `== "0018"` version asserts). Its own probe (adapted
from the M06 script, fresh-install checks added): SQLite 48/48 and
PostgreSQL 48/48 — fresh install to head 0022 with an empty
autogenerate diff, Mac-0007 and Mac-0008 upgrades, fingerprint
convergence identical across both origins on both engines.

Two count slips in this report, not defects (corrected here):
the test_r05 helper diff is **83** changed lines (§4 said 77), and
PROVENANCE.md is **2,128** bytes (§2 said 1,998).

A VM restart wiped /tmp — both probe scripts
(`/tmp/verify_i03.py`, `/tmp/verify_i03_r05.py`) are gone — and
took PostgreSQL down mid-verification. GPT 2 restored the cluster
(binaries and data dir survived; `pg_ctlcluster start`, online on
5432) and re-verified the same claims on the target itself, so the
71/71 and 64/64 counts stand as mine and the underlying claims are
now parent-verified.

Phase 2 is unblocked — integrated/ is landed; GPT 2 told I02, I04,
I05 and I06 they may start on its word, each confirming its hold
before editing. This is a foundation verification, not a
qualification verdict.
