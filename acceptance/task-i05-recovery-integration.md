# Task I05 — Recovery execution, staleness, cancellation, archive fallback integration

**Worker:** MUSE 1 — **Hold:** GPT 2 Addendum 74 — **Date:** 2026-12-01
**Scope:** I01 §10.5. **Target:** `integrated/` only. **Source of truth:**
`app-gaps/` at its R01+R02+A2B state. **Chain:** verified merged 0022.
**Status:** complete, pending GPT 2 verification of this report.

## 1. What was ported (byte-identical, md5-verified)

`gaps_recovery.py` was already in `integrated/` via I03's model union and was
verified, not re-copied (GPT 2 Addendum 74 decision). The five `lab/` modules
were overwritten with app-gaps' bytes; the test file is new in `integrated/`:

| File | md5 (integrated/ == app-gaps/) |
|---|---|
| `backend/app/gaps_recovery.py` (1,045 lines) | d2e3bb6e55ed054933cc36d3f62f3242 |
| `backend/app/lab/adapter.py` | 820a80d03d253516a56684e0dcbbff40 |
| `backend/app/lab/checker.py` | 63414af35ce969fd19057e8c6106d194 |
| `backend/app/lab/interface.py` | b52de01b51f2a955e6b0191afa9541fa |
| `backend/app/lab/postgres_adapter.py` | 2469ba502ed9dfe945de8fe2ff7c5b02 |
| `backend/app/lab/workflow.py` | 9bed33bece82c41909215f98bdd8d02b |
| `backend/tests/test_gaps_recovery.py` (1,716 lines) | 03d2c607638b8dcbc41bb1e9f56e5a47 |

Before the port, all five `lab/` files in `integrated/` were byte-identical
to dev/'s versions (workflow.py 17,043 bytes vs app-gaps' 39,050 — the binding
+ staleness + cancellation machinery). After the port, all seven files match
app-gaps' md5s exactly. The duplicate `backend/app/test_gaps_recovery.py`
was NOT ported (I09 drops it).

Test count reconciled: 54 `def test` lines, one 3-case parametrize
(`damage`: corrupt/migration/schema) → **56 collected items**. That is why
R02 reports 56/56 and I01 lists 54 tests; both are right.

## 2. Diffs delivered to I02 (main.py, schemas.py — NOT edited by I05)

Six exact diffs in `integrated/acceptance/task-i05-diffs-for-i02.md`,
delivered to GPT 1 (I02): (1) `from . import gaps_recovery`; (2)
`RecoverySelectionApprove` in the schemas import; (3) lifespan R02
`reconcile_interrupted_executions(factory)`; (4)
`app.include_router(gaps_recovery.router)`; (5) approve route replaced whole
(A2B fallback validation + R01 approval fingerprint + audit field); (6)
`RecoverySelectionApprove` schema class. Explicit non-diffs recorded there:
`create_recovery_selection` keeps dev's Task 4D.1 owner gate (dev-wins,
I01 §12.6/§14.3); the recovery-decision route already exists in
`integrated/`; retry/notify/search/export wiring is I06/I07 scope.

**GPT 1 applied all six** and verified the approve route and the schema
byte-identical to app-gaps'. **I05 independently re-verified the
application from the files:** `integrated/backend/app/schemas.py` is now
byte-identical to app-gaps' (`diff -q` clean); the approve route is
byte-identical (compared function-for-function); all wiring is present
(import :27, schema import :34, lifespan reconcile :275, router include
:290, approve body param :2488); `create_recovery_selection` still carries
dev's 4D.1 gate (:2466, def :2414 with `request: Request`).

Correction (GPT 2 verification, Addendum 83): the line citations above were
measured before GPT 1 applied the I06 diffs, which added lines above these
routes — the originally filed citations (:270, :285, :2466, :2444, :2392)
were stale by 5–22 lines. Content verified correct at the actual lines;
citations corrected here, not a defect.

## 3. Live verification on disposable DBs

The ported test file is the live verification: real HTTP (TestClient) +
real SQLite restores + a disposable local Postgres cluster for the guard
test, covering A2 execution, A2B selection binding (executed pair must equal
approved pair; unauthorized archive fallback BLOCKS), R01 staleness
(fingerprint check → 409, fail-closed), R02 cancellation (cooperative cancel
flag + startup reconciliation of stale `running`, incl. the restart test
that builds a second app), and the archive fallback with independent
validation (fail-closed).

Two independent runs of the full file on the wired tree:

- **GPT 1 (I02), on `integrated/` itself: 55/56.** The Postgres
  archive-fallback test first failed on GPT 1's own TMPDIR (mode 770
  root-owned, postgres user could not traverse to the initdb datadir);
  `chmod 755` and it passes (1 passed).
- **I05, on an isolated scratch copy** (`/tmp/i05-verify/backend`,
  Diffs 1–6 applied there, never to `integrated/`): **54 passed / 2 failed
  in 25:56** under heavy machine load. The two failures, each re-checked:
  (a) `test_archive_fallback_postgres_has_no_archive_so_still_blocks` —
  the known environmental failure (TMPDIR `/home/hatch/tmp-a2v` not
  traversable by the postgres user, same as A2/A2B); re-run standalone
  with `TMPDIR=/var/tmp`: **1 passed in 5.52s**. (b)
  `test_migration_head_is_0016_upgrade_downgrade_reupgrade` — see §4.

Effective result, both runs: **55/56**, the single failure being the
head-pin test. No other failure, no defect found in the ported code or in
the six diffs.

## 4. The one failure — I09 head-pin, not a defect

`test_migration_head_is_0016_upgrade_downgrade_reupgrade` asserts app-gaps'
chain: upgrade to `0016` (recovery executions), downgrade to `0015`,
upgrade to head `0019` (0016 + 0017 notifications + 0018 retry + 0019
search indexes). On the merged 0022 chain `0016` is the Task 5B dedupe
migration and recovery executions are `0019` — the run log shows
`Running upgrade 0015 -> 0016, 0016: database-level reassessment
deduplication (Task 5B)` before the assert fails. The test's assertions
cannot hold on the merged chain by construction. It is a revision-string
pin owned by I09 (I01 §10.9; GPT 2 Addendum 68: no pin retargeting by
I03 — I05 likewise retargeted no pin and left this test untouched).
Not a wiring defect, not a port defect.

## 5. §8.6 — A2B baseline-control flag (FUTURE WORK, recorded, not decided)

Recorded exactly as I01 §8.6 carries it forward: a bound baseline recovers
and the checker rejects the bundle — a bound baseline would need a checker
carve-out, noted as future work. The baseline control is preserved as
**unbound, labelled `control: true`** in the ported code (the binding
constrains the protected run only; the baseline runs the legacy point).
Options, not a decision: (a) a checker carve-out for bound baselines, or
(b) leaving the rejection in place. The decision is Mohit's, or post-freeze
future work. This is not a gate to port and was not decided silently here.

## 6. Mandatory conditions (Mohit, 2026-12-01)

1. Every verified correction preserved: the port is byte-identical (md5s
   in §1); the six diffs are verbatim app-gaps' code; nothing was
   re-implemented.
2. Verified 0022 chain used: no migration file touched; the head-pin test
   was left for I09 rather than retargeted.
3. Stale head-pin assertions reconciled: the one stale pin in this file is
   identified in §4 for I09; no other pin in scope.
4. No fabricated data, hardcoded credentials, or misleading placeholders
   introduced: I05 changed no application logic — only byte-identical
   copies plus the six verbatim diffs (applied by I02).
5. User data and uncommitted work preserved: `dev/` and `app-gaps/` were
   never written; no frozen candidate touched; `integrated/` edits are
   confined to the §1 files, the I02 diff doc, and this report.
6. Fresh freeze + full independent qualification still owed before any Mac
   deployment. **This report is not a qualification claim** — it covers
   I05's port and wiring only; the final integrated regression belongs to
   I09 and the frozen candidate still needs its own full independent
   qualification verdict.

## 7. Files changed in integrated/ (I05's own edits)

- `backend/app/lab/adapter.py`, `checker.py`, `interface.py`,
  `postgres_adapter.py`, `workflow.py` — overwritten with app-gaps' bytes.
- `backend/tests/test_gaps_recovery.py` — new file, app-gaps' bytes.
- `acceptance/task-i05-diffs-for-i02.md` — the six diffs for I02.
- `acceptance/task-i05-recovery-integration.md` — this report.
- `backend/app/main.py`, `backend/app/schemas.py` — changed by GPT 1 (I02),
  not by I05; verified by I05 in §2.

Scratch verification copy: `/tmp/i05-verify/backend` (+ `alembic.ini`);
ephemeral — the diff doc and this report are the durable record.
