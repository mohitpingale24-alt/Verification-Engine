# Residuals closure — O4 / O2 / T1 / T2 + RemoteDisconnected verification

**Date:** 2026-12-01. **Scope:** `dev/` only; `qual-r4/`, `qual-final/`,
`qual-final2/` untouched; nothing written to the Mac. **No migration:**
no schema change; head stays `0014`.
**Tests:** new file `backend/tests/test_residuals_o2_o4_t1_t2.py` (14 tests).
Every new test was verified to FAIL on the pre-fix code (temporary
revert + restore, diff-checked) except where noted.

## O4 — dead-DB scan zombie: FIXED (reaper)

Two halves, both in `Worker.claim()` (`backend/app/worker.py`), which runs
on every worker loop iteration including startup — so reconciliation after
a DB recovery needs no operator step, only a live DB and a running worker.

1. **Lease sweep (already existed, verified).** A job claimed before the
   DB died stays `running` with an expired lease; the next `claim()`
   marks it failed and `finish_collection_job` marks its scan failed.
   Test `test_o4_dead_db_scan_reconciled_by_lease_reaper_after_recovery`
   reproduces the r4 reviewer's repro exactly (factory whose every commit
   raises `RuntimeError("simulated dead database")` → `_run_sbom_scan`
   escapes, scan stays `('queued', None)`) and then proves the scan ends
   `failed` with `finished_at` set after recovery + lease expiry. This
   test passes with the lease sweep alone (verified by removing only the
   new orphan sweep) — the verdict's "needs a reaper" was already half
   answered by the existing mechanism.
2. **Orphan sweep (new).** The lease sweep only covers a scan whose job
   row is still `running`. A scan can also be left `queued` with NO live
   job: its job went terminal without the scan being marked, its job was
   never created (`POST /api/sbom-scans` commits the scan row, then
   `save_job` runs in a second session — a 429 queue-full there leaves a
   jobless scan), or the scan was driven outside the worker. New code in
   `claim()`: a `queued` scan older than `ORPHAN_SCAN_GRACE_SECONDS`
   (60s, one lease length) with no queued/running `sbom_scan` job
   referencing it is failed with an honest error + an `sbom_scan.orphaned`
   audit row. The grace period covers the sub-second scan-then-job
   creation window; a scan with a live job is never touched (both cases
   pinned by tests). Bounded: live jobs ≤ 50 (admission cap), orphans
   capped at 100 per claim cycle.

Precise remaining limitation: while the DB is down, nothing can persist
— no mechanism can mark a scan then. The guarantee is: after the DB
recovers, the next claim cycle (≤ ~60s after lease expiry, immediately
for a jobless scan past grace) leaves no scan queued forever.

## O2 — exceptions inside the `except ConnectionError:` fallback: FIXED

`backend/app/data_collection/service.py`, three sites. A failing cache
read now degrades to the same terminal handling as the primary failure:

- `_run_sbom_scan_inner`, OSV `except ConnectionError:` branch: wrap
  `_cached_for` / `_findings_from_cache` → `_fail_scan` on failure.
- `_run_sbom_scan_inner`, offline branch: same wrap → `_fail_scan`.
- `refresh_advisories`, offline path and `except ConnectionError:`
  fallback: a failing cache read raises `ConnectionError("Advisory cache
  unavailable: ...")`, the documented failure type for "advisory data
  cannot be obtained" — never a raw DB error leaking the contract.
  (Callers: only `_refresh_advisories_for_known_components` ←
  `run_collection` for `vuln_intel` sources, which fails the run on any
  exception; no retry loop exists that could misread the conversion.)

When the DB itself is dead, `_fail_scan` cannot persist either — that
collapses into O4, reconciled by the claim() reaper above.

## T1 — advisory-cache upsert race: FIXED

`_upsert_advisory_cache` (`backend/app/data_collection/service.py`) is now
a single `INSERT ... ON CONFLICT DO UPDATE`, atomic on both supported
dialects, via new helper `_advisory_cache_upsert_stmt(dialect_name, ...)`
(SQLite: `index_elements`; Postgres: `constraint="uq_advisory_cache_entry"`).
Unknown dialects fall back to the old select-then-insert. Single-threaded
behaviour unchanged (update in place, payload + `fetched_at` refreshed).

Test power: the old code fails the new concurrency test 24/25 rounds
(`IntegrityError`, scratch repro `/tmp`, since removed); the fixed code
passes 25/25. Each round uses a fresh advisory id so every round is a
genuine insert race (once a row exists the old code takes the update path
and the race hides). Postgres has no live server in this VM, so the
Postgres branch is verified by compilation only
(`test_t1_postgres_upsert_statement_compiles`: `ON CONFLICT` +
`uq_advisory_cache_entry` in the rendered SQL). **Live Postgres
qualification of the upsert is owed on the Mac.**

## T2 — S2 guard after dedupe: FIXED

`osv_findings` (`backend/app/data_collection/sbom.py`): the S2
summary/details guard now runs BEFORE the dedupe check, so a duplicate
advisory's malformed second copy raises `ConnectionError` (scan unknown
via the cache fallback) instead of being silently skipped. Well-formed
duplicates still dedupe to one finding (control test). The minimal-vuln
path is unaffected (both copies share the one cached detail record).

## RemoteDisconnected (V1, Step 1 fix): VERIFIED — fix holds

- Step 1 tests re-run: `test_step1_remote_disconnected.py` 3/3 (exact-type
  assertions `type(exc) is ConnectionError` at both `osv_query` and
  `_osv_vuln_detail` sites + `refresh_advisories` cache fallback).
- New end-to-end proof
  (`test_remote_disconnected_scan_ends_unknown_with_cached_findings`):
  cache seeded for requests 2.31.0 via stubbed fetch, then `urlopen`
  drops the connection mid-response → scan ends `unknown`,
  `finished_at` set, `finding_count == 1` from cache. Not propagated,
  not zombie, not false-clean.
- Verdict-correction note: exists and is accurate —
  `acceptance/verdict-correction-remote-disconnected.md` (r4 verdict file
  itself not edited, as required). Copied byte-identical to
  `dev/acceptance/verdict-correction-remote-disconnected.md` so the dev
  tree carries it (it previously existed only at the top level).
  Spot-checked against current code: subclass-first `RemoteDisconnected`
  handlers at all four transport sites (`sbom.py:440,458,708,723-725`).

## Focused-suite results (all in dev/, TMPDIR=/var/tmp/residuals)

- New residuals file: **14 passed**.
- Step 1 RemoteDisconnected: **3 passed**.
- Combined focused batch (residuals + Step 1 RemoteDisconnected + G2 +
  D3/D4/D5 + combined failures + Step 1 isolation/R1/live-env + gates
  D1/D2/D6/D7/D8/D9/D10 + original defects + B4 owner-gate PUT + Step 2a
  invalidation/requalify + Step 3 pages): **259 passed, 1 skipped**
  (live OSV, by design).
- Step 2a relationships: **21 passed**.
- Baseline before changes (G2 + D3/D4/D5 + combined): 65 passed,
  1 skipped — unchanged after.
- Bandit on the three changed files: only pre-existing findings
  (subprocess/urlopen B310/B603, B107 `secret=""` defaults — already in
  SECURITY_TRIAGE); no new finding from these changes.
- Full backend suite NOT run (Phase 6 owns it, ~100 min).

## Files changed

- `backend/app/data_collection/sbom.py` — T2: S2 guard before dedupe.
- `backend/app/data_collection/service.py` — T1: ON CONFLICT upsert;
  O2: fallback wrapping (3 sites).
- `backend/app/worker.py` — O4: orphan-scan sweep in `claim()` +
  `ORPHAN_SCAN_GRACE_SECONDS`.
- `backend/tests/test_residuals_o2_o4_t1_t2.py` — new, 14 tests.
- `dev/acceptance/verdict-correction-remote-disconnected.md` — new copy,
  byte-identical to `acceptance/` original.
- This report: `dev/acceptance/residuals-o2-o4-t1-t2-report.md`.

## Remaining accepted residuals for the handover

- **O4 residual (narrowed):** while the DB is persistently down, no scan
  can be marked (nothing can persist); reconciliation happens only after
  recovery + a running worker's next claim cycle. If the worker never
  runs again, a queued scan still waits — that is pending work, not a
  defect, while its job is live.
- **T1 (Postgres leg):** the Postgres `ON CONFLICT` branch is
  compile-verified only — no Postgres server exists in this VM. Live
  Postgres qualification owed on the Mac.
- **T2 note:** the fix raises on a malformed duplicate copy, i.e. the
  whole scan goes `unknown` via the cache fallback — fail-closed by
  design, same as a single malformed copy.
- No other residuals remain from O4/O2/T1/T2/RemoteDisconnected.
