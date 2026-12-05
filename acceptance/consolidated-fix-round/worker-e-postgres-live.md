# Worker E — PostgreSQL Live Qualification (consolidated fix round)

**Worker:** E (PostgreSQL live qualification). **Date:** 2026-12-01 ~12:05–12:30 IST.
**Working tree only:** `~/workspace/eri_data_collection/dev/` (migration head
**0015** at the end of this run; **0014** when the brief was issued — see §0).
**Immutable trees untouched:** `qual-r4/`, `qual-final/`, `qual-final2/`, `replica/` — no writes
there, nothing written to the Mac, no port. **No production code was edited.**
**No PASS/ACCEPT verdict is claimed here** — this is live evidence for the
independent qualification track.

## 0. Tree state at the time of this work

- The brief said migration head **0014**. **The head moved during this run:**
  the parallel fix round landed **`0015_incidents_merged.py`** (the Mac
  `0008_incidents` reconciliation, down `0014`) at ~12:20 IST, so the tree
  under test is now head **0015** (single head — both the SQLite and the
  Postgres live upgrades below ran `0001 -> … -> 0015` linearly with no
  branch error). Counts are reported per tree state in §7.
- **Concurrent-editing note (important for interpreting timestamps):** the
  consolidated fix round owns `dev/` in parallel. While this worker ran,
  `backend/app/data_collection/service.py` and `backend/app/relationships.py`
  were re-written by the parallel fix round (mtimes 06:39–06:40 UTC, i.e.
  ~12:09–12:10 IST — the `restore_invalidated_edges` restoration work),
  and `0015_incidents_merged.py` was edited again at 06:52:17 UTC
  (~12:22 IST, see §6 item 6). One of my script runs hit the tree mid-write
  (ImportError, §6 item 4). All live results below were produced AFTER the tree
  stabilized, and the file mtimes of the Postgres-relevant modules
  (`adapters.py` 04:22 UTC, `destinations.py` 05:05 UTC, `main.py` 05:05 UTC)
  did not change during my runs.

## 1. Cluster / authentication verification

| Check | Result |
|---|---|
| `pg_lsclusters` | `16 main 5432 online postgres /var/lib/postgresql/16/main` |
| `pg_isready -h 127.0.0.1 -p 5432` | `127.0.0.1:5432 - accepting connections` |
| `SELECT version()` over TCP as `postgres` | `PostgreSQL 16.15 (Ubuntu 16.15-0ubuntu0.24.04.1)` |
| Auth method | scram-sha-256 password on TCP (stock Ubuntu `pg_hba`); a **throwaway**
  lab-only password was set on the local `postgres` role
  (`sudo -n -u postgres psql -c "ALTER USER postgres ..."`, same pattern as
  `test_pg_destination_allowlist.py::_ensure_local_pg_password`) and
  authenticated **first try, no re-set needed** at the start of this run. |
| Auth flake — RECURRED, cause now identified | At ~12:24 IST the same
  throwaway password **stopped authenticating** over TCP (`FATAL: password
  authentication failed for user "postgres"`), while the cluster stayed
  online. Re-setting the identical password immediately restored auth
  (`SELECT version()` → PostgreSQL 16.15), no cluster restart. This is the
  allowlist report §5 flake recurring — and its cause is now determined, not
  undetermined: **the `postgres` role password is shared mutable state**.
  Every live-test harness re-sets it to its own constant (the test files'
  `_ensure_local_pg_password`, my scripts, other workers' runs), and several
  tracks run concurrently in this VM — last writer wins, and every other
  track's password stops working until re-set. Recommendation for Mac-side
  runs: set the lab password immediately before the run and expect to re-set
  it if another process re-sets it in between; do not treat a sudden auth
  failure as a cluster or code problem. Auth re-verified good at the end of
  this work (see this row's re-set + `SELECT version()` above). |
| Existing cluster databases | Undisturbed. Only throwaway DBs were created and dropped by this
  worker (`worker_e_t1`, §4; `worker_e_0015`, §6.6); no other cluster database was touched. Final check: `pg_database` count for both names = 0. |

## 2. LIVE localhost discovery end-to-end (real cluster, via the allowlist)

Fresh scratch app (SQLite app DB in a `mkdtemp` dir under `/var/tmp/qual-suite`,
real server `127.0.0.1:5432`, real DSN
`postgresql://postgres:<throwaway>@127.0.0.1:5432/postgres`). Harness:
`/tmp/worker_e_live.py` (standalone, no pytest — see §6 item 3 for why), full JSON
log in `/tmp/worker_e_live_results.json`. **15/15 live checks passed.**

| Step | Observed result |
|---|---|
| Owner approves `127.0.0.1:5432` | `201`, kind `localhost`, `resolved_addresses: ["127.0.0.1"]`,
  `revoked_at: null` (dest id `15ce5d58-…` in the final run) |
| Duplicate approval | `409` `{"detail":"PostgreSQL destination 127.0.0.1:5432 is already approved"}`,
  still exactly 1 destination row |
| Create postgres source | `201`, `kind: postgres_db`, `status: never_synced`,
  `destination_revoked: false` |
| Test | HTTP `200`, body `{"status":"ok","latency_ms":588,"detail":"PostgreSQL database postgres with 0 tables","discovered":1}` |
| Sync → drain worker | `202`, run `succeeded` (run id `4e6b9…` in the final run);
  exactly **1 resource**: `{"kind":"postgres_database","external_id":"127.0.0.1/postgres"}` |
| Use-audit rows | **2 `use` rows** for the destination after test + sync
  (audit at that point: `approve: 1, use: 2`, total 3) |
| Final audit totals (whole run) | `approve: 2, use: 3, revoke: 1, deny: 6` — total 12 rows |

## 3. LIVE authorization / revocation

| Step | Observed result |
|---|---|
| Collaborator approve / revoke | both `403` |
| Reviewer list / approve / revoke / audit | list `200`; approve `403`; revoke `403`;
  per-destination audit `403` (owner-only) |
| Owner revoke | `200`; source `destination_revoked` flips to `true` on the very next
  GET **with no test/sync attempt in between** (immediate flag sync) |
| Create against revoked destination | `422`, `0` rows stored, reason
  `… is not in the approved destination allowlist; non-public destinations require an explicit allowlist entry` |
| Test against revoked destination | HTTP `200` with body `{"status":"failed","latency_ms":0,"detail":"…not in the approved destination allowlist…","discovered":null}` — **this is by design**
  (matches `test_allowlist_create_test_sync_refuse_after_revoke`, which asserts
  exactly this shape); the connection is refused, no `use` row is written |
| Sync against revoked destination | `422`, same allowlist reason |
| Denial audit rows for the three refused attempts | **exactly 3 `deny` rows added**
  (one per refused create / test / sync attempt) |
| Re-approve | `201`, `revoked_at: null`; source flag clears to `false`;
  test returns `200` / `ok` again |

## 4. LIVE T1 concurrent advisory-cache upsert (REAL Postgres, not SQLite, not compile-only)

Harness: `/tmp/worker_e_t1.py`. Throwaway DB `worker_e_t1`, real app built
against `postgresql://postgres:<throwaway>@127.0.0.1:5432/worker_e_t1`
(alembic upgrade `0001 -> 0014` on the throwaway DB; app DB dialect confirmed
`postgresql`; `advisory_cache` starts at 0 rows). DB **dropped at the end**
(verified: `pg_database` count for `worker_e_t1` = 0 afterwards).

Rendered Postgres statement (compile evidence, executed live below):

```sql
INSERT INTO advisory_cache (id, advisory_id, ecosystem, package, version, payload, fetched_at, created_at)
VALUES (%(id)s::VARCHAR, %(advisory_id)s::VARCHAR, %(ecosystem)s::VARCHAR, %(package)s::VARCHAR,
        %(version)s::VARCHAR, %(payload)s::JSON, %(fetched_at)s, %(created_at)s)
ON CONFLICT ON CONSTRAINT uq_advisory_cache_entry
DO UPDATE SET payload = %(param_1)s::JSON, fetched_at = %(param_2)s
```

| Hammer | Result |
|---|---|
| **Hammer 1 — exact test hammer** (`test_t1_concurrent_upserts_never_raise_integrity_error` shape): 25 rounds, 2 threads, `threading.Barrier`, fresh advisory id per round, `_upsert_advisory_cache` on the app's session factory | **0 errors, exactly 25 rows** — PASS |
| **Hammer 2 — same-key contention** (extra, not in the test file): 4 threads × 20 rounds, all upserting the SAME advisory id (`GHSA-T1-SAMEKEY`), exercising the insert-then-update race | **0 errors, exactly 1 row for that key, 26 rows total** — PASS |

This closes the owed item from the residuals report ("Postgres leg
compile-verified only — live Postgres qualification of the upsert is owed"):
the `ON CONFLICT … uq_advisory_cache_entry` path is now **verified live
against real PostgreSQL 16** in this VM. Mac-side re-qualification of the
same hammer is still owed as part of the Mac acceptance pass (see §9).

## 5. LIVE negatives (all rejected, 0 rows stored)

| Case | DSN (as sent) | Result |
|---|---|---|
| Unlisted public | `postgresql://user:pass@8.8.8.8:5432/db?sslmode=require` | `422`, `…8.8.8.8:5432 is not in the approved destination allowlist`, 0 rows, **1 deny row** |
| Duplicate-host keyword | `host=127.0.0.1 host=10.0.0.5 dbname=db` | `422`, `…duplicate 'host' keywords; libpq lets the last one win, so the effective destination is ambiguous…`, 0 rows, **1 deny row** |
| hostaddr override | `host=127.0.0.1 hostaddr=10.0.0.5 dbname=db` | `422`, effective destination `10.0.0.5:5432 … not in the approved destination allowlist`, 0 rows, **1 deny row** |
| URL `?host=` override | `postgresql://u:p@127.0.0.1:5432/db?host=10.0.0.5` | `422`, `PostgreSQL connection string must not use the 'host' option`, 0 rows, **0 deny rows** — see observation §6 |

## 6. Observations (not failures) and environment incidents

1. **URL `?host=` override writes no denial audit row (audit-only gap).**
   `create_data_source` (`service.py:140`) runs the forbidden-keyword syntax
   gate `adapters.validate_postgres_dsn` BEFORE the allowlist check
   (`service.py:147`) that writes the denial row (`service.py:149`). A DSN
   rejected at the syntax gate (`?host=`, `?service=`, `service=`,
   `servicefile=`, …) is still refused with `422` and `0` rows stored and no
   connection is attempted — the security outcome is correct — but the
   attempt leaves **no `pg_destination_audit` deny row**, so it is invisible
   in the audit trail. By contrast the duplicate-host rejection happens
   inside the allowlist path and DOES write a deny row. No production code
   was changed; routing this to the coordinator as a possible audit-completeness
   fix (write the deny row for syntax-gate rejections too, or document that
   the syntax gate is intentionally unaudited).
2. **Test-after-revoke returns HTTP 200 with body `status: "failed"`.**
   Not a defect — by design, matching the existing test
   `test_allowlist_create_test_sync_refuse_after_revoke`. My first harness
   run asserted HTTP 422 for this call and failed on that assertion alone;
   the corrected expectation (200 + failed + allowlist reason) passes.
   Recorded here so a future reader does not re-flag it.
3. **Combined pytest run hit a shared-TMPDIR collision (environment, not code).**
   First combined run of the four files (12:05 IST):
   `70 passed, 11 errors` — the 11 errors were all in
   `test_pg_destination_allowlist.py` (its last 11 tests) with
   `FileNotFoundError: '/var/tmp/qual-suite/pytest-of-root/pytest-0'` raised
   in pytest's `find_prefixed` while creating a per-test tmp dir. Root cause:
   the round-2 completion track was running pytest concurrently with the
   SAME `TMPDIR=/var/tmp/qual-suite`; a concurrent session's numbered-dir
   startup cleanup (`cleanup_numbered_dir`, keep=3) deleted this session's
   basetemp (`pytest-0`) mid-run. The other three files in that same run
   passed in full (lab 19 + D9 18 + residuals 14 = 51, plus 19 allowlist =
   70). No code defect is indicated: the same 11 tests passed in the
   builder's run and the fix-round coordinator's re-run (30/30 reported).
   Consequence: the allowlist file is re-run **solo, only after all other
   pytest sessions sharing the TMPDIR have exited** (§7) — starting another
   session while theirs run would risk deleting THEIR basetemp dirs too.
4. **Tree was mid-edit once during this work.** At ~12:09–12:10 IST a
   standalone script run failed with
   `ImportError: cannot import name 'restore_invalidated_edges' from
   'backend.app.relationships'` because the parallel fix round was rewriting
   `relationships.py`/`service.py` at that moment (the function exists at
   `relationships.py:502` once the write finished). Re-running after the
   files stabilized (~90 s later) succeeded. No action needed; recorded so
   the transient failure is not mistaken for a tree defect.
5. **T1 script lesson (harness, not product):** `create_app` runs
   `migrate_database` only inside the lifespan handler, i.e. only when a
   `TestClient` context is entered. The first version of the T1 script
   called `create_app` without entering a client and hit
   `UndefinedTable: advisory_cache` on an empty DB. Fixed in the harness;
   the product behaves as designed.
6. **DEFECT FOUND LIVE — migration 0015 broke every SQLite-backed test, then
   fixed by the parallel fix round during this run (no production code
   changed by this worker).** At ~12:20 IST the fix round landed
   `0015_incidents_merged.py` (Mac `0008_incidents` reconciliation). Its
   `upgrade()` "dev-full" branch (`0015:300`) calls `_add_column_if_missing`
   for `event_id` with an **unnamed** FK (`sa.ForeignKey("telemetry_events.id")`,
   `0015:334` pre-fix); the SQLite path (`0015:184`) uses
   `op.batch_alter_table("incidents", recreate="always")`, and batch table
   recreation requires named constraints, so every fresh-SQLite app start
   failed at fixture setup with:
   `ValueError: Constraint must have a name` (alembic `operations/batch.py:710`,
   via `0015:184` ← `0015:300` in `upgrade`); one captured tail also showed
   the chained `NotImplementedError: No support for ALTER of constraints in
   SQLite dialect`. Observed impact on the allowlist file: **17 passed,
   13 errors** (all 13 = this setup error; the 17 unit tests not needing the
   `workspace` fixture passed). The defect is **SQLite-only**: the same
   migration upgrades cleanly on real Postgres — verified live by this
   worker on throwaway DB `worker_e_0015` (alembic `0014 -> 0015`, head
   `0015`, `incidents` gains all 14 merged columns incl. `event_id`; DB
   dropped afterwards). The fix round edited `0015` at 06:52:17 UTC
   (~12:22 IST, mtime-confirmed): the `event_id` FK is now named
   `fk_incidents_event_id` (`0015:169,335`). After that edit the allowlist
   file passes **30/30** solo and the other three files **51/51** (§7).
   Coordinator note: the pre-fix 0015 would have failed the entire
   SQLite test path for any track that ran between ~12:20 and ~12:22 IST;
   any results recorded in that window should be re-checked against the
   fixed file. The narrow-table and downgrade paths of 0015 were NOT
   exercised by this worker (out of scope for the Postgres track).

## 7. Test-file pass counts (current dev/, single TMPDIR arrangement)

Environment for all runs: `cd dev/`, `TMPDIR=/var/tmp/qual-suite`
(`chmod 0755`), `PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages`,
`python3 -m pytest … -p no:cacheprovider`.

The tree moved under these runs (head 0014 → 0015, §6.6), so counts are
reported per tree state. **Final state (head 0015, fixed 0015): all four
files green, 81/81 across the solo runs below.**

| File | Result |
|---|---|
| `backend/tests/test_pg_destination_allowlist.py` (30 tests) | **30 passed** — solo re-run ~12:24 IST on head 0015 (fixed 0015), `30 passed in 23.23s`. Earlier on the broken pre-fix 0015: 17 passed / 13 errors (all 0015 setup errors, §6 item 6). Earlier still, on head 0014: 19 passed + 11 setup errors from the TMPDIR collision (§6 item 3). |
| `backend/tests/test_postgres_lab.py` (19 tests) | **19 passed** — in the 51/51 combined re-run ~12:23 IST on head 0015 (fixed 0015). Also 19 passed in the head-0014 combined run. |
| `backend/tests/test_data_collection_gate_d9_network_dsn.py` (18 tests) | **18 passed** — same 51/51 re-run on head 0015; also 18 passed on head 0014. |
| `backend/tests/test_residuals_o2_o4_t1_t2.py` (14 tests, incl. the SQLite T1 hammer + Postgres compile check) | **14 passed** — same 51/51 re-run on head 0015 (`51 passed in 74.05s` for the three files together); also 14 passed on head 0014. Two T1 tests additionally re-checked solo on head 0015: 2 passed. |
| Combined run, head 0014 (~12:05 IST) | **70 passed, 11 errors** (all 11 errors = the TMPDIR collision, §6 item 3) |
| Combined re-run of the three files, head 0015 (~12:23 IST) | **51 passed, 0 errors** |

## 8. Docker — explicitly unqualified here

- `docker`: **command not found** in this VM (`which docker`, `docker --version`,
  `docker ps` all fail). No Docker-dependent qualification was attempted.
- Docker-dependent functionality (Docker container lifecycle, Docker image
  execution via `image_runtime.execute`, Docker discovery) is **explicitly
  unqualified in this VM**. Mac-side acceptance procedures are in
  `dev/HANDOVER.md` §8.5 (live OSV re-scan, live Postgres + Docker discovery,
  Docker image execution, `.cjs` browser qualification, VoiceOver, axe-core,
  full suites on the Mac, three demo inventories + 2.0 dashboard run).
  Nothing in this report is Docker evidence and nothing here should be read
  as such.

## 9. Still open / needing Mac-side qualification

- **Allowlist file solo re-run** — DONE: 30/30 on head 0015 (§7).
- **Mac-side live qualification (owed, not done here):** live localhost
  discovery + allowlist flows against the Mac cluster; live T1 hammer against
  the Mac's Postgres; live OSV re-scan; live Docker discovery + image
  execution (HANDOVER §8.5); `.cjs` browser qualification; full suites on
  the Mac. Note the standing env caution from the allowlist report §5, now
  with a determined cause (§1): verify Postgres auth immediately before any
  Mac-side run, and re-set the lab password if it stops authenticating —
  the `postgres` role password is shared mutable state that concurrent
  harnesses re-set to their own constants.
- **Observation §6 item 1** (no deny row for forbidden-keyword syntax-gate
  rejections) — coordinator decision owed: fix the audit gap or document it
  as intentional.
- **Migration 0015** (§6 item 6): the SQLite breakage found live here is
  fixed in the current tree (named FK) and the file passes 30/30; the
  narrow-table transform and downgrade paths of 0015 were NOT exercised by
  this worker — they belong to the migration track's own evidence.
- **Postgres role password:** the throwaway lab password set on the local
  `postgres` role during this work remains set (re-set once more at the end
  of this work after the §1 flake, auth re-verified good); it is lab-only
  and was never a real credential. No cluster databases were disturbed; the
  only DBs created (`worker_e_t1`, `worker_e_0015`) were dropped (final
  check: 0 remaining).

## Appendix — evidence pointers

- This file: `dev/acceptance/consolidated-fix-round/worker-e-postgres-live.md`
- Live harnesses (ephemeral, `/tmp`): `/tmp/worker_e_live.py`,
  `/tmp/worker_e_live_results.json` (15/15 checks with full bodies),
  `/tmp/worker_e_t1.py`, `/tmp/worker_e_t1_results.json` (rendered Postgres
  statement + hammer outcomes).
- Context read: `dev/acceptance/allowlist-implementation.md` (§2, §3, §5),
  `dev/acceptance/residuals-o2-o4-t1-t2-report.md` (T1),
  `dev/backend/tests/test_pg_destination_allowlist.py`,
  `dev/backend/tests/test_postgres_lab.py`.
