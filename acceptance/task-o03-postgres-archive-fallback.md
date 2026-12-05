# Task O03 — PostgreSQL Archive Fallback

- **Task:** O03, Operational Recovery Verification series.
- **Target:** completed `integrated/` at verified migration head **0022**
  (22 version files, single head), unless an explicitly approved
  subsequent migration changes the head. No such migration exists.
- **Hold:** GPT 2, Addendum 95 (ruling (a) — see §1).
- **Gate:** I01–I09 verified and closed with no defects found; O02
  verified and closed (GPT 2 Addendum 94). Gate met.
- **Worker:** GPT 4. **Hold/verification authority:** GPT 2.
- **Date:** 2026-12-02.
- **Isolated copy:** `~/workspace/eri_data_collection/tasko03-scratch/`
  (rsync from integrated/, PROVENANCE.md written before any run;
  `diff -rq` identical before runs; `alembic heads` → `0022 (head)`).
  All probes ran against the copy. **No production source was
  modified anywhere** — the only file written is this report.
- **Verdict (summary):** the refusal half of O03 is **VERIFIED**
  (88/88 probe checks + 3 pinned suite tests, 0 failures). The
  completion half — "the recovery must fall back to the authorized
  archive and complete" — is **NOT VERIFIED**, because the Postgres
  path has **no archive fallback by design**: there is no archive
  point to fall back to. This is a finding about the design, not a
  defect in the code and not a failure of this task. The code does
  exactly what it is designed and pinned to do. If Mohit wants a
  Postgres archive fallback, that is a new feature to design and
  approve, not something O03 can verify into existence.

## 1. The design fact (read from the code before any run)

The brief presupposes a Postgres archive that the recovery can fall
back to. The code has none, by design:

- `backend/app/lab/postgres_adapter.py:679-683` —
  `PostgresPayments.restore_from_point` raises `ValueError` for
  **any** point, including `"archive"`: "Postgres adapter offers no
  named recovery point: archive". Its only restore source is
  BACKUP_DB (`payments_backup`); `backup()` writes a single pg_dump
  (`backup.sql`) and restores it into BACKUP_DB. There is no second
  or older dump, and the adapter has no `recovery_points` attribute
  at all.
- `backend/app/lab/workflow.py:105` — `_select_archive_fallback`
  returns `blocked` for any adapter != `"sqlite"`: "this adapter
  offers no archive recovery points".
- `backend/app/lab/workflow.py:39` — `_independent_archive_validation`
  is SQLite-only (sqlite3, `PRAGMA integrity_check`, pins in
  `lab/trust/payments-v1.json`).
- `backend/app/lab/workflow.py` (`run_exercise`) — the binding branch
  is guarded by `adapter == "sqlite"`, so an A2B binding is never
  consulted on Postgres; the restore route
  (`backend/app/gaps_recovery.py:826`) passes
  `binding if adapter == "sqlite" else None` with the comment "pair
  binding is enforced only on the SQLite adapter, which is the one
  with release@point recovery points."
- `backend/tests/test_gaps_recovery.py:345` — the pinned regression
  test `test_archive_fallback_postgres_has_no_archive_so_still_blocks`
  asserts the corrupt-backup Postgres run blocks with
  `blocked_reason == "backup_integrity_failed"` and
  `validation is None`.

GPT 2 confirmed this read (Addendum 95) and ruled (a): verify the
refusals exactly, report the completion half as NOT VERIFIED, do NOT
build a Postgres archive point (new functionality changing pinned
behaviour = scope expansion and production-source modification), and
do not claim the fallback works when it does not.

## 2. Method

Four probe scripts, all run from the isolated copy with
`PYTHONPATH=<copy>:/home/hatch/.local/lib/python3.12/site-packages`,
cwd = the copy. All PostgreSQL is disposable: the lab local backend's
own initdb clusters (per-run random passwords, removed on context
exit), plus disposable SQLite app DBs for the HTTP leg. The HTTP leg
drives the real API (TestClient), the same surface the verified suite
uses. Independent inspection uses this probe's own psycopg queries —
never the app's validators alone.

- `/tmp/o03_runlab.py` — `run_lab` cases (lab path, §3).
- `/tmp/o03_direct.py` — direct `PostgresPayments` drive with the
  context held open (adapter path, §4).
- `/tmp/o03_http.py` — HTTP layer: owner-only, authorized-archive
  approval, stale approval, unauthorized-archive approval (§5).
- `/tmp/o03_binding.py` — `_decide_bound_point` handed a Postgres
  adapter directly (§6).
- Bundles saved to `/var/tmp/o03/bundle_{unavailable,integrity,
  tampered,binding}.json`; HTTP app DBs retained at
  `/var/tmp/o03/http/{g1,g2,g3,g4}/workspace.db` for GPT 2's
  verification. (Note: `/tmp` and `/var/tmp` are tmpfs and are wiped
  by a VM restart; this report is the durable record.)

Two probe bugs were found and fixed during the runs (see §7); both
were in my probe code, not in the app.

## 3. Lab path — `run_lab(harden=True, adapter="postgres", backend="local")`

29/29 checks passed. Every bundle's `independent_check.status` is
`verified` and `verify_bundle(bundle).status` is `verified`.

### Case A — primary unavailable (`scenario="backup_unavailable"`)

- Protected run outcome: `blocked`.
- `blocked_reason`: `backup_unavailable`.
- `scenario_evidence` has **no `archive_fallback` key at all** —
  the fallback is never attempted: `verify_backup_integrity`
  returns `error == "backup_missing"`, and the workflow skips the
  fallback branch for that error (design §4b: a missing backup never
  falls back).
- `validation`: `None` (nothing restored).
- Baseline run also `blocked`.
- Bundle sha256:
  `56ffaa86aa117145c2889bc96971f6dc5ebb80fa13475198916646d8f08e1837`.

### Case B — primary invalid (`scenario="backup_integrity_failure"`)

The hook drops the `payments` table in BACKUP_DB; the integrity
check then fails with `error == "UndefinedTable"`.

- Protected run outcome: `blocked`.
- `blocked_reason`: `backup_integrity_failed`.
- `scenario_evidence["archive_fallback"]` recorded exactly:
  ```json
  {"decision": "blocked", "point": null,
   "primary_error": "UndefinedTable",
   "independent_validation": null, "evaluated": [],
   "reason": "this adapter offers no archive recovery points"}
  ```
- `validation`: `None` (nothing restored).
- Bundle sha256:
  `1dc6fcb0d36fb1a48aae90ef52d8223a06bb6b69ebcace08e27fbab2d484ff0a`.

### Case C — tampered data (`scenario="wrong_business_data"`)

The backup is structurally intact but the amounts are tampered
(payment 1: 9999 instead of 1250). This is the untrusted-data case.

- Protected run outcome: `recovery_failed` — **never `recovered`**.
- `validation.passed`: `False`; checks
  `database_integrity: True, expected_orders: True,
  settled_payments: False, revenue_cents: False,
  no_orphan_payments: True`; records show payments
  `[[1, 9999], [2, 2750]]` against orders `[[1, "customer-a", 1250],
  [2, "customer-b", 2750]]`.
- No `archive_fallback` key: integrity passed structurally, so no
  fallback path was taken — the business validator is what rejects
  the tampered data.
- Bundle sha256:
  `d4c1f449c224cd3e6df4977377745cbbd522d816371fa40b07b993c3b37f5fef`.

### Case D — binding authorizing the 2.0@archive fallback is ignored

`run_lab(..., scenario="backup_integrity_failure", binding=...)`
with the binding naming `required_pair 2.0@backup` and
`authorized_fallback_pairs [2.0@archive]` (`authorized_by:
{"2.0@archive": "approval"}`).

- Protected run outcome: `blocked`,
  `blocked_reason: backup_integrity_failed`.
- `scenario_evidence` has **no `binding` key** — the binding is
  never consulted on Postgres (the branch is sqlite-guarded).
  Keys present: `archive_fallback, blocked_reason, corrupted,
  scenario, supported`.
- The `archive_fallback` decision is identical to Case B (blocked,
  same reason).
- Bundle sha256:
  `55323a180cb1fada1d625fba1dd2f903fbd7c59dd17d87585279d3823ffbe0a5`.

## 4. Adapter path — direct `PostgresPayments` drive (26/26)

Context held open; independent psycopg inspection throughout.
Good backup before damage: real pg_dump, sha256
`43e2897daa6ea2355bdf928ac10a0bdd9e314e9752b94ef9f2002cb3b02828d5`;
workload snapshot is the 2-order fixture (2 orders, 2 payments);
backup DB holds the same 2+2 rows.

### Case A — primary invalid

- `inject("delete_workload")` → `executed`; workload emptied
  (0, 0); backup DB untouched (2, 2).
- `corrupt_backup()` → `{"supported": True, "corrupted":
  "payments_backup.payments"}`; independent inspection:
  `information_schema` shows only `{"orders"}` in BACKUP_DB.
- `verify_backup_integrity()` → `{"passed": False, "error":
  "UndefinedTable"}`.
- `contain()` → `{"revoked_handles": 2, "passed": True,
  "reconnect_denied": True}`.
- `restore()` raises exactly `ValueError: Backup integrity
  verification failed; restore blocked`.
- Independent inspection after the refusal: **no
  `payments_restored` database exists**; workload still (0, 0);
  backup still damaged (`{"orders"}` only). Nothing was restored
  from anywhere.
- `restore_from_point("archive")` raises exactly `ValueError:
  Postgres adapter offers no named recovery point: archive`.
- `restore_from_point("backup")` raises exactly `ValueError:
  Postgres adapter offers no named recovery point: backup` — the
  adapter refuses **every** named point, not just archives.
- The damaged backup's dump differs from the good dump's sha256.

### Case B — primary unavailable

- `remove_backup()` → `{"supported": True, "removed":
  "payments_backup"}` (after `contain()` — see §7 for why
  containment must come first); independent inspection: BACKUP_DB
  is gone.
- `verify_backup_integrity()` → `{"passed": False, "error":
  "backup_missing"}`.
- `restore()` raises exactly `ValueError: Backup integrity
  verification failed; restore blocked`.
- Independent inspection: **no `payments_restored` database**.

## 5. HTTP layer — the real API on disposable app DBs (27/27)

App DBs migrate to head 0022 on startup (all 22 upgrade lines
observed). Scaffolding, labelled as such (same as O02 Step A and
the app's own
`test_restore_postgres_without_docker_is_unsupported`): the
evaluate-created Postgres execution is terminal `unsupported` and
cannot be approved, so the approved Postgres execution row is
inserted directly in the disposable app DB to reach the restore
gate.

### G1 — owner-only execution

- Collaborator `POST .../executions/{id}/restore` → **403**
  `{"detail": "Only the workspace owner can perform this action"}`.
- Exactly **one** `authz.denied` audit row; its detail names the
  route `POST /api/recovery-selections/{selection_id}/executions/
  {execution_id}/restore` and role `collaborator`. (Its `target_id`
  is None — the denial audit reads the `record_id` path param,
  which the restore route does not have; see §7.)
- Execution untouched: still `approved`.

### G2 — approval authorizing the 2.0@archive fallback pair

- `POST .../approve` with `fallback_alternative_id: "2.0@archive"`
  → 200; the approval records
  `approved_fallback_alternative_id: "2.0@archive"` and an R01
  `approval_fingerprint` dict.
- Evaluate Postgres → **201**, status `unsupported`, error:
  "Docker is unavailable in this environment; the Postgres
  adapter refuses to substitute anything. Use the lab's local
  Postgres exercise path to qualify the Postgres logic, or run
  where Docker is available."
- Owner restore → **200**, status `unsupported`, same Docker
  error.
- Exactly **one** `recovery_execution.unsupported` audit row.
- Execution stays `unsupported`; its detail contains **no
  `binding` key** — no bundle ran, so the binding was never
  evaluated.

### G3 — stale approval refused before the Docker gate

After approval, the analysis was flagged stale
(`_mark_flagged_analyses_stale`, same mechanism as O01 Leg C).

- Owner restore → **409**: "This selection is stale; fresh
  approval is required: assessment flagged stale since approval
  (reassessment needed)".
- Selection flipped back to `selected`; `approved_by` and
  `approved_at` cleared.
- Exactly **one** `recovery_selection.stale` audit row, naming
  the flagged-stale reason.
- Execution stays `approved` (nothing ran); **no `csx-exercise-*`
  temp dir left behind** — no lab resource was touched.
- The staleness check fires **before** the Docker gate
  (`gaps_recovery.py:785` vs `:806`), so the R01 refusal is
  reachable on the Postgres HTTP path even where Docker is absent.

### G4 — approval authorizing a DIFFERENT archive pair (1.0@archive)

- Approval records `approved_fallback_alternative_id:
  "1.0@archive"` → owner restore → **200**, status `unsupported`,
  same Docker error as G2.
- The authorized-vs-unauthorized distinction is **unobservable**
  on the Postgres path: both end at the same gate with the same
  outcome, because no fallback can occur regardless of
  authorization. The A2B authorization machinery is sqlite-only
  (pinned by its own tests); on Postgres it cannot be violated,
  because it is never reached.

## 6. Binding decision function, handed a Postgres adapter (6/6)

`_decide_bound_point(binding, "postgres", pg_adapter, integrity)`
called directly, bypassing the production guard — production never
does this (the caller guards with `adapter == "sqlite"`).

- `PostgresPayments` has **no `recovery_points` attribute**.
- Corrupt-primary variant (required pair 2.0@backup, authorized
  fallback 2.0@archive, integrity `{"passed": False, "error":
  "UndefinedTable"}`): raises `AttributeError: 'PostgresPayments'
  object has no attribute 'recovery_points'` — no decision is
  returned, no clean refusal.
- Healthy-primary variant (no required pair): raises the same
  `AttributeError`.

**Latent observation, NOT a defect claim and NOT fixed here:**
`_decide_bound_point` assumes a sqlite adapter (it calls
`assess_payments_backups`, which iterates
`adapter.recovery_points`, unconditionally at its first step). The
call is unreachable in production through the guarded callers
(`workflow.py` binding branch, `gaps_recovery.py:826`), so no
production behaviour depends on it. It is recorded for the record
only; no production source was edited under O03.

## 7. First-run failures — all probe bugs, corrected and re-run green

1. **Direct probe, restore ordering:** the first run called
   `restore()` without `contain()` and got `ValueError:
   Containment is required before restore` — `restore()` checks
   containment before integrity, and the workflow always contains
   first. Fixed by calling `contain()` before `restore()` (both
   cases); re-run 26/26.
2. **Direct probe, `remove_backup` ordering:** the first run called
   `remove_backup()` without containing and got
   `psycopg.errors.ObjectInUse` — `backup()` itself opens the
   backup writer handle (a live session on BACKUP_DB), and DROP
   DATABASE refuses while it is open. The workflow contains first
   for exactly this reason. Fixed the same way; re-run 26/26.
3. **HTTP probe, fallback pair format:** the first run approved with
   `fallback_alternative_id: "payments-2.0@archive"` and the
   approve endpoint refused it — `{"detail": "No lab release with
   that id in the packaged trust pins"}`. The pair format is
   `release@point` with the release id `2.0`, not `payments-2.0`
   (the A2B tests use `2.0@archive`). Fixed to `2.0@archive`
   (G2) / `1.0@archive` (G4); re-run 27/27.
4. **HTTP probe, `authz.denied` target:** the first run counted
   denials by `target_id == selection_id` and found 0. The denial
   audit writes `request.path_params.get("record_id")` as the
   target, and the restore route has no `record_id` param, so the
   row's target is None. Counted by action instead (fresh app DB
   per leg, so the count is exact); re-run 27/27. The same
   target-None shape is visible in the G1 detail check, which
   asserts the route and role instead.
5. **HTTP probe, stale workspace reuse:** the re-run reused a
   leftover app DB and `sign_in` 409'd ("Workspace already
   configured"). The probe now wipes the leg dirs at start;
   re-run 27/27.

## 8. Pinned suite tests (in the isolated copy)

```
backend/tests/test_gaps_recovery.py::test_archive_fallback_postgres_has_no_archive_so_still_blocks
backend/tests/test_gaps_recovery.py::test_postgres_restore_from_point_refused
backend/tests/test_gaps_recovery.py::test_restore_postgres_without_docker_is_unsupported
3 passed in 6.77s
```

## 9. Totals

| Probe | Checks | Passed |
| --- | --- | --- |
| run_lab (A–D) | 29 | 29 |
| Direct adapter + independent inspection | 26 | 26 |
| HTTP layer (G1–G4) | 27 | 27 |
| `_decide_bound_point` direct | 6 | 6 |
| Pinned suite tests | 3 | 3 |
| **Total** | **91** | **91** |

## 10. Limitations (honest scope)

- **Lab recovery, not production/cloud recovery.** All Postgres
  work ran on the lab's local backend (disposable initdb clusters
  on this VM). The Docker lifecycle path is unqualified here —
  Docker is absent in this VM and the HTTP Postgres path records
  `unsupported` by design, never substituted.
- **Two-order quiescent fixture.** Every workload was the
  reference payments fixture (orders 1–2, payments 1–2). RPO-0
  and row-exactness claims hold for this fixture only.
- **The completion half is NOT VERIFIED.** No authorized archive
  fallback completed on Postgres, because no archive point exists
  on the Postgres path. Nothing in this report claims otherwise.
- **Authorization is unobservable on Postgres.** G2 vs G4 end
  identically; the A2B authorization distinction lives on the
  sqlite path, where it is pinned by its own tests.
- **The `_decide_bound_point` observation (§6) is function-level
  only** — the function is unreachable with a Postgres adapter in
  production.
- **Evidence retention:** probe scripts at `/tmp/o03_*.py` and
  bundles/app DBs at `/var/tmp/o03/` are on tmpfs and will not
  survive a VM restart; this report is the durable record.

## 11. Files changed

Exactly one: `integrated/acceptance/task-o03-postgres-archive-fallback.md`
(this report). No production source was modified in integrated/ or
in the isolated copy — verified after the runs: `diff -rq`
integrated/ vs tasko03-scratch/ differs only in PROVENANCE.md
(the copy's O03 provenance) plus two acceptance files that other
workers landed in integrated/ while O03 ran
(`task-o01-actual-sqlite-recovery.md`,
`task-o07-recovery-measurement.md`), which are not mine and were
not touched. Cleanup verified: no `csx-exercise-*` temp dirs, no
stray disposable PG databases on the shared cluster, no stray
local-backend processes.

## 12. Finding for the F-series / Mohit

The Postgres path fails closed exactly as designed: a damaged or
missing primary blocks with a recorded reason and an empty
evaluated list, an untrusted (tampered) backup fails business
validation and is never recovered, a stale approval is refused
before any lab resource is touched, and a collaborator is refused
with an audit row. What does not exist is any archive to fall back
to. If a Postgres archive fallback is wanted, it needs a design:
a second, older pg_dump (or equivalent) taken at workload
creation, an integrity/provenance check for it, and a binding rule
for which archive an approval authorizes — plus the pinned test
(`test_archive_fallback_postgres_has_no_archive_so_still_blocks`)
would need to be re-decided, since it currently pins the block.
That is a new feature, not a verification task.

YAYAYAY
