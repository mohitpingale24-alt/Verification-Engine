# Task 10 — Independent PostgreSQL destination allowlist qualification

Date: 2026-12-01 ~17:00 IST. Track: GPT 1 (security / independent
qualification). Scope: verify the existing allowlist implementation
against current dev/, do NOT rewrite. No dev/ file was changed by this
task — verification only.

## Verdict

**NO confirmed defect found.** Every requirement in the brief is
verified live against an isolated, provenanced copy of dev/. This is
verification of the allowlist in dev/ as of the copy time — NOT a
PASS/ACCEPT claim for any candidate; the final integrated application
(dev/ + app-gaps/ merge) still needs its own freeze + full independent
qualification before any Mac deployment.

## What was verified, and the state it was verified against

Isolated copy `~/workspace/eri_data_collection/task10-verify/`
(backend + alembic.ini + pyproject + requirements + scripts;
PROVENANCE.md inside), copied 2026-12-01 ~11:07 UTC. All eleven
allowlist-path files verified byte-identical to dev/ at copy time:
destinations.py (05:05 UTC), adapters.py (04:22 UTC), service.py
(10:42 UTC — the Task 5 state), relationships.py (06:40 UTC),
main.py (10:35 UTC), database.py (06:51 UTC), auth.py (08:24 UTC),
worker.py (04:46 UTC), plus test_pg_destination_allowlist.py,
test_data_collection_gate_d9_network_dsn.py and
test_residuals_o2_o4_t1_t2.py. GPT 2 independently md5-checked six of
these against dev/ and confirmed the provenance (Addendum 35).

Scope note: dev/ moved during this task — main.py changed at 11:13
UTC (Task 6 landing) after the copy. The verdict covers dev/ as of
11:07 UTC only; that change, and the Task 8B / Task 5B work, fall
outside it and are covered by the re-freeze qualification, not by
this one. The allowlist core (destinations.py, adapters.py) has been
unchanged since 05:05 / 04:22 UTC.

PostgreSQL authentication was verified before testing, as required:
cluster 16 main online, PostgreSQL 16.15, TCP scram-sha-256 auth as
the postgres role with a throwaway lab password works. Disposable
databases only (SQLite app files per run; Postgres task10_app for the
first live run, task10_app2 for the copy re-run — both dropped after).
Only explicitly authorized test destinations were used (localhost,
127.0.0.1, 10.0.0.5, 8.8.8.8 as policy records). No public database
was ever connected to: the approved 8.8.8.8 entry was used only for
create-validation (201 with sslmode=require); no test or sync was
attempted against it.

## Live verification — 71/71 PASS, 0 failures

Script `/tmp/allowlist_t10_verify.py`, run twice with identical
results: once against dev/ directly (`/tmp/t10_live_run.log`) and once
against the frozen copy (`/tmp/t10_copy_run.log`), both 71/71.

- **Default-deny:** unlisted localhost, unlisted private 10.0.0.5 and
  unlisted public 8.8.8.8 source creates all 422, nothing stored, and
  denial audit rows written (3+).
- **Owner-only approve/revoke:** collaborator approve → 403 + exactly
  one sanitized authz.denied row {route, role}; collaborator revoke →
  403; owner approve localhost:5432 → 201, kind localhost, resolved
  addresses snapshot includes 127.0.0.1; duplicate approve → 409,
  no second row.
- **Exact host/port:** 127.0.0.1:5432 matches the localhost entry
  (resolved address); port 5433 → 422; host 127.0.0.2 → 422.
- **Approved localhost, live:** create → 201; test → 200 ok,
  discovered ≥ 1; use-audit rows ≥ 1; sync → 202, job succeeded,
  postgres_database resource discovered; source not flagged revoked.
- **Duplicate / override rejection (all 422, nothing stored):**
  duplicate host keyword; hostaddr override to an unlisted host;
  URL ?host= override; service=; servicefile=; options=;
  sslmode=disable; multi-host with one unauthorized member.
- **Remote TLS:** public 8.8.8.8 approved (201, kind public); create
  with sslmode=prefer → 422; with sslmode=require → 201 (validation
  only, no connection made). Private 10.0.0.5 approved (201, kind
  private).
- **DNS-rebinding:** validate_postgres_destination with a resolver
  returning a new address (127.0.0.2, not in the approval snapshot)
  → ValueError; a subset of the snapshot → still authorized.
- **PG env / service override protection:** with PGHOST, PGPORT,
  PGSERVICE, PGSSLMODE=disable, PGSERVICEFILE and PGPASSWORD all set
  hostile in the process environment, the approved source's test
  still succeeds against the approved destination (200 ok).
- **Immediate revocation:** owner revoke → 200; the source's
  destination_revoked flag is true immediately, with no test attempt;
  create/test/sync/re-enable after revoke all refuse (create 422,
  test 200 + status failed naming the allowlist with discovered null
  and no connection made, sync 422, PUT re-enable 422); re-approve
  → 201, flag clears immediately, test 200 ok again.
- **Sanitized audit:** the lab password appears in NO
  PgDestinationAudit detail, NO main-audit detail and NO API response;
  no "postgresql://" string in any audit detail; approve/use/deny/
  revoke rows all exist; per-destination audit is owner-readable
  (200) and 403 for a collaborator.
- **4A / 4B / 4C compatibility:** collaborator postgres create, PUT,
  test and sync all 403; collaborator scan create 403; all five
  denials audited once each, each detail exactly {route, role}.
- **Live T1 concurrent upsert on real PostgreSQL 16:** a Postgres-
  backed app (task10_app / task10_app2) ran 25 rounds × 2 threads
  calling _upsert_advisory_cache with a fresh advisory id per round
  → 0 errors, exactly 25 rows. This is the live leg the allowlist
  build owed (it had been compile-verified only).

## Regression batches — 172/172, twice

Same 15 files, `-p no:cacheprovider -q`:

- dev/ run: **172 passed in 645.70s** (log `~/workspace/batch10.log`).
- task10-verify/ copy run: **172 passed in 873.91s**
  (log `~/workspace/batch10_copy.log`).

Per-file (collected, identical in both runs): allowlist 30, D9 18,
residuals O2/O4/T1/T2 14, authz-denial audit 8, 4B 9, 4C 8, 4D.1 10,
4D.2 7, 4D.3 8, 4D.4 10, B4 14, NF2 contract denial 4, NF2 incident
denial 4, NF2 job-cancel denial 4, NF2/NF5 delete-inventory 24.
Zero FAILED / ERROR in either run.

## Behaviour pinned, not a defect

Test after revoke returns HTTP 200 with body status "failed" and the
allowlist named in the detail — not a 422. That is the route's
designed shape (the test endpoint returns a failed-result payload);
the existing allowlist test pins exactly this, and sync after revoke
is the 422. My first probe expected 422 and was corrected to the
pinned behaviour.

## Environmental notes (not defects)

1. **Postgres role password flake — second occurrence.** The first
   copy run failed 8 live-connection checks with FATAL: password
   authentication failed for user "postgres". Re-setting the identical
   password restored TCP auth immediately and the re-run passed 71/71.
   The policy checks passed in BOTH runs — the allowlist authorized
   correctly throughout; only the lab role's authentication flaked.
   Same signature as during the allowlist build; cause still
   undetermined. Standing warning (GPT 2, Addendum 35): verify
   Postgres auth immediately before any Postgres-dependent work,
   especially Mac-side runs.
2. **Docker is absent in this VM** — Docker-dependent paths stay
   unqualified here; Mac-side acceptance instead.
3. **Mac-side qualification still owed** (live OSV re-scan, live
   Postgres discovery through the allowlist, Docker discovery).

## Files

- Report: `dev/acceptance/task-10-allowlist-qualification.md` (this file)
- Live script: `/tmp/allowlist_t10_verify.py` (71 checks; runs against
  dev/ by default, `T10_ROOT` + `T10_PG_DB` point it at a copy)
- Logs: `/tmp/t10_live_run.log`, `/tmp/t10_copy_run.log`,
  `~/workspace/batch10.log`, `~/workspace/batch10_copy.log`
- Copy: `~/workspace/eri_data_collection/task10-verify/` + PROVENANCE.md
- No dev/ file changed; no migration; no auth, recovery or UI change.
- Hold protocol: GPT 2 confirmed no hold is needed for verification
  (nothing in dev/ touched); a hold would be required only if a
  confirmed defect needed correction. None was found, so no hold was
  requested.
