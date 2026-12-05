# Final-gaps implementation — CloudSentinel-X (ERI)

**Status: NOT qualified. No PASS/ACCEPT is declared here.** This report
documents implementation in the isolated `app-gaps/` copy only. Final
qualification is a separate independent track after the merge + freeze
of the integrated candidate, and no candidate is accepted on the basis
of this report.

- **Work tree:** `~/workspace/eri_data_collection/app-gaps/` (isolated
  copy rsync'd from `dev/` 2026-12-01 ~12:37 IST; base recorded in
  `acceptance/BASE_MANIFEST.md`; `dev/` migration head at copy time
  was **0015**, not 0014 as the brief assumed).
- **Migration head in this copy:** **0019** (provisional revisions
  0016–0019 on top of 0015; finalised at merge time — see
  `acceptance/MERGE_MANIFEST.md`).
- **Coordinator:** final-gaps implementation coordinator (this chat).
  Workers A–D completed; archive fallback (item 2) completed by GPT 4
  under a hold; Task A2 (GPT 1) verification of item 1 is in flight
  under a hold at the time of writing (see § Blockers).
- **Nothing under `dev/`, `qual-r4/`, `qual-final/`, `qual-final2/`,
  `qual-final3/`, `replica/`, or the Mac was touched by this track.**
  The only `dev/` write this track makes is dropping a copy of this
  report as a NEW file at `dev/acceptance/final-gaps-implementation.md`.

## Verification summary (this copy)

| Check | Result |
|---|---|
| Backend full suite | **5740 passed, 12 skipped, 0 failed** (29:19; log `/home/hatch/tmp-gaps-full4-suite.log`; TMPDIR `/var/tmp/gaps-int-full4`, mode 0755). Run 4 is the valid result — see § Blockers for why runs 2–3 do not count. |
| Frontend suite (`node --test tests/*.test.mjs`) | **121 passed, 0 failed** (log `/home/hatch/tmp-gaps-frontend-node.log`) |
| Frontend typecheck + production build (`npm run build` = `tsc -b && vite build`) | Green (5.15 s; `dist/assets/index-CYT3YDPn.js` 497.37 kB). NOTE: there is no `test` script in `package.json` — the suite runs via `node --test`, not `npm test`. |
| Alembic | Single head `0019`; `alembic upgrade head` runs 0001→0019 cleanly on a fresh SQLite DB; `alembic check` → "No new upgrade operations detected". |
| qual-r4 (read-only check) | **273 checked, 0 missing, 0 mismatched, total_size 9077268** — intact at end, same as at copy time. (Untracked `__pycache__/*.pyc` EXTRA lines are cache artifacts, not manifest entries.) |
| axe-core (worker D) | **0 violations on all four runs** (overview-owner, data-sources-owner, incidents-owner, data-sources-collaborator, light theme) after fixing one pre-existing `heading-order` violation (empty `<h3>` → `<h2>` in `components.tsx`). Real VoiceOver, real mobile touch, dark-theme axe sweep, full 18-page sweep are Mac-side owed, never faked. |
| §8 isolated-copy smoke | **PENDING — blocked by the Task A2 hold** (see § Blockers). The driver is ready (`acceptance/e2e-smoke-driver.py`); the exact post-merge commands are in §8 below. |

## Item 1 — Actual recovery execution (worker A; Task A2 verification in flight)

**Built.** `backend/app/gaps_recovery.py` — `RecoveryExecution` model
(:88); routes Evaluate (:321), Approve (:383), Restore (:406), Cancel
(:509), Validate (:537), Export (:563); list/get executions (:298,
:311). Migration `0016_gaps_recovery_executions.py`. Durable execution
state, recovery progress (`_progress_writer` :155), independent
business validation (`_independent_validation` :269, recorded-business
validation :240), measured recovery duration and data-loss observations
(`bytes_lost` stays null with an explicit note — the lab measures rows,
not bytes). Execution is restricted to explicitly authorized,
supported environments (allowlisted/disposable lab resources only);
the Postgres path reports `unsupported` honestly where Docker is
absent — SQLite runs on a disposable copy, never substituted for
Postgres, never a mock. No live production or cloud recovery is
claimed anywhere.

UI: execution panel on the Recovery Selection page
(`frontend/src/RecoverySelection.tsx` — evaluate :120, action dispatch
:125–131, executions state :67); `RecoveryExecutionRow` in
`frontend/src/types.ts:234`.

**Tests:** `backend/tests/test_gaps_recovery.py` — 25 tests after GPT 4's
additions (18 worker-A tests + 7 GPT-4 tests; see item 2), all passing
in the run-4 full suite. **Task A2 (GPT 1) hold in force at the time of
writing:** GPT 1 is live-verifying worker A's SQLite execution and
adding two tests (interrupted recovery → recorded "failed" never
"succeeded"; second restore on the same execution → 409 with the first
result intact). Item-1 evidence here is worker A's implementation as
built PLUS GPT 1's verification/tests when they land.

## Item 2 — Archive fallback (GPT 4-owned; completed under a hold)

**Completed by GPT 4 in `app-gaps/` only (verified by the parent
2026-12-01 ~15:13 IST).** This track did not rebuild or re-do it;
worker A's skeleton stands as the base GPT 4 verified and completed.

- `backend/app/lab/workflow.py`: `_select_archive_fallback` (:105)
  returns a decision record (selected/blocked + evaluated pairs +
  reason), plus a new fail-closed `_independent_archive_validation`
  (:39) that re-reads the archive file and re-checks integrity,
  compatibility, recovery authority and mandatory security policies.
  The caller records the decision in `scenario_evidence` on BOTH
  success and block.
- `backend/tests/test_gaps_recovery.py`: 7 new tests (damaged archive
  ×3, policy-rejected, valid primary, 2 API tests) + updated
  no-eligible/control assertions — the no-eligible test now asserts
  the block decision IS recorded instead of asserting the key is
  absent (direct consequence of the user-ordered requirement).
- **GPT 4's results:** `test_gaps_recovery.py` 24 passed, 1 failed
  (Postgres no-archive test — pre-existing environmental failure, no
  postgres OS user in this VM, identical in its pre-edit baseline);
  combined recovery regression 397 passed, 1 failed (same test); 373
  passed across the other recovery files. `test_postgres_lab.py`
  16 failed / 3 passed, all `getpwnam` KeyError, pre-existing
  environmental. **No gate weakened; the checker still verifies every
  bundle.** (In run 4, with PostgreSQL restored in this VM, the full
  suite is 5740 passed / 0 failed, so the Postgres no-archive test
  now passes too.)
- **GPT 4's limitations (carried):** Postgres archive behaviour cannot
  be verified in this VM; lab `restore_authority` is the pair flag +
  manifest approval, the real authority gate stays the API owner-only
  approve/restore; no independent qualification verdict — merge + full
  qualification still owed at the end.
- `dev/` was NOT touched (dev `workflow.py` still Nov 30 20:11). The
  `.cjs` corrupt-profile browser test expectation was NOT modified.

## Item 3 — Job retry (worker B)

**Built.** `backend/app/gaps_retry.py` — `POST /api/jobs/{record_id}/retry`
(:323); `retry_job` (:248). Supported kinds only
(`SUPPORTED_KINDS` :99: collection, sbom_scan, analysis,
reassessment, hardening, requalification); max 3 retries per root,
retry-chain depth cap 3, dedupe returns the existing live retry with
200, queue 50-cap → 429, revalidation of permissions/configuration/
evidence freshness/resource limits/prerequisites at retry time
(`_revalidated_params` :159), late-publication guard
`retry_parent_cancelled` (:117) wired into `worker.py:168` and `:517`.
Permission is the job-cancel pattern: owner or the job's creator;
`requalification` is owner-only (`OWNER_ONLY_KINDS` :114).
**Never automatically retries destructive or non-idempotent
operations** — retry is an explicit, authorized, manual action only;
cancelled jobs → 409, non-failed jobs → 409, unsupported kinds → 409.
Migration `0018_gaps_job_retry.py`. `job_view` in `main.py` (~:130)
now includes `retried_from_job_id` / `retry_count` / `retry_depth`
(coordinator fix, `getattr`-safe).

UI: compact Retry button in `Assessments.tsx` JobTable only
(`frontend/src/Assessments.tsx` — `retryable()` :28, retrying state
:25). Deliberate deviation: cancelled jobs → 409, so Retry shows on
failed rows only — a button on cancelled rows would always 409 (a
dead button).

**Tests:** `backend/tests/test_gaps_retry.py` — **19 tests pass.**

## Item 4 — Monitoring and notifications (worker C)

**Built.** `backend/app/gaps_notify.py` — `Notification` model (:69),
`notify()` (:108, SAVEPOINT + dedupe), `notify_lab_outcome` (:150),
`record_live_env_tick_failure` (:177), routes (:208: list, read,
read-all). Migration `0017_gaps_notifications.py`. Notifications are
emitted from the real code paths that produce the events (worker,
scan completion, invalidation, revocation, live-env tick failure) —
**no fabricated alerts, no seeder.** Covered: failed jobs, completed
scans, stale collectors (evidence-monitor blocked path), unhealthy
live environments, newly detected vulnerabilities, invalidated
assessments, reassessment results, recovery failures, revoked
destinations.

UI: bell + server palette in `frontend/src/App.tsx` (bell state :97–98,
filter :98, Escape-to-close with focus return :113–115; palette state
:92–94). Unread status, filtering, links to the affected records.

**Tests:** `backend/tests/test_gaps_notify_search_exports.py` — 16
tests pass (shared file with items 5–6). Caveats: two new audit
actions introduced (`live_environment.storage_limit`,
`live_environment.tick_failed`) are flagged for qualification; the
stale-collector signal is the evidence-monitor blocked path.


## Item 5 — Complete global search (worker C; widened by the coordinator)

**Built.** `backend/app/gaps_search.py` — `SEARCH_TYPES` (:43),
`GET /api/search` (:182, via `register_search_routes` :180).
Bounded, paginated (cursor-based, `_decode_cursor` :127 /
`_encode_cursor` :144), workspace-authorized, no secret-bearing
fields in results or queries (redaction applies). Searches resources,
vulnerabilities, incidents, releases, dependencies, data sources,
assessments, recovery contracts, jobs, evidence.

Coordinator widening (supersedes worker C's "deliberately narrow"
caveat): `database.py` gained `index=True` on 5 natural search
columns (`CollectedResource.name`, `DataSource.name`,
`RecoveryContract.name`, `VulnerabilityFinding.component_name`,
`Incident.title`); migration `0019_gaps_search_indexes.py` (rev 0019,
down 0018) creates the 5 matching indexes; `gaps_search.py`
`SEARCH_TYPES` now searches those columns too.

UI: the existing command palette in `App.tsx` now searches actual
authorized workspace data (server palette, :92–94).

**Tests:** `backend/tests/test_gaps_notify_search_exports.py` — 16
tests pass (shared file with items 4 and 6).

## Item 6 — Complete exports (worker C)

**Built.** `backend/app/gaps_exports.py` — `GET /api/exports/{kind}`
(:151, via `register_export_routes` :149). JSON and CSV for
vulnerabilities, incidents, jobs, resources, releases and audit logs.
Authorization, secret redaction, export-size limits, and spreadsheet
formula-injection protection (leading `= + - @`, tab/CR neutralised —
`_csv_cell` :50, `_csv_value` :210). The existing independent
verification and replay export formats are untouched.

**Tests:** `backend/tests/test_gaps_notify_search_exports.py` — 16
tests pass (shared file with items 4 and 5).

## Item 7 — Authorization: role-permission matrix (worker D; coordinator updates)

**Built.** The matrix was written FIRST at
`acceptance/ROLE_PERMISSION_MATRIX.md` (299 lines, 78 numbered rows)
and is reproduced in full below (§ Matrix). Key finding: the app has
exactly **three effective roles** — owner (workspace admin, not a
stored `User.role`), collaborator, reviewer (= the system's read-only
role; no separate stored read-only role exists).

`auth.py` gained `require_role(request, *roles)` (:118). **14 new
owner gates in `main.py`** (worker D): data-source create/PUT/test/
sync for all kinds (was postgres-only); SBOM scan create/rescan/
rederive/flag-stale for all scans (was postgres-linked-only);
inventory import; evidence-monitor create/update; incident
evidence-attach; evidence-review create; lab-release rebuild; live
AWS scan job queue. NF2 routes (contract PUT/DELETE, incident resolve,
job cancel, and the same class) are **fix-round-owned** — worker D
changed nothing on them, claims no NF2 fix, and flagged each one
explicitly in the matrix (§§10, 12.2–12.5, 13, 15.1) as
merge-confirmation only. No legitimate read-only operation is blocked.

**Tests:** `backend/tests/test_gaps_authz_matrix.py` — **21 tests
pass** (one per changed row + NF2 merge-confirmation tests).

**Coordinator updates to the matrix after worker D (2026-12-01):**
head 0015→0019; row 11.5 now records the retry endpoint worker B
added after the matrix was first written (`POST /api/jobs/{id}/retry`,
owner-or-creator, `requalification` owner-only); §17 rewritten as
RESOLVED — the tests it listed as "merge-time updates owed" were
updated by the coordinator to the matrix (B4's 5 collaborator-on-
non-postgres tests now expect 403 + unchanged; NF5's 2
collaborator-422 tests now expect 403; `test_step1_isolation_auth.py`
collaborator assertions now 403 with its closing NOTE rewritten; S5A
reworked as `test_s5a_collaborator_rescan_forbidden_owner_rescan_restores`).
The matrix now matches code + tests.

**Merge conflicts from post-freeze dev/ tasks (parent level to
resolve — do NOT silently keep both sides):**
- **Task 4D.1 (GPT 4, dev/ only, complete)** made
  `POST /api/recovery-selections` owner-only in dev/. This CONFLICTS
  with matrix row 14.3 (create is collaborator-operable; approval is
  the owner gate at row 14.4) and with `test_gaps_recovery.py` flows
  that create selections as a collaborator.
- **Task 4D.2 (GPT 4, dev/ only, in progress)** will make
  `POST /api/analyses/{id}/reassess` owner-only in dev/. This
  CONFLICTS with matrix row 12.6 (reassess collaborator-operable).

## Item 9 — UI and accessibility (worker D + workers A–C)

**Built.** The existing professional 18-page redesign is preserved.
Every new control uses the same design system: recovery execution
panel (`RecoverySelection.tsx`), Retry button (`Assessments.tsx`),
bell + server palette (`App.tsx`), no extra paragraphs, decorative
filler, oversized cards, fake metrics or placeholder functionality.

**axe-core 4.14.1 ran for real** via stock Playwright Chromium (the
Hatch/Muse browser binary refuses headless launch — "Hatch WebGL
domain policy is required", exit 13): **0 violations on all four runs**
(overview-owner, data-sources-owner, incidents-owner,
data-sources-collaborator, light theme) after fixing one pre-existing
`heading-order` violation (empty `<h3>` → `<h2>` in
`components.tsx`).

**Mac-side owed (recorded honestly, never faked):** real VoiceOver,
real mobile-device touch, dark-theme axe sweep, full 18-page axe
sweep. **Browser spot-checks of the new/changed controls** (bell,
palette, Retry button, recovery execution controls) were NOT done by
this track — this chat has no live-browser capability; a
browser-capable agent must do them, or worker D's CDP pattern (stock
Playwright Chromium at `~/.cache/ms-playwright/chrome-linux/chrome` +
minimal CDP driver). Never claim a browser visit from a text fetch.

## Coordinator integration work (beyond the four workers)

- **Retry-index fix:** `gaps_retry.py::_attach_retry_columns` now also
  attaches `Index("ix_jobs_retried_from_job_id", ...)` (plus the
  `Index` import). This fixed the 5 metadata-vs-DB compare tests that
  failed on exactly that one diff.
- **`job_view` extended** in `backend/app/main.py` (~:130) with
  `retried_from_job_id` / `retry_count` / `retry_depth` via `getattr`
  (safe if `gaps_retry` was not imported).
- **Search widened (item 5)** — see item 5 above.
- **`backend/migrations/env.py`** imports the 5 gaps modules so
  bare-CLI alembic sees their models. Verified on a fresh SQLite DB:
  single head `0019`; `alembic upgrade head` runs 0001→0019 cleanly;
  `alembic check` → "No new upgrade operations detected".
- **Contradicting tests updated to the new matrix** — see item 7 above.
- **Head pins moved 0018→0019** in the G2/OSV, gate-original-defects
  (B6 head test + grep test), evidence-monitoring, evidence-review,
  step-2a, workspace-backup, gaps-recovery and gaps-retry test files.
- Deleted generated `app-gaps/runtime/` (scratch DB + session key) —
  excluded from the merge.
- Wrote `acceptance/MERGE_MANIFEST.md` (full added/changed file lists,
  merge notes, three-way merge warning for shared files edited by
  multiple workers — union of disjoint regions) and
  `acceptance/e2e-smoke-driver.py` (stdlib-only §8 driver, live server
  + real HTTP; two bugs already fixed in it: evaluate leaves the
  execution in `evaluating` awaiting owner approval, so no poll there;
  CSV export fetched as raw text, not JSON).

## Merge manifest summary

Full manifest: `acceptance/MERGE_MANIFEST.md`. Headline:

- **Added (new files):** `backend/app/gaps_recovery.py`,
  `gaps_retry.py`, `gaps_notify.py`, `gaps_search.py`,
  `gaps_exports.py`; migrations `0016_gaps_recovery_executions.py`,
  `0017_gaps_notifications.py`, `0018_gaps_job_retry.py`,
  `0019_gaps_search_indexes.py`; tests `test_gaps_recovery.py`,
  `test_gaps_retry.py`, `test_gaps_notify_search_exports.py`,
  `test_gaps_authz_matrix.py`; `acceptance/ROLE_PERMISSION_MATRIX.md`,
  `MERGE_MANIFEST.md`, `e2e-smoke-driver.py`,
  `final-gaps-implementation.md` (this report); `gate_helpers.py`
  (shared seed helper for the NF2 tests).
- **Changed:** `backend/app/main.py` (router registrations, `job_view`
  retry fields, 14 owner gates, revocation notify call);
  `backend/app/auth.py` (`require_role`); `backend/app/database.py`
  (5 search indexes); `backend/migrations/env.py` (gaps imports);
  `backend/app/lab/workflow.py` (GPT-4 archive fallback — see item 2);
  `frontend/src/App.tsx` (bell + palette),
  `RecoverySelection.tsx` (execution panel), `Assessments.tsx` (Retry
  button), `types.ts` (`RecoveryExecutionRow`), `components.tsx`
  (a11y heading fix); updated B4 / NF5 / step-1 / S5A / sameclass-job-
  cancel tests to the new matrix; head pins 0018→0019.
- **Deleted:** nothing (except generated `runtime/`, excluded).
- **Excluded from the merge (local-only):** `frontend/node_modules/`,
  `frontend/dist/`, `__pycache__/`, `.pytest_cache/`,
  `app-gaps/.venv/` (the python shim → `/usr/bin/python3`),
  `runtime/`, `/var/tmp/gaps-*/` scratch.
- **Merge rule:** the merge with the fix round's candidate happens at
  parent level after both tracks report complete; neither track starts
  it unilaterally. Shared files edited by multiple workers merge as
  the UNION of disjoint regions. Migrations 0016–0019 are provisional
  and re-based at merge time if the fix round's candidate adds its own
  post-0015 revisions. After merge: freeze ONE new integrated
  candidate and run complete qualification against that exact revision
  before ANY Mac deployment. A qual-final3 acceptance (round-3 verdict
  2026-12-01, PASS/ACCEPT for the frozen candidate only) is acceptance
  of the corrected security candidate only — NOT of the final
  integrated application.


## Matrix — role-permission matrix (full text)

The following is the full text of
`acceptance/ROLE_PERMISSION_MATRIX.md` as it stands after the
coordinator updates recorded in item 7.

---

# Role–permission matrix — CloudSentinel-X (app-gaps, migration head 0019)

**Status:** decision record + enforcement spec for final-gaps item 7 (worker D),
updated by the coordinator to the final integrated state (head 0019):
row 11.5 now records the retry endpoint worker B added after the matrix
was first written, and §17 is marked RESOLVED — the tests it listed as
"merge-time updates owed" were updated by the coordinator to the matrix
(see §17). Written BEFORE any enforcement code was changed. This matrix
is the authority: code and tests must match it, not the other way round.
It does **not** declare any PASS/ACCEPT for the product; only an
independent qualification verdict can do that.

**Sources:** round-2 FAIL verdict
(`acceptance/FINAL-VERDICT-integrated-r2-2026-12-01.md` §2 NF2, §7 item 1);
prior audit `app-gaps/acceptance/application-work-2026-12-01.md` §6 area 13
and §4(a); user decision (current brief §7): the owner gate is EXTENDED
consistently beyond postgres-kind sources — the postgres-only B4 scope is
superseded, not preserved.

## 0. Role model — read this before the table

The app has exactly **three effective roles**, and no others exist:

| Effective role | How it is determined | Stored `User.role` value |
|---|---|---|
| **owner** | `Workspace.admin_id == user.id` (`backend/app/auth.py`, `require_owner`) | — (owner is **not** a `User.role` value; the DB check constraint `ck_user_role` allows only `'collaborator'` and `'reviewer'`, `database.py:27`) |
| **collaborator** | `User.role == 'collaborator'` and not the workspace admin | `'collaborator'` |
| **reviewer** (= the system's **read-only** role) | `User.role == 'reviewer'` and not the workspace admin | `'reviewer'` |

- There is **no separate stored "read-only" role**. The brief's fourth column
  ("read-only") maps to **reviewer**: `require_user` (`auth.py:100-107`)
  rejects every mutation (POST/PUT/PATCH/DELETE) from a reviewer with 403,
  except `POST /api/auth/logout` and `POST /api/auth/password` (the
  reviewer's own logout / own password change). No new role was invented.
- **Unauthenticated** (no valid session) is 401 on every authenticated route
  (health/setup/login excepted). That row is omitted from every table below.
- **Owner-only enforcement** is `auth.require_owner(request)` (or the new
  `auth.require_role(request, "owner")` helper, same outcome) — 403
  `"Only the workspace owner can perform this action"`. Where a stored
  record is named in the URL, the gate runs **after** its 404 and **before**
  any validation or mutation, so a collaborator cannot distinguish a
  missing record (404) from a forbidden one (403) and cannot use the
  endpoint as a validation oracle (NF5 ordering, kept).
- **Job cancel is owner-or-creator**, not owner-only: a collaborator may
  cancel a job they queued themselves; cancelling anyone else's job needs
  the owner gate (fix-round NF2 same-class disposition).
- **Evidence sources / submissions stay collaborator-operable** — the fix
  round's recorded accepted scope (pinned by
  `backend/tests/test_nf2_nf5_delete_inventory.py::test_sameclass_evidence_source_and_submission_stay_collaborator_operable`):
  sources carry no credentials or access, submissions are idempotent and
  reference only existing inventories, and every call is audited. This
  matrix does **not** re-gate them.
- "Allow" for a collaborator means the operation is routine, audited,
  creates a new row (never rewrites policy, a contract, or another user's
  object), and cannot weaken a verifier-checked object. Anything that can
  weaken security state is owner-only.
- **No endpoint** means the operation does not exist over HTTP at all; the
  matrix records that fact rather than inventing a permission for it.

## 1. Auth, team, reads

| # | Operation | Route | Owner | Collaborator | Reviewer (read-only) | Enforcement point |
|---|---|---|---|---|---|---|
| 1.1 | Workspace setup / login | `POST /api/auth/setup`, `POST /api/auth/login` | Allow (pre-auth) | Allow (pre-auth) | Allow (pre-auth) | `backend/app/main.py:340,360` (rate-limited, origin-checked; setup 409 once configured) |
| 1.2 | Own password change / logout | `POST /api/auth/password`, `POST /api/auth/logout` | Allow | Allow | Allow | `backend/app/main.py:377,469` (`require_user`; the two reviewer exemptions in `auth.py:103-105`) |
| 1.3 | List team members | `GET /api/team` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:422` — `Depends(auth.require_owner)`. READ EXCEPTION: the only member-list read, owner-only by design |
| 1.4 | Can-manage-team probe | `GET /api/team/access` | Allow | Allow | Allow | `backend/app/main.py:433` (`require_user`; returns `can_manage_team` boolean) |
| 1.5 | Add team member | `POST /api/team` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:439` — `Depends(auth.require_owner)` |
| 1.6 | Revoke team member | `POST /api/team/{id}/revoke` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:454` — `Depends(auth.require_owner)` |
| 1.7 | Reset a member's password | `POST /api/team/{id}/password` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:396` — `Depends(auth.require_owner)` |
| 1.8 | All other reads (overview, lists, detail GETs, exports) | `GET /api/*` | Allow | Allow | Allow | `backend/app/main.py` — `Depends(auth.require_user)` throughout, **except** rows 1.3 and 3.3 (pg-destination audit) |

## 2. Data sources — ALL kinds, not just postgres (EXTENDED by this matrix)

Kinds (`backend/app/schemas.py:387`): `local_directory`, `git_repo`,
`sqlite_db`, `postgres_db`, `container_env`, `app_logs`,
`release_artifacts`, `backup_repo`, `sbom_import`, `cloud_import`,
`vuln_intel`. The postgres-only condition is removed from every row below.

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 2.1 | Create data source (any kind) | `POST /api/data-sources` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:645` — `auth.require_owner(request)` at handler start (was: only when `kind == "postgres_db"`). Allowlist 422 for unlisted postgres destinations still applies after the gate (`service.py:139-150`) |
| 2.2 | Update data source, incl. rename / reschedule / enable / disable / re-enable | `PUT /api/data-sources/{id}` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:667` — `auth.require_owner(request)` after the 404 (was: only when `record.kind == "postgres_db"`). Re-enabling a postgres source whose destination was revoked still 422s (`main.py:693`) |
| 2.3 | Test data source | `POST /api/data-sources/{id}/test` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:834` — `auth.require_owner(request)` after the 404 (was: postgres-only) |
| 2.4 | Sync data source | `POST /api/data-sources/{id}/sync` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:846` — `auth.require_owner(request)` after the 404 (was: postgres-only); revoked-destination 422 check unchanged, inside the postgres branch |
| 2.5 | Delete data source (any kind) | `DELETE /api/data-sources/{id}` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:701` — `Depends(auth.require_owner)` (pre-existing, all kinds) |
| 2.6 | Read sources / runs / resources | `GET /api/data-sources*` | Allow | Allow | Allow | `backend/app/main.py:639,654,858,868` (`require_user`) |

## 3. PostgreSQL destination allowlist (migration 0014)

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 3.1 | Approve pg destination | `POST /api/pg-destinations` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:723` — `Depends(auth.require_owner)` (pre-existing) |
| 3.2 | Revoke pg destination | `POST /api/pg-destinations/{id}/revoke` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:756` — `Depends(auth.require_owner)` (pre-existing) |
| 3.3 | Read per-destination audit trail | `GET /api/pg-destinations/{id}/audit` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:782` — `Depends(auth.require_owner)`. READ EXCEPTION (with row 1.3) |
| 3.4 | List / get pg destinations | `GET /api/pg-destinations*` | Allow | Allow | Allow | `backend/app/main.py:739,742` (`require_user`) |

## 4. Collection roots, telemetry repair

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 4.1 | Create collection root | `POST /api/collection-roots` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:804` — `Depends(auth.require_owner)` (pre-existing) |
| 4.2 | Delete collection root | `DELETE /api/collection-roots/{id}` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:824` — `Depends(auth.require_owner)` (pre-existing) |
| 4.3 | List collection roots | `GET /api/collection-roots` | Allow | Allow | Allow | `backend/app/main.py:794` (`require_user`) |
| 4.4 | Telemetry redaction repair | `POST /api/admin/telemetry-redaction-repair` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:919` — `Depends(auth.require_owner)` (pre-existing) |
| 4.5 | Read telemetry | `GET /api/telemetry` | Allow | Allow | Allow | `backend/app/main.py:901` (`require_user`) |

## 5. Inventories

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 5.1 | Import inventory | `POST /api/inventories/import` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:523` — `auth.require_role(request, "owner")` at handler start (**NEW**; an imported snapshot is evidence that contracts and analyses depend on, symmetric with owner-only delete row 5.3) |
| 5.2 | Validate inventory payload (no DB write) | `POST /api/inventories/validate` | Allow | Allow | Deny (403) | `backend/app/main.py:518` (`require_user`; reviewer denied by the global mutation rule in `auth.py:103-105` even though the call writes nothing — recorded as-is, not changed) |
| 5.3 | Delete inventory | `DELETE /api/inventories/{id}` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:549` — `auth.require_owner(request)` after the 404 (fix-round, NF2 same-class) |
| 5.4 | Read inventories / twin | `GET /api/inventories*` | Allow | Allow | Allow | `backend/app/main.py:509,536,1821` (`require_user`) |

## 6. Evidence sources & submissions — collaborator-operable by accepted scope

Fix-round disposition (verdict §7.1 same-class list, decided the other way
for these two routes): evidence intake is the collaborator's normal
contribution path. Pinned by
`backend/tests/test_nf2_nf5_delete_inventory.py::test_sameclass_evidence_source_and_submission_stay_collaborator_operable`.
This matrix records that decision; it does not re-gate these routes.

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 6.1 | Create evidence source | `POST /api/evidence-sources` | Allow | Allow | Deny (403) | `backend/app/main.py:603` (`require_user`; no owner gate by the accepted scope above) |
| 6.2 | Submit evidence (idempotent, existing inventory only) | `POST /api/evidence-sources/{id}/submissions` | Allow | Allow | Deny (403) | `backend/app/main.py:623` (`require_user`; same accepted scope) |
| 6.3 | Read evidence sources / submissions | `GET /api/evidence-sources*` | Allow | Allow | Allow | `backend/app/main.py:597,608` (`require_user`) |

## 7. SBOM scans — ALL scans, linked or unlinked (EXTENDED by this matrix)

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 7.1 | Create SBOM scan (any source, incl. unlinked) | `POST /api/sbom-scans` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:957` — `auth.require_owner(request)` after the source 404 (if `source_id` given) and **before** path validation (NF5 ordering kept; was: only when the linked source was postgres) |
| 7.2 | Rescan | `POST /api/sbom-scans/{id}/rescan` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1093` — `auth.require_owner(request)` after the 404 (was: only when linked source was postgres) |
| 7.3 | Rederive components/edges from stored SBOM | `POST /api/sbom-scans/{id}/rederive` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1136` — `auth.require_owner(request)` after the 404 (was: only when linked source was postgres) |
| 7.4 | Flag component stale (invalidates AFFECTS edges, flags analyses) | `POST /api/sbom-scans/{id}/components/{cid}/flag-stale` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1224` — `auth.require_owner(request)` after the 404s (was: only when linked source was postgres) |
| 7.5 | Read scans / components | `GET /api/sbom-scans*`, `GET /api/components` | Allow | Allow | Allow | `backend/app/main.py:946,1049,1030` (`require_user`) |

## 8. Vulnerabilities — triage stays collaborator-operable

Reviewing a finding and reporting it as an incident are audited, reversible
(re-review replaces the note/reviewer) and create new rows; neither rewrites
a contract, a scan, or another user's object. Incident *lifecycle* (resolve
/ status / recovery decision) is owner-only — see §12.

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 8.1 | Mark finding reviewed | `POST /api/vulnerabilities/{id}/review` | Allow | Allow | Deny (403) | `backend/app/main.py:1341` (`require_user`; collaborator allowed by this matrix) |
| 8.2 | Link finding to a new incident | `POST /api/vulnerabilities/{id}/incidents` | Allow | Allow | Deny (403) | `backend/app/main.py:1371` (`require_user`; incident reporting, same as row 12.1) |
| 8.3 | Read vulnerabilities | `GET /api/vulnerabilities` | Allow | Allow | Allow | `backend/app/main.py:1306` (`require_user`) |

## 9. Evidence monitors — monitoring policy is owner-only (NEW)

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 9.1 | Create evidence monitor | `POST /api/analyses/{id}/evidence-monitors` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1421` — `auth.require_owner(request)` after the binding validation 404s (**NEW**) |
| 9.2 | Update evidence monitor (If-Match revision) | `PUT /api/evidence-monitors/{id}` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1452` — `auth.require_owner(request)` after the 404 (**NEW**) |
| 9.3 | Read monitors / runs | `GET /api/analyses/{id}/evidence-monitors`, `GET /api/evidence-monitors/{id}/runs` | Allow | Allow | Allow | `backend/app/main.py:1411,1484` (`require_user`) |

## 10. Recovery contracts — NF2 (fix-round-owned; merge-confirmation only)

**NF2 FLAG — fix-round-owned.** The gates below were implemented by the fix
round in this copy (head 0015); worker D changed nothing on these routes and
claims no NF2 fix. Listed here so the fix round can confirm at merge that
the matrix outcome matches its direction (owner-only for all three
mutations). Merge-confirmation tests in
`backend/tests/test_gaps_authz_matrix.py` assert the current behaviour and
are marked as such.

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 10.1 | Create contract | `POST /api/contracts` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1503` — `Depends(auth.require_owner)` (fix-round NF2) |
| 10.2 | Update contract (any field, incl. `rpo_minutes`) | `PUT /api/contracts/{id}` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1526` — `auth.require_owner(request)` after the 404 (fix-round NF2; verdict §2: collaborator PUT rpo 60→0 returned 200 pre-fix) |
| 10.3 | Delete contract | `DELETE /api/contracts/{id}` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1567` — `auth.require_owner(request)` after the 404 (fix-round NF2; verdict §2: collaborator DELETE returned 204 pre-fix) |
| 10.4 | Read contracts / eligibility | `GET /api/contracts*` | Allow | Allow | Allow | `backend/app/main.py:1494,1502,1859` (`require_user`) |

## 11. Jobs

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 11.1 | Queue live AWS scan job | `POST /api/jobs/scan` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1653` — `auth.require_role(request, "owner")` at handler start (**NEW**; a live cloud call with assumed roles / external IDs, like live-env start/stop row 15.1; the free-local-mode 403 remains after the gate) |
| 11.2 | Queue analysis / recoverability / hardening job | `POST /api/jobs/analyze`, `POST /api/jobs/recoverability`, `POST /api/jobs/harden` | Allow | Allow | Deny (403) | `backend/app/main.py:1670,1680,1691` (`require_user`; routine runs — contract version is pinned in the job params, results are new rows, contracts are never rewritten) |
| 11.3 | Queue local-lab job | `POST /api/jobs/local-lab` | Allow | Allow | Deny (403) | `backend/app/main.py:1595` (`require_user`; the packaged-manifest approval itself is owner-only, row 14.1) |
| 11.4 | Cancel job | `POST /api/jobs/{id}/cancel` | **Allow** | **Allow own jobs only; Deny (403) others'** | Deny (403) | `backend/app/main.py:1720` — `auth.require_owner(request)` when `record.created_by != user.id`, after the 404 (fix-round NF2 same-class; verdict §2 spot-check: collaborator cancelling the owner's queued sbom_scan job returned 200 pre-fix). **NF2 FLAG — fix-round-owned** |
| 11.5 | Retry job (supported kinds only; new linked execution record) | `POST /api/jobs/{record_id}/retry` | **Allow** | **Allow own jobs only; Deny (403) others'** — and `requalification` is owner-only even for the creator | Deny (403) | `backend/app/gaps_retry.py:323` endpoint (`require_user`; reviewer denied by the global mutation rule) + `retry_job` :248-257 — owner gate when `record.kind in OWNER_ONLY_KINDS` (`{"requalification"}`) or `record.created_by != user.id`, i.e. the job-cancel pattern. Cancelled jobs → 409, non-failed jobs → 409, unsupported kinds → 409 |
| 11.6 | Read jobs | `GET /api/jobs*` | Allow | Allow | Allow | `backend/app/main.py:1702,1696` (`require_user`) |

## 12. Analyses, requalification, incidents

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 12.1 | Report (create) an incident | `POST /api/incidents` | Allow | Allow | Deny (403) | `backend/app/main.py:2078` (`require_user`; reporting, same as row 8.2) |
| 12.2 | Resolve incident | `POST /api/incidents/{id}/resolve` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:2094` — `auth.require_owner(request)` after the 404 (fix-round NF2). **NF2 FLAG — fix-round-owned** |
| 12.3 | Change incident status | `POST /api/incidents/{id}/status` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:2119` — `auth.require_owner(request)` after the 404 (fix-round NF2; L1 machine still enforced after the gate). **NF2 FLAG — fix-round-owned** |
| 12.4 | Attach evidence / note to incident | `POST /api/incidents/{id}/evidence` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:2150` — `auth.require_owner(request)` after the 404 (**NEW**; brief-listed sensitive operation — the attach appends to the incident's `details.evidence_links`) |
| 12.5 | Record incident recovery decision | `POST /api/incidents/{id}/recovery-decision` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:2188` — `auth.require_owner(request)` after the 404 (fix-round NF2). **NF2 FLAG — fix-round-owned** |
| 12.6 | Reassess analysis (queue fresh analysis) | `POST /api/analyses/{id}/reassess` | Allow | Allow | Deny (403) | `backend/app/main.py:1935` (`require_user`; queues a new analysis row with `reassessment_of`; the safe direction — re-verification, never a weakening) |
| 12.7 | Requalify SBOM scans (invalidate edges) | `POST /api/admin/sbom-scans/requalify` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1927` — `Depends(auth.require_owner)` (pre-existing) |
| 12.8 | Read incidents / analyses / relationships / impact / workloads / identities | `GET /api/incidents`, `GET /api/analyses*`, `GET /api/relationships*`, `GET /api/impact`, `GET /api/workloads`, `GET /api/identities` | Allow | Allow | Allow | `backend/app/main.py:2066,1769,1799,1828,1952,2030,2008,2044` (`require_user`) |

## 13. Containment policies — NF2 same-class (fix-round-owned)

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 13.1 | Create containment policy | `POST /api/containment-policies` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:2241` — `Depends(auth.require_owner)` (fix-round NF2 same-class; verdict §7.1). **NF2 FLAG — fix-round-owned**. No update/delete endpoint exists |
| 13.2 | Read containment policies | `GET /api/containment-policies` | Allow | Allow | Allow | `backend/app/main.py:2229` (`require_user`) |

## 14. Recovery selections, releases, lab

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 14.1 | Approve lab manifest | `POST /api/lab/manifest/approve` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1606` — `Depends(auth.require_owner)` (pre-existing) |
| 14.2 | Verify lab bundle (pure computation + audit row) | `POST /api/lab/verify` | Allow | Allow | Deny (403) | `backend/app/main.py:1648` (`require_user`; writes no state except an audit row) |
| 14.3 | Create recovery selection (select, not approve) | `POST /api/recovery-selections` | Allow | Allow | Deny (403) | `backend/app/main.py:2328` (`require_user`; the alternative must already exist on its source; approval is row 14.4) |
| 14.4 | Approve recovery selection | `POST /api/recovery-selections/{id}/approve` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:2394` — `Depends(auth.require_owner)` (pre-existing) |
| 14.5 | Execute a restore | — (no endpoint) | — | — | — | No endpoint executes an actual restore — approval selects a modelled plan; engine/lab are local model exercises (prior audit §6 area 10). Recorded, not invented |
| 14.6 | Cancel a recovery selection | — (no endpoint) | — | — | — | No endpoint exists. Recorded, not invented |
| 14.7 | Rebuild lab release (executes a build) | `POST /api/lab/releases/{version}/rebuild` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:2426` — `auth.require_role(request, "owner")` at handler start (**NEW**; execution, symmetric with owner-only approve/reject rows 14.8–14.9; Docker-absent path still returns `unsupported`) |
| 14.8 | Approve lab release rebuild | `POST /api/lab/releases/{version}/approve` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:2444` — `Depends(auth.require_owner)` (pre-existing) |
| 14.9 | Reject lab release rebuild | `POST /api/lab/releases/{version}/reject` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:2459` — `Depends(auth.require_owner)` (pre-existing) |
| 14.10 | Read selections / releases / lab runs / exports | `GET /api/recovery-selections`, `GET /api/lab/*` | Allow | Allow | Allow | `backend/app/main.py:2299,1617,1623,1630,1638,2416` (`require_user`) |

## 15. Live environment, evidence reviews, certificates, backup

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 15.1 | Start / stop live environment | `POST /api/live-environment/start`, `POST /api/live-environment/stop` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1403,1407` — `Depends(auth.require_owner)` (fix-round NF2 same-class; verdict §7.1). **NF2 FLAG — fix-round-owned** |
| 15.2 | Read live-environment status | `GET /api/live-environment` | Allow | Allow | Allow | `backend/app/main.py:1399` (`require_user`) |
| 15.3 | Create evidence review (freezes inputs, qualifies evidence) | `POST /api/analyses/{id}/evidence-reviews` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:2497` — `auth.require_owner(request)` after the analysis 404 (**NEW**; the brief's "evidence-review approve" — this POST is the only evidence-review mutation and it attests a frozen comparison) |
| 15.4 | Verify strategy certificate (pure computation + audit row) | `POST /api/analyses/{id}/certificate/verify` | Allow | Allow | Deny (403) | `backend/app/main.py:2618` (`require_user`) |
| 15.5 | Recheck policy against a hypothetical update (pure computation + audit row) | `POST /api/analyses/{id}/certificate/recheck` | Allow | Allow | Deny (403) | `backend/app/main.py:2645` (`require_user`) |
| 15.6 | Read evidence reviews / certificates / audit | `GET /api/analyses/{id}/evidence-reviews*`, `GET /api/analyses/{id}/certificate*`, `GET /api/audit`, `GET /api/analyses/{id}/export` | Allow | Allow | Allow | `backend/app/main.py:2487,2588,2675,2477,2578,2653` (`require_user`) |
| 15.7 | Backup / restore workspace | — (no HTTP route) | — | — | — | CLI only: `scripts/workspace_backup.py` (`backup()` / `restore()`). No HTTP route and no UI control exist (prior audit §6 area 14); no HTTP role decision applies |

## 16. What changed in this matrix vs the pre-matrix code (summary)

**Extended to owner-only (worker D, this track):** data-source create / PUT /
test / sync for all kinds (§2, was postgres-only); SBOM scan create /
rescan / rederive / flag-stale for all scans (§7, was postgres-linked-only);
inventory import (§5.1); evidence-monitor create / update (§9); incident
evidence-attach (§12.4); evidence-review create (§15.3); lab-release
rebuild (§14.7); live AWS scan job queue (§11.1).

**Already owner-only before this track (no change):** team management,
data-source delete, pg-destination approve/revoke/audit, collection roots,
telemetry repair, requalify, recovery-selection approve, release
approve/reject, lab-manifest approve, live-env start/stop, inventory
delete, contract create/update/delete, incident resolve/status/
recovery-decision, containment-policy create, job cancel (owner-or-creator).

**Deliberately collaborator-operable (no change):** evidence sources +
submissions (§6, fix-round accepted scope); vulnerability review +
link-to-incident (§8); incident reporting (§12.1); recovery-selection
create (§14.3); analysis / recoverability / hardening / local-lab job
queue (§11.2–11.3); reassess (§12.6); lab verify / certificate verify /
recheck (§14.2, §15.4–15.5); inventory validate (§5.2, no DB write).

**No endpoint (no permission invented):** restore execution (§14.5),
recovery-selection cancel (§14.6), HTTP backup/restore (§15.7). Job retry
(§11.5) now HAS an endpoint (worker B, migration 0018); it is not in this
list.

## 17. Known consequences for existing tests — RESOLVED by the coordinator

Extending the gate deliberately contradicted tests that pinned the old
postgres-only / collaborator-operable behaviour. Those tests were
UPDATED by the coordinator (2026-12-01) to the new matrix, as direct
consequences of the user-ordered behaviour change; the updates below
are the resolution of this section, and the matrix now matches
code + tests:

- `backend/tests/test_b4_owner_gate_put.py` — the 5 collaborator-on-
  non-postgres tests now expect 403 + unchanged (renamed
  `..._is_403...`; module docstring records the extension).
- `backend/tests/test_nf2_nf5_delete_inventory.py` — the 2 NF5
  collaborator-422 tests now expect 403 (renamed
  `..._is_403`; owner invalid path still 422). The postgres 403 /
  missing-source 404 NF5 tests in the same file are unaffected.
- `backend/tests/test_step1_isolation_auth.py` — collaborator
  assertions now 403 on the five extended calls, and its closing NOTE
  was rewritten to record the extension.
- `backend/tests/test_worker_b_nf1_nf3_nf4_restoration.py` — S5A
  reworked as `test_s5a_collaborator_rescan_forbidden_owner_rescan_restores`
  (collaborator rescan attempt → 403, edge stays invalidated v0; owner
  rescan still restores).
- `backend/tests/test_gaps_authz_matrix.py` pins the matrix above
  (one test per changed row: owner allowed, collaborator/reviewer denied
  403, read GETs allowed for all roles; NF2 rows marked
  merge-confirmation).

Unaffected, as before: `backend/tests/test_reviewer_access.py` (every
mutation is 403 for a reviewer; owner gates preserve that);
`backend/tests/test_b4_owner_gate_put.py` postgres-kind tests,
`test_data_collection.py::test_postgres_source_requires_owner_and_validates_dsn`,
`test_postgres_test_and_sync_require_owner`, and the allowlist suite
(they already assert 403 for postgres-kind collaborator calls, and
owner flows are unchanged).

---

## §8 — Continuous operational demonstration (post-merge; exact commands)

**Status: QUEUED, not claimed.** The full continuous workflow
(Connect → Discover → Scan → Correlate → Investigate → Assess →
Remediate → Reassess → Restore → Validate → Export) must run against
the FINAL integrated candidate after the merge + freeze — it cannot be
completed in the isolated copy. What this track did: built the driver
(`acceptance/e2e-smoke-driver.py`, stdlib-only, live server + real
HTTP, 11 stages, honest per-stage outcomes — a stage returning 0
findings / `unsupported` / `blocked` is recorded as exactly that) and
recorded the exact commands below so the post-merge demo is runnable
verbatim. Previous individual-stage evidence does NOT substitute for
the integrated run.

**Isolated-copy smoke (PENDING at the time of writing — blocked by the
Task A2 hold; run it the moment the hold lifts):**

```bash
# 1. Fresh scratch dirs (disk-backed TMPDIR is NOT usable for the
#    postgres-lab steps — /home/hatch is mode 2770, postgres cannot
#    traverse it — so use /var/tmp with mode 0755; confirm no other
#    track is running a suite concurrently first).
mkdir -p /var/tmp/gaps-e2e-2026-12-01/repo /var/tmp/gaps-e2e-2026-12-01/data /var/tmp/gaps-e2e-2026-12-01/tmp
chmod 0755 /var/tmp/gaps-e2e-2026-12-01 /var/tmp/gaps-e2e-2026-12-01/repo /var/tmp/gaps-e2e-2026-12-01/data /var/tmp/gaps-e2e-2026-12-01/tmp

# 2. Seed a tiny repo to discover (a few files; the driver imports
#    demo-inventory.json for the Discover stage).
printf 'name: smoke\nversion: 1\n' > /var/tmp/gaps-e2e-2026-12-01/repo/README.md

# 3. Migrate the throwaway DB to head 0019.
cd ~/workspace/eri_data_collection/app-gaps
CSX_DATA_DIR=/var/tmp/gaps-e2e-2026-12-01/data \
  PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages \
  python3 -m alembic upgrade head

# 4. Start the live server on scratch port 8091 (NOT 8054 — that port
#    belongs to the re-qualification track's qual-final3 browser
#    server; NOT 8020 — the HANDOVER default).
CSX_DATA_DIR=/var/tmp/gaps-e2e-2026-12-01/data \
  TMPDIR=/var/tmp/gaps-e2e-2026-12-01/tmp \
  PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages \
  python3 -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8091

# 5. In a second shell, run the driver (it creates the owner, connects,
#    discovers, scans, correlates, investigates, assesses, remediates,
#    reassesses, restores, validates and exports — all via real HTTP).
cd ~/workspace/eri_data_collection/app-gaps
python3 acceptance/e2e-smoke-driver.py http://127.0.0.1:8091 \
  /home/hatch/workspace/eri_data_collection/app-gaps \
  /var/tmp/gaps-e2e-2026-12-01/repo

# 6. Stop the server; keep the transcript (driver stdout) as evidence.
#    Record per-stage outcomes verbatim; a stage returning 0 findings,
#    `unsupported` or `blocked` is recorded as exactly that.
```

**Post-merge demo (against the FINAL integrated candidate, after
freeze):** repeat the same commands with the frozen candidate's path
in place of `app-gaps/`, on its own scratch port and scratch
`CSX_DATA_DIR`/`TMPDIR`, after `alembic upgrade head` on that
candidate. Expected evidence: one transcript with all 11 stages
(Connect → Discover → Scan → Correlate → Investigate → Assess →
Remediate → Reassess → Restore → Validate → Export), each with real
status codes, ids and counts. Prerequisites: PostgreSQL 16 installed
in the VM (`apt-get install postgresql`; the VM reboot of 2026-12-01
~09:30 UTC wiped it — reinstalled 2026-12-01 ~15:10 IST, cluster
started with `pg_ctlcluster 16 main start`), `PYTHONPATH=
/home/hatch/.local/lib/python3.12/site-packages`, no concurrent suite
on the shared 2 GB `/var/tmp` tmpfs (see § Blockers).


## Blockers (genuine blockers, in a separate section)

1. **Task A2 hold in force (GPT 1) — §8 smoke and item-1 verification
   blocked.** GPT 1 owns `backend/app/gaps_recovery.py` (only if a real
   mechanism gap is found) and `backend/tests/test_gaps_recovery.py`
   (two new tests) for Task A2. This track stands down on both files
   and runs no test batch or server covering them until the parent
   relays the lift. Consequence: the §8 isolated-copy smoke cannot run
   yet (its Restore stage drives the recovery execution endpoints),
   and item-1 evidence is worker A's implementation plus GPT 1's
   pending verification. Nothing else is blocked.
2. **Browser spot-checks of the new/changed controls not done.** This
   chat has no live-browser capability. Bell, palette, Retry button
   and recovery execution controls need a browser-capable agent (or
   worker D's CDP pattern). Recorded as owed, never claimed.
3. **Full-suite runs 2 and 3 do not count (environmental, now
   explained).** Run 1: 5716 passed / 12 skipped / 17 failed — all 17
   were Postgres-lab tests, root cause proven (TMPDIR mode 770 from
   shell umask 0007; the `postgres` user could not traverse it to read
   the initdb password file); after `chmod 0755`, the 20 Postgres-lab
   tests re-ran 20 passed. Run 2: 74 failed / 4873 passed / 786
   errors — INVALID: it ran concurrently with the qual-final3
   re-qualification suite on the shared 2 GB `/var/tmp` tmpfs, and the
   qualification track moved this track's `/var/tmp/gaps-int-full`
   TMPDIR mid-run to `/home/hatch/tmp-archive-gaps-int-full` during
   its emergency disk-full recovery (confirmed by the round-3 verdict).
   Run 3: killed by a VM reboot (SIGTERM, uptime reset to 0, `/var/tmp`
   wiped, PostgreSQL uninstalled by the reset). Run 4 is the valid
   result: **5740 passed, 12 skipped, 0 failed.** Lesson recorded:
   `/var/tmp` is a 2 GB tmpfs shared by all tracks — run full suites
   alone, with a fresh 0755 TMPDIR, and keep logs on disk
   (`/home/hatch/tmp-gaps-full4-suite.log`), never on the tmpfs.
4. **VM reboot 2026-12-01 ~09:30 UTC wiped PostgreSQL.** Reinstalled
   (`apt-get update` + `apt-get install -y postgresql`, 16+257build1.1)
   and cluster started (`pg_ctlcluster 16 main start`, accepting
   connections on 127.0.0.1:5432, `postgres` user uid 103). Any future
   VM reset will wipe it again — reinstall + restart before any suite
   or smoke that needs Postgres.
5. **Postgres archive behaviour cannot be verified in this VM** (GPT 4's
   limitation, carried). Postgres restore is honestly `unsupported`
   where Docker is absent; Docker is absent in this VM.
6. **`bytes_lost` stays null** in recovery execution records, with an
   explicit note — the lab measures rows, not bytes.
7. **Merge conflicts to resolve at parent level:** Task 4D.1 vs matrix
   row 14.3 (recovery-selection create: owner-only in dev/ vs
   collaborator-operable in this copy); Task 4D.2 vs matrix row 12.6
   (reassess: owner-only in dev/ vs collaborator-operable in this
   copy). See item 7. Neither side is silently kept.
8. **No seeded demo rows in the app;** the only synthetic data is the
   live-env demo feed, labelled `synthetic_demo_event`
   (`live_env.py:118`) — honest, never real traffic.

## What is owed at merge / final-qualification time

- **Merge at parent level** (dev/ + app-gaps/ → ONE final integrated
  application) using `acceptance/MERGE_MANIFEST.md`; resolve the two
  4D.1/4D.2 conflicts and the NF2 merge-confirmation flags; re-base
  provisional migrations 0016–0019 if the fix round's candidate added
  its own post-0015 revisions.
- **Freeze ONE new integrated candidate** and run **complete
  independent qualification** against that exact revision before ANY
  Mac deployment. The round-3 PASS/ACCEPT (2026-12-01) covers
  qual-final3 ONLY — not the merged application.
- **§8 continuous demo against the final candidate** (commands above),
  plus the Mac-side acceptance that follows the user's word to port:
  live OSV re-scan as the real-world proof, live Postgres discovery
  through the allowlist, Docker discovery qualification.
- **Mac-side a11y owed:** real VoiceOver, real mobile-device touch,
  dark-theme axe sweep, full 18-page axe sweep.
- **Browser spot-checks** of bell, palette, Retry button, recovery
  execution controls (blocker 2 above).
- **GPT 1's Task A2 verification/tests** for item 1, and the §8
  isolated-copy smoke, the moment the A2 hold lifts.
- **Qualification of the new audit actions**
  (`live_environment.storage_limit`, `live_environment.tick_failed`).
- **Postgres archive behaviour** verification (needs an environment
  where it can run; not this VM).
- **0008 reconciliation** (Mac DB states 0007 and 0008_incidents
  applied) remains the fix round's owned work; the merge must support
  both upgrade paths on disposable DB copies.
- **No port to the Mac** until an independent verdict accepts the
  merged candidate. No file under `dev/`, frozen candidates, or the
  Mac has been touched by this track.

*— Final-gaps implementation coordinator, 2026-12-01. NOT qualified.*
